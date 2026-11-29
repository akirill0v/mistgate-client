package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const DarwinUIDList = DarwinDataDir + "/allowed-uids.json"
const darwinSocket = "/private/var/run/mistgate.sock" // /var is the macOS symlink to /private/var.
const maxUIDList = 64 << 10

// CheckDarwinRootPath rejects symlinks and untrusted ownership or write permissions
// on each path component. It expects the canonical system path, not /var aliases.
func CheckDarwinRootPath(path string, kind os.FileMode, forbidden os.FileMode) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("noncanonical system path: %s", path)
	}
	if path != "/" {
		parent := filepath.Dir(path)
		mask := os.FileMode(0022)
		// macOS owns /private/var/run as root:daemon (GID 1) and permits this system group to write.
		if parent == "/private/var/run" {
			mask = 0002
		}
		if err := CheckDarwinRootPath(parent, os.ModeDir, mask); err != nil {
			return err
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat := info.Sys().(*syscall.Stat_t)
	if stat.Uid != 0 || info.Mode().Type() != kind || info.Mode().Perm()&forbidden != 0 ||
		(path == "/private/var/run" && info.Mode().Perm()&0020 != 0 && stat.Gid != 1) {
		return fmt.Errorf("unsafe system path: %s", path)
	}
	return nil
}

func readDarwinUIDs(path string, owner uint32) ([]uint32, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Sys().(*syscall.Stat_t).Uid != owner {
		return nil, errors.New("unsafe Darwin IPC allow-list")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxUIDList+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxUIDList {
		return nil, errors.New("Darwin IPC allow-list exceeds size limit")
	}
	// Decode into pointers so JSON null cannot be mistaken for UID 0.
	var entries []*uint32
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, err
	}
	var uids []uint32
	for _, entry := range entries {
		if entry == nil {
			return nil, errors.New("null UID in Darwin IPC allow-list")
		}
		uids = append(uids, *entry)
	}
	return uids, nil
}

// ReadDarwinUIDs reads the current root-managed policy, with no automatic enrollment.
func ReadDarwinUIDs() ([]uint32, error) { return readDarwinUIDs(DarwinUIDList, 0) }

func darwinPeerUID(conn *net.UnixConn) (uint32, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Xucred
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		cred, sockErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if sockErr != nil {
		return 0, sockErr
	}
	// XUCRED_VERSION is 0 in Darwin's sys/ucred.h.
	if cred.Version != 0 || cred.Ngroups < 1 || int(cred.Ngroups) > len(cred.Groups) {
		return 0, errors.New("invalid Darwin peer credentials")
	}
	return cred.Uid, nil
}

func listenDarwin(path string) (*net.UnixListener, error) {
	dir := filepath.Dir(path)
	forbidden := os.FileMode(0022)
	if dir == "/private/var/run" {
		forbidden = 0002
	}
	if err := CheckDarwinRootPath(dir, os.ModeDir, forbidden); err != nil {
		return nil, err
	}
	if err := CheckDarwinRootPath(path, os.ModeSocket, 0); err == nil {
		probe, err := net.DialTimeout("unix", path, time.Second)
		if err == nil {
			probe.Close()
			return nil, errors.New("Mistgate IPC socket is already active")
		}
		if !errors.Is(err, syscall.ECONNREFUSED) {
			return nil, err
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	// Socket permissions permit connections; every peer is checked before any RPC is read.
	if err := os.Chmod(path, 0666); err != nil {
		listener.Close()
		return nil, err
	}
	return listener, nil
}

func runPipeServer(ctx context.Context, server *Server) error {
	if err := CheckDarwinRootPath(DarwinDataDir, os.ModeDir, 0027); err != nil {
		return err
	}
	// Prevent another daemon instance from unlinking our socket during startup or shutdown.
	lock, err := os.Open(DarwinDataDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fmt.Errorf("lock daemon data directory: %w", err)
	}
	listener, err := listenDarwin(darwinSocket)
	if err != nil {
		return err
	}
	return server.serveDarwin(ctx, listener, darwinPeerUID, ReadDarwinUIDs)
}

func (s *Server) serveDarwin(ctx context.Context, listener *net.UnixListener, peerUID func(*net.UnixConn) (uint32, error), allowed func() ([]uint32, error)) error {
	ctx, cancel := context.WithCancel(ctx)
	var clients sync.WaitGroup
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer func() { stop(); _ = listener.Close(); cancel(); clients.Wait() }()
	slots := make(chan struct{}, 8)
	for {
		conn, err := listener.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		clients.Go(func() {
			defer func() { <-slots; _ = conn.Close() }()
			uid, err := peerUID(conn)
			if err != nil {
				return
			}
			uids, err := allowed()
			if err != nil || !slices.Contains(uids, uid) {
				return
			}
			s.ServeConn(ctx, conn, true)
		})
	}
}
