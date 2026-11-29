package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/mistgate/mistgate-client/core/internal/engine"
	"github.com/mistgate/mistgate-client/core/internal/session"
	"github.com/mistgate/mistgate-client/core/internal/settings"
)

func TestDarwinRPCPeerGate(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "mistgate-ipc-") // Darwin sockaddr_un has a short path limit.
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	manager := session.NewManager(engine.NewFake(engine.FakeConfig{}), settings.Defaults)
	defer manager.Close()
	server := &Server{Manager: manager}
	uid := uint32(os.Geteuid())
	for _, tc := range []struct {
		name  string
		creds func(*net.UnixConn) (uint32, error)
		list  string
		mode  os.FileMode
		allow bool
	}{
		{"authorized", darwinPeerUID, fmt.Sprintf("[%d]", uid), 0600, true},
		{"unexpected UID", darwinPeerUID, fmt.Sprintf("[%d]", uid+1), 0600, false},
		{"credentials unavailable", func(*net.UnixConn) (uint32, error) { return uid, errors.New("unavailable") }, fmt.Sprintf("[%d]", uid), 0600, false},
		{"missing allow-list", darwinPeerUID, "", 0, false},
		{"unsafe allow-list", darwinPeerUID, fmt.Sprintf("[%d]", uid), 0666, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sock := filepath.Join(dir, "socket")
			list := filepath.Join(dir, "allowed.json")
			if tc.mode != 0 {
				if err := os.WriteFile(list, []byte(tc.list), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(list, tc.mode); err != nil {
					t.Fatal(err)
				}
				defer os.Remove(list)
			}
			listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			stopped := make(chan error, 1)
			go func() {
				stopped <- server.serveDarwin(ctx, listener, tc.creds, func() ([]uint32, error) { return readDarwinUIDs(list, uid) })
			}()
			defer func() {
				cancel()
				if err := <-stopped; err != nil {
					t.Error(err)
				}
			}()
			conn, err := net.DialTimeout("unix", sock, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			_, _ = io.WriteString(conn, "{\"id\":1,\"method\":\"hello\",\"params\":{\"client\":\"test\"}}\n")
			line, err := bufio.NewReader(conn).ReadBytes('\n')
			if !tc.allow {
				if len(line) != 0 || !(errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, syscall.ECONNRESET)) {
					t.Fatalf("rejected RPC got %q, %v", line, err)
				}
				return
			}
			var hello struct {
				ID     int
				Result struct {
					Trusted bool
					Service string
				}
			}
			if err != nil || json.Unmarshal(line, &hello) != nil || hello.ID != 1 || !hello.Result.Trusted || hello.Result.Service != ServiceVersion {
				t.Fatalf("authorized RPC got %q, %v", line, err)
			}
		})
	}
}

func TestDarwinSocketRejectsUnsafePath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "not-a-socket")
	if err := os.WriteFile(path, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if listener, err := listenDarwin(path); err == nil {
		listener.Close()
		t.Fatal("accepted unsafe socket path")
	}
	if content, err := os.ReadFile(path); err != nil || string(content) != "keep" {
		t.Fatalf("unsafe entry modified: %q %v", content, err)
	}
}
