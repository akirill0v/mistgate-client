package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/mistgate/mistgate-client/core/internal/ipc"
	"github.com/mistgate/mistgate-client/core/internal/safe"
	"golang.org/x/sys/unix"
)

const (
	daemonLabel = "com.mistgate.clientd"
	daemonPath  = "/Library/PrivilegedHelperTools/" + daemonLabel
	daemonPlist = "/Library/LaunchDaemons/" + daemonLabel + ".plist"
)

// A system LaunchDaemon runs as root. No paths, environment or flags from the installer are carried over.
// https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html
const daemonPlistContent = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
 <key>Label</key><string>` + daemonLabel + `</string>
 <key>ProgramArguments</key>
 <array><string>` + daemonPath + `</string><string>run</string><string>-data</string><string>` + ipc.DarwinDataDir + `</string></array>
 <key>KeepAlive</key><true/>
</dict>
</plist>
`

func isLocalSystemProcess() bool { return false } // The SID-based Windows policy is not used on Darwin.
func isDarwinLaunchd() bool      { return os.Getenv("XPC_SERVICE_NAME") == daemonLabel }

// Under launchd stderr has no console; route startup and runtime errors to crash.log.
func serviceStderrTo(file *os.File) {
	if !isDarwinLaunchd() {
		return
	}
	_ = unix.Dup2(int(file.Fd()), int(os.Stderr.Fd()))
	safe.Out = file
}

func runAsService(run func(context.Context, <-chan time.Duration) error) (bool, error) {
	err := startDarwinService(run)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s %v\n", time.Now().UTC().Format(time.RFC3339), err)
	}
	return true, err
}

func startDarwinService(run func(context.Context, <-chan time.Duration) error) error {
	if err := requireDarwinRoot(); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe != daemonPath {
		return fmt.Errorf("run the installed daemon at %s", daemonPath)
	}
	if err := checkDarwinExecutable(); err != nil {
		return err
	}
	if err := checkDarwinDataDir(); err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return run(ctx, nil)
}

func requireDarwinRoot() error {
	if os.Geteuid() != 0 {
		return errors.New("Darwin daemon commands require root")
	}
	return nil
}

func checkDarwinExecutable() error {
	if err := ipc.CheckDarwinRootPath(daemonPath, 0, 0022); err != nil {
		return err
	}
	info, err := os.Lstat(daemonPath)
	if err != nil {
		return err
	}
	if info.Mode().Perm()&0100 == 0 {
		return fmt.Errorf("daemon is not executable: %s", daemonPath)
	}
	return nil
}

func checkDarwinDataDir() error { return ipc.CheckDarwinRootPath(ipc.DarwinDataDir, os.ModeDir, 0027) }

func install(args []string) error {
	if len(args) != 0 {
		return errors.New("install takes no arguments on Darwin")
	}
	if err := requireDarwinRoot(); err != nil {
		return err
	}
	if err := checkDarwinExecutable(); err != nil {
		return fmt.Errorf("stage the verified daemon as root at %s before install: %w", daemonPath, err)
	}
	if err := ipc.CheckDarwinRootPath(filepath.Dir(ipc.DarwinDataDir), os.ModeDir, 0022); err != nil {
		return err
	}
	if err := os.Mkdir(ipc.DarwinDataDir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := checkDarwinDataDir(); err != nil {
		return err
	}
	if err := os.Mkdir(ipc.DarwinSocketDir, 0755); err == nil {
		if err := os.Chmod(ipc.DarwinSocketDir, 0755); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := ipc.CheckDarwinSocketDir(); err != nil {
		return err
	}
	if err := ipc.CheckDarwinRootPath(filepath.Dir(daemonPlist), os.ModeDir, 0022); err != nil {
		return err
	}
	return bootstrapDarwin(daemonPlist, checkDarwinPlist, runLaunchctl)
}

func bootstrapDarwin(path string, check func(string) error, launchctl func(...string) error) error {
	if err := writeDarwinFile(path, []byte(daemonPlistContent), 0644, false); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := check(path); err != nil {
		return err
	}
	if err := launchctl("bootstrap", "system", path); err != nil {
		return fmt.Errorf("bootstrap failed; the verified plist was retained at %s (retry install after resolving launchd state): %w", path, err)
	}
	return nil
}

func checkDarwinPlist(path string) error {
	if err := ipc.CheckDarwinRootPath(path, 0, 0022); err != nil {
		return err
	}
	return checkDarwinPlistContent(path)
}

func checkDarwinPlistContent(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, int64(len(daemonPlistContent)+1)))
	if err != nil {
		return err
	}
	if string(data) != daemonPlistContent {
		return fmt.Errorf("refusing to use non-Mistgate launchd plist at %s", path)
	}
	return nil
}

func parseDarwinUninstall(args []string) (bool, error) {
	if len(args) == 0 {
		return false, nil
	}
	if len(args) == 1 && args[0] == "--already-unloaded" {
		return true, nil
	}
	return false, errors.New("usage: mistgate-clientd uninstall [--already-unloaded]")
}

func uninstall(args ...string) error {
	alreadyUnloaded, err := parseDarwinUninstall(args)
	if err != nil {
		return err
	}
	if err := requireDarwinRoot(); err != nil {
		return err
	}
	return uninstallDarwin(daemonPlist, alreadyUnloaded, checkDarwinPlist, runLaunchctl)
}

func uninstallDarwin(path string, alreadyUnloaded bool, check func(string) error, launchctl func(...string) error) error {
	if err := check(path); err != nil {
		return err
	}
	if !alreadyUnloaded {
		if err := launchctl("bootout", "system/"+daemonLabel); err != nil {
			return fmt.Errorf("plist retained; if you independently confirm the system job is absent, retry uninstall --already-unloaded: %w", err)
		}
	}
	// The package owns the binary; keep it, the private data and the socket namespace.
	return os.Remove(path)
}

func runLaunchctl(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/bin/launchctl", args...).CombinedOutput()
	if err == nil {
		return nil
	}
	return fmt.Errorf("launchctl %s: %w: %s", args[0], err, bytes.TrimSpace(out))
}

func allowAccount(value string) error {
	uid, err := strconv.ParseUint(value, 10, 32)
	if err != nil || uid == uint64(^uint32(0)) {
		return errors.New("allow-uid requires a numeric UID")
	}
	if err := requireDarwinRoot(); err != nil {
		return err
	}
	if err := checkDarwinDataDir(); err != nil {
		return err
	}
	fd, err := unix.Open(ipc.DarwinUIDList+".lock", unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := ipc.CheckDarwinRootPath(ipc.DarwinUIDList+".lock", 0, 0077); err != nil {
		return err
	}
	if err := unix.Flock(fd, unix.LOCK_EX); err != nil {
		return err
	}
	uids, err := ipc.ReadDarwinUIDs()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if slices.Contains(uids, uint32(uid)) {
		return nil
	}
	data, err := json.Marshal(append(uids, uint32(uid)))
	if err != nil {
		return err
	}
	return writeDarwinFile(ipc.DarwinUIDList, data, 0600, true)
}

// Call only with a validated root-owned parent. The file is never published partially written.
func writeDarwinFile(path string, data []byte, mode os.FileMode, replace bool) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".mistgate-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if err := file.Chmod(mode); err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if replace {
		return os.Rename(file.Name(), path)
	}
	return os.Link(file.Name(), path) // Publish a new plist without overwriting an existing one.
}
