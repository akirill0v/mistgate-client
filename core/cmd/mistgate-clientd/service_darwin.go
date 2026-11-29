package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/mistgate/mistgate-client/core/internal/ipc"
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
func serviceStderrTo(*os.File)   {}

func runAsService(run func(context.Context, <-chan time.Duration) error) (bool, error) {
	err := startDarwinService(run)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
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
	if err := ipc.CheckDarwinRootPath(filepath.Dir(daemonPlist), os.ModeDir, 0022); err != nil {
		return err
	}
	if err := writeDarwinFile(daemonPlist, []byte(daemonPlistContent), 0644, false); err != nil {
		return err
	}
	if err := runLaunchctl("bootstrap", "system", daemonPlist); err != nil {
		return fmt.Errorf("plist was written; review launchd state before retrying: %w", err)
	}
	return nil
}

func uninstall() error {
	if err := requireDarwinRoot(); err != nil {
		return err
	}
	if err := ipc.CheckDarwinRootPath(daemonPlist, 0, 0022); err != nil {
		return err
	}
	if err := checkDarwinExecutable(); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := runLaunchctl("bootout", "system/"+daemonLabel); err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	if err := os.Remove(daemonPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// Keep subscription data and the allow-list; removing the service is not a data wipe.
	return os.Remove(daemonPlist)
}

func runLaunchctl(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/bin/launchctl", args...).CombinedOutput()
	if err == nil {
		return nil
	}
	var status *exec.ExitError
	if args[0] == "bootout" && errors.As(err, &status) && status.ExitCode() == int(syscall.ESRCH) {
		return syscall.ESRCH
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
