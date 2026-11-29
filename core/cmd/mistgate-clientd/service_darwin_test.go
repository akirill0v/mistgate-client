package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mistgate/mistgate-client/core/internal/safe"
	"golang.org/x/sys/unix"
)

func TestDarwinLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service.plist")
	failed := errors.New("launchctl failed")
	calls := 0
	launch := func(args ...string) error {
		calls++
		if calls == 1 || args[0] == "bootout" {
			return failed
		}
		return nil
	}
	if err := bootstrapDarwin(path, checkDarwinPlistContent, launch); !errors.Is(err, failed) {
		t.Fatal(err)
	}
	if err := bootstrapDarwin(path, checkDarwinPlistContent, launch); err != nil {
		t.Fatal(err)
	}
	if err := uninstallDarwin(path, false, checkDarwinPlistContent, launch); !errors.Is(err, failed) {
		t.Fatal(err)
	}
	if err := checkDarwinPlistContent(path); err != nil {
		t.Fatal(err)
	}
	recovery, err := parseDarwinUninstall([]string{"--already-unloaded"})
	if err != nil || !recovery {
		t.Fatalf("recovery = %v, %v", recovery, err)
	}
	if _, err := parseDarwinUninstall([]string{"--already-unloaded", "extra"}); err == nil {
		t.Fatal("accepted extra operand")
	}
	if err := uninstallDarwin(path, recovery, checkDarwinPlistContent, launch); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("plist still present: %v", err)
	}
	if err := os.WriteFile(path, []byte("foreign"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := bootstrapDarwin(path, checkDarwinPlistContent, launch); err == nil {
		t.Fatal("bootstrapped foreign plist")
	}
	if err := uninstallDarwin(path, true, checkDarwinPlistContent, launch); err == nil {
		t.Fatal("removed foreign plist")
	}
	if content, err := os.ReadFile(path); err != nil || string(content) != "foreign" || calls != 3 {
		t.Fatalf("foreign content %q, calls %d, err %v", content, calls, err)
	}
}

func TestDarwinServiceStderrRedirect(t *testing.T) {
	savedFD, err := unix.Dup(int(os.Stderr.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	savedSafeOut := safe.Out
	t.Cleanup(func() {
		_ = unix.Dup2(savedFD, int(os.Stderr.Fd()))
		_ = unix.Close(savedFD)
		safe.Out = savedSafeOut
	})

	logPath := filepath.Join(t.TempDir(), "crash.log")
	file, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	// Outside launchd, stderr and safe.Out stay untouched.
	t.Setenv("XPC_SERVICE_NAME", "")
	serviceStderrTo(file)
	if safe.Out == file {
		t.Fatal("redirected safe.Out outside launchd")
	}

	// Under launchd, stderr writes and safe.Out go to crash.log.
	t.Setenv("XPC_SERVICE_NAME", daemonLabel)
	serviceStderrTo(file)
	if safe.Out != file {
		t.Fatal("safe.Out was not redirected under launchd")
	}
	fmt.Fprintln(os.Stderr, "startup failure marker")

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "startup failure marker") {
		t.Fatalf("crash.log = %q, want startup failure marker", data)
	}
}
