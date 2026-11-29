package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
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
