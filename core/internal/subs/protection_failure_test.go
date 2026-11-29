package subs

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenPreservesStoreOnProtectionFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, fileName)
	original := "protected subscription data"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	fail := func([]byte) ([]byte, error) { return nil, errProtectionUnavailable }
	store, err := openStore(dir, identityProtection, fail, func(string) error { return nil })
	if store != nil || !errors.Is(err, errProtectionUnavailable) {
		t.Errorf("open = %v, want protection failure", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != original {
		t.Errorf("original store changed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "subscriptions.bad")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("unexpected quarantine: %v", err)
	}
}
