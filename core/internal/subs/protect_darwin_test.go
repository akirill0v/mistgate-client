package subs

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestKeychainStoreRoundTripAndFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, fileName)
	var key [32]byte
	var keyErr error
	created := false
	load := func(create bool) ([32]byte, error) {
		if create {
			if created {
				t.Fatal("attempted to create a key for an existing store")
			}
			created = true
			key[0] = 1
		}
		return key, keyErr
	}
	store, err := openKeychainStore(dir, load)
	if err != nil {
		t.Fatal(err)
	}
	const auth = "fake-private-auth"
	added, err := store.Add(context.Background(), "hy2://"+auth+"@node.example:443#Node")
	if err != nil {
		t.Fatal(err)
	}
	read := func() []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	before := read()
	if !bytes.HasPrefix(before, []byte(storeEnvelope)) || bytes.Contains(before, []byte(auth)) {
		t.Fatal("store was not encrypted")
	}
	verifyUnchanged := func() {
		t.Helper()
		if !bytes.Equal(read(), before) {
			t.Fatal("store bytes changed")
		}
		if _, err := os.Stat(filepath.Join(dir, "subscriptions.bad")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected quarantine: %v", err)
		}
	}
	keyErr = errors.New("test Keychain unavailable")
	if reopened, err := openKeychainStore(dir, load); reopened != nil || !errors.Is(err, keyErr) {
		t.Fatalf("open during outage: %v", err)
	}
	if err := store.Remove(added.ID); err == nil || len(store.List()) != 1 {
		t.Fatalf("remove during outage: %v", err)
	}
	verifyUnchanged()
	keyErr = nil
	key[0] = 2
	if reopened, err := openKeychainStore(dir, load); reopened != nil || !errors.Is(err, errProtectionUnavailable) {
		t.Fatalf("open with wrong key: %v", err)
	}
	if err := store.Remove(added.ID); err == nil || len(store.List()) != 1 {
		t.Fatalf("remove with wrong key: %v", err)
	}
	verifyUnchanged()
	key[0] = 1
	reopened, err := openKeychainStore(dir, load)
	if err != nil {
		t.Fatal(err)
	}
	profiles, err := reopened.Profiles()
	if err != nil || len(profiles) != 1 || profiles[0].Hy2.Auth != auth || profiles[0].Sub != added.ID {
		t.Fatal("could not recover original subscription")
	}
}

func TestKeychainStoreNoPlaintextFallback(t *testing.T) {
	dir := t.TempDir()
	load := func(bool) ([32]byte, error) { return [32]byte{}, errors.New("test Keychain unavailable") }
	if store, err := openKeychainStore(dir, load); store != nil || err == nil {
		t.Fatalf("fresh open without Keychain: %v", err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatalf("fresh open wrote files: %v, %v", files, err)
	}
	legacy := openTestStore(t, dir, nil)
	if store, err := openKeychainStore(dir, load); store != nil || err == nil {
		t.Fatalf("accepted plaintext store: %v", err)
	}
	data, err := os.ReadFile(legacy.path)
	if err != nil || !bytes.Contains(data, []byte(legacy.state.InstallID)) {
		t.Fatal("legacy file was modified")
	}
}
