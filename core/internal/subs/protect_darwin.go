package subs

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
)

const storeEnvelope = "mistgate-subs\x01"

func Open(dir string) (*Store, error) { return openKeychainStore(dir, systemKeychainKey) }

func openKeychainStore(dir string, key func(create bool) ([32]byte, error)) (*Store, error) {
	// Only the first write of a new store may create a key. Subsequent writes
	// must use the same key, even if the Keychain item was removed or replaced.
	create := true
	var expected [32]byte
	aead := func() (cipher.AEAD, error) {
		raw, err := key(create)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errProtectionUnavailable, err)
		}
		fingerprint := sha256.Sum256(raw[:])
		if expected != ([32]byte{}) && fingerprint != expected {
			return nil, errProtectionUnavailable
		}
		expected = fingerprint
		block, err := aes.NewCipher(raw[:])
		if err != nil {
			return nil, err
		}
		return cipher.NewGCMWithRandomNonce(block)
	}
	protect := func(plain []byte) ([]byte, error) {
		gcm, err := aead()
		if err != nil {
			return nil, err
		}
		create = false
		return gcm.Seal([]byte(storeEnvelope), nil, plain, []byte(storeEnvelope)), nil
	}
	unprotect := func(data []byte) ([]byte, error) {
		create = false
		encrypted, ok := bytes.CutPrefix(data, []byte(storeEnvelope))
		if !ok {
			return nil, fmt.Errorf("%w: unsupported subscription store format", errProtectionUnavailable)
		}
		gcm, err := aead()
		if err != nil {
			return nil, err
		}
		plain, err := gcm.Open(nil, nil, encrypted, []byte(storeEnvelope))
		if err != nil {
			return nil, fmt.Errorf("%w: subscription store authentication failed", errProtectionUnavailable)
		}
		return plain, nil
	}
	return openStore(dir, protect, unprotect, secureDirectory)
}

// OpenForTest opens a fixture store with an ephemeral key, never the System Keychain.
func OpenForTest(dir string) (*Store, error) {
	var key [32]byte
	rand.Read(key[:])
	return openKeychainStore(dir, func(bool) ([32]byte, error) { return key, nil })
}
