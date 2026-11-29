//go:build !cgo

package subs

import "errors"

func systemKeychainKey(bool) ([32]byte, error) {
	return [32]byte{}, errors.New("System Keychain access requires a cgo-enabled build")
}
