//go:build cgo

package subs

import (
	"strings"
	"testing"
)

func TestKeychainStatusErrorExplainsACLMismatch(t *testing.T) {
	for _, code := range []int32{-25308, -25293} {
		err := keychainStatusError(code)
		if !strings.Contains(err.Error(), "ACL") {
			t.Fatalf("status %d: %q missing ACL hint", code, err)
		}
	}
	if err := keychainStatusError(-50); strings.Contains(err.Error(), "ACL") {
		t.Fatalf("unexpected ACL hint for -50: %q", err)
	}
}
