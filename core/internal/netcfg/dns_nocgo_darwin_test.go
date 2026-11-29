//go:build !cgo

package netcfg

import (
	"context"
	"strings"
	"testing"
)

func TestConfigureTunnelRequiresDNSBackend(t *testing.T) {
	closed := 0
	cleanup, err := ConfigureTunnel(context.Background(), "utun42", nil, func() error { closed++; return nil })
	if closed != 1 {
		t.Fatalf("device closed %d times", closed)
	}
	if cleanup != nil || err == nil || !strings.Contains(err.Error(), "requires cgo") {
		t.Fatalf("expected DNS backend failure, got %v", err)
	}
}
