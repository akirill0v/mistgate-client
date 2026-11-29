//go:build !cgo

package netcfg

import (
	"context"
	"strings"
	"testing"
)

func TestConfigureTunnelRequiresDNSBackend(t *testing.T) {
	cleanup, err := ConfigureTunnel(context.Background(), "utun42", nil)
	if cleanup != nil || err == nil || !strings.Contains(err.Error(), "requires cgo") {
		t.Fatalf("expected DNS backend failure, got %v", err)
	}
}
