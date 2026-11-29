//go:build !cgo

package netcfg

import (
	"context"
	"errors"
	"net/netip"
)

const dnsSupported = false

func setTunnelDNS(context.Context, string, []netip.Addr) (func() error, error) {
	return nil, errors.New("Darwin supplemental DNS requires cgo")
}
