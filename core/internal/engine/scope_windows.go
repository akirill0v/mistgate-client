package engine

import (
	"context"
	"github.com/mistgate/mistgate-client/core/internal/netcfg"
	"net/netip"
	"sync/atomic"
	"syscall"
	"time"
)

func directSocketControl(_ context.Context, addr netip.Addr) (func(string, string, syscall.RawConn) error, error) {
	index, err := netcfg.CachedPhysicalInterfaceIndexFor(addr)
	return netcfg.SocketControl(index), err
}

var direct6 struct{ at, ok atomic.Int64 }

// directIPv6 says whether this machine reaches IPv6 beside the tunnel; the routing table is asked at most once in 30 s.
var directIPv6 = func() bool { // a variable for the tests
	now := time.Now().Unix()
	if now-direct6.at.Load() < 30 {
		return direct6.ok.Load() == 1
	}
	var ok int64
	if _, err := netcfg.PhysicalInterfaceIndexFor(netip.MustParseAddr("2001:4860:4860::8888")); err == nil {
		ok = 1
	}
	direct6.ok.Store(ok)
	direct6.at.Store(now)
	return ok == 1
}
