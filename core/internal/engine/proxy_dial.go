//go:build windows || darwin

package engine

import (
	"context"
	"errors"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// vpnDialer opens a TCP connection through the tunnel of one run. A name is resolved on the tunnel's side, never
// here: a lookup on this machine would tell the provider where the user goes.
type vpnDialer func(ctx context.Context, host string, port uint16) (net.Conn, error)

// runConn is a connection that the end of its run closes.
type runConn struct {
	net.Conn
	stop func() bool
}

func (c *runConn) Close() error {
	c.stop()
	return c.Conn.Close()
}

// CloseWrite is the half-close the relay uses when the tunnel's connection has one (a Hysteria2 stream has none).
func (c *runConn) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return errors.ErrUnsupported
}

func hy2Dialer(o hy2Outbound) vpnDialer {
	return func(ctx context.Context, host string, port uint16) (net.Conn, error) {
		return o.dial(ctx, net.JoinHostPort(host, strconv.Itoa(int(port))))
	}
}

// vlessDialer hands the name to the server too. The server's answer comes after the proxy has told its client that
// the connection is made; a target that does not answer then shows as a closed connection.
func vlessDialer(o vlessOutbound) vpnDialer {
	return func(ctx context.Context, host string, port uint16) (net.Conn, error) {
		return o.x.DialTCP(ctx, host, port)
	}
}

func ttDialer(o *ttOutbound) vpnDialer {
	return func(ctx context.Context, host string, port uint16) (net.Conn, error) {
		return o.DialAuthority(ctx, net.JoinHostPort(host, strconv.Itoa(int(port))))
	}
}

func awgStackDialer(tnet *netstack.Net, allow func(netip.Addr) bool) vpnDialer {
	return func(ctx context.Context, host string, port uint16) (net.Conn, error) {
		if tnet == nil {
			return nil, ErrNoTunnel
		}
		return dialNamed(ctx, host, port, allow, func(ctx context.Context, name string) ([]netip.Addr, error) {
			names, err := tnet.LookupContextHost(ctx, name)
			var out []netip.Addr
			for _, text := range names {
				if address, parseErr := netip.ParseAddr(text); parseErr == nil {
					out = append(out, address.Unmap())
				}
			}
			return out, err
		}, func(ctx context.Context, target netip.AddrPort) (net.Conn, error) {
			return tnet.DialContextTCPAddrPort(ctx, target)
		})
	}
}

func dialNamed(ctx context.Context, host string, port uint16, allow func(netip.Addr) bool,
	lookup func(context.Context, string) ([]netip.Addr, error),
	dial func(context.Context, netip.AddrPort) (net.Conn, error)) (net.Conn, error) {
	var found []netip.Addr
	if address, err := netip.ParseAddr(host); err == nil {
		found = []netip.Addr{address.Unmap()}
	} else {
		var lookupErr error
		found, lookupErr = lookup(ctx, host)
		if len(found) == 0 {
			if lookupErr == nil {
				lookupErr = errors.New("name did not resolve")
			}
			return nil, lookupErr
		}
	}
	var candidates []netip.Addr
	for _, wantV4 := range []bool{true, false} {
		for _, address := range found {
			if address.Is4() == wantV4 && (allow == nil || allow(address)) {
				candidates = append(candidates, address)
			}
		}
	}
	if len(candidates) == 0 {
		return nil, ErrBlockedDest
	}
	var lastErr error
	for _, address := range candidates[:min(len(candidates), 3)] {
		attempt, cancel := context.WithTimeout(ctx, 6*time.Second)
		conn, err := dial(attempt, netip.AddrPortFrom(address, port))
		cancel()
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		lastErr = err
	}
	return nil, lastErr
}
