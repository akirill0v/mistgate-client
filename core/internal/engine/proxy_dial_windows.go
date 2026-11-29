//go:build windows

package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"github.com/mistgate/mistgate-client/core/internal/netcfg"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// DialVPN is the local proxy's way out: a connection through the tunnel that is up now, and only through it. With no
// tunnel (not connected, held, still connecting) it fails; nothing goes out directly. A connection ends with its run,
// so a disconnect or a reconnect cuts everything the proxy had open. The lock is not held while connecting.
// ponytail: the route rules (smart, selected, blocked names) do not apply to the proxy; upgrade = ask r.routeDirect.
func (r *Real) DialVPN(ctx context.Context, host string, port uint16) (net.Conn, error) {
	r.mu.Lock()
	run := r.current
	var dial vpnDialer
	if run != nil && run.probeIP.IsValid() {
		dial = run.dial
	}
	r.mu.Unlock()
	if dial == nil || run.ctx.Err() != nil {
		return nil, ErrNoTunnel
	}
	dialCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopDial := context.AfterFunc(run.ctx, cancel)
	conn, err := dial(dialCtx, host, port)
	stopDial()
	if err != nil {
		if run.ctx.Err() != nil {
			return nil, ErrNoTunnel
		}
		return nil, err
	}
	return &runConn{Conn: conn, stop: context.AfterFunc(run.ctx, func() { _ = conn.Close() })}, nil
}

// HomeAddr is this machine's IPv4 address on the home network: the interface the internet is reached through when
// the tunnel is left out. Empty when that address is not a private one (nobody at home could use it).
func (r *Real) HomeAddr() string {
	address, err := netcfg.PhysicalAddr4()
	if err != nil || !address.IsPrivate() {
		return ""
	}
	return address.String()
}

// awgPlainDialer is for AmneziaWG with no userspace stack of its own: the adapter carries the traffic through
// Windows' routing, so the sockets are bound to the adapter and its address (a route that vanished then fails the
// connect instead of leaving by the physical interface), and the names are asked of the tunnel's DNS server.
func awgPlainDialer(local netip.Addr, adapter *netcfg.Adapter, dns []netip.Addr, allow func(netip.Addr) bool) vpnDialer {
	var server netip.Addr
	for _, address := range dns {
		if address.Is4() {
			server = address
			break
		}
	}
	return func(ctx context.Context, host string, port uint16) (net.Conn, error) {
		if adapter == nil || !local.IsValid() {
			return nil, ErrNoTunnel
		}
		iface, err := winipcfg.LUID(adapter.LUID()).IPInterface(windows.AF_INET)
		if err != nil || iface.InterfaceIndex == 0 {
			return nil, ErrNoTunnel
		}
		dialBound := func(ctx context.Context, network, address string) (net.Conn, error) {
			dialer := net.Dialer{Control: netcfg.SocketControl(iface.InterfaceIndex)}
			if network == "udp" || network == "udp4" {
				dialer.LocalAddr = &net.UDPAddr{IP: net.IP(local.AsSlice())}
			} else {
				dialer.LocalAddr = &net.TCPAddr{IP: net.IP(local.AsSlice())}
			}
			return dialer.DialContext(ctx, network, address)
		}
		resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialBound(ctx, network, net.JoinHostPort(server.String(), "53"))
		}}
		return dialNamed(ctx, host, port, allow, func(ctx context.Context, name string) ([]netip.Addr, error) {
			if !server.IsValid() {
				return nil, errors.New("no IPv4 DNS server in the tunnel")
			}
			return resolver.LookupNetIP(ctx, "ip4", name)
		}, func(ctx context.Context, target netip.AddrPort) (net.Conn, error) {
			return dialBound(ctx, "tcp4", target.String())
		})
	}
}

// dialNamed turns host into addresses (itself when it is one), drops the ones the proxy may not reach and tries up
// to three of them, IPv4 first.
