package diag

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"

	"github.com/mistgate/mistgate-client/core/internal/netcfg"
	"github.com/mistgate/mistgate-client/core/internal/profile"
)

type interfaceInfo struct {
	Index   uint32
	Kind    string
	DNS     []netip.Addr
	control func(string, string, syscall.RawConn) error
}

var physicalNetwork = func() (interfaceInfo, error) {
	uplink, err := netcfg.PhysicalUplink(context.Background())
	if err == nil {
		for _, addr := range []netip.Addr{netip.AddrFrom4([4]byte{}), netip.IPv6Unspecified()} {
			name, err := uplink.Interface(addr)
			if err != nil {
				continue
			}
			if iface, err := net.InterfaceByName(name); err == nil {
				return interfaceInfo{Index: uint32(iface.Index), Kind: "other", control: uplink.Control}, nil
			}
		}
	}
	return interfaceInfo{}, errors.New("offline")
}

func NetworkKey([]byte) (key, kind string) { return "", "" }

func interfaceFor(_ netip.Addr, fallback interfaceInfo) interfaceInfo { return fallback }

func listenPacketBound(ctx context.Context, physical interfaceInfo) (net.PacketConn, error) {
	if physical.control == nil {
		return nil, errors.New("physical interface binding is unavailable")
	}
	config := net.ListenConfig{Control: physical.control}
	return config.ListenPacket(ctx, "udp4", ":0")
}

func dialBound(ctx context.Context, network, address string, physical interfaceInfo) (net.Conn, error) {
	if physical.control == nil {
		return nil, errors.New("physical interface binding is unavailable")
	}
	// Callers supply numeric destinations; never let the dialer resolve through system DNS.
	if _, err := netip.ParseAddrPort(address); err != nil {
		return nil, err
	}
	return (&net.Dialer{Control: physical.control}).DialContext(ctx, network, address)
}

func resolveHost(ctx context.Context, host string, physical interfaceInfo, _ Config) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap(), nil
	}
	// Same scoped bootstrap as connectDarwin: Go DNS sockets use the physical uplink too.
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		return dialBound(ctx, network, address, physical)
	}}
	ips, err := resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, ip := range ips {
		if ip.Unmap().Is4() {
			return ip.Unmap(), nil
		}
	}
	if len(ips) > 0 {
		return ips[0], nil
	}
	return netip.Addr{}, errors.New("host lookup failed")
}

// ponytail: the Windows DNS comparison needs a list of physical DNS servers;
// port that discovery before enabling the comparison on Darwin.
func dnsExchange(context.Context, netip.Addr, []byte, interfaceInfo) ([]byte, error) {
	return nil, errors.New("physical DNS comparison is unavailable")
}

func dohRequest(context.Context, string, interfaceInfo) ([]byte, error) {
	return nil, errors.New("physical DNS comparison is unavailable")
}

func attemptProfile(ctx context.Context, p profile.Profile, endpoint netip.AddrPort, physical interfaceInfo, _ Config) (time.Duration, error) {
	if p.Protocol == "trusttunnel" {
		return attemptTT(ctx, p.TT, endpoint, physical)
	}
	if p.Protocol == "awg" {
		if rtt, live := LiveGuard(p); live {
			return rtt, nil
		}
	}
	return 0, errors.New("protocol handshake diagnostics unavailable on macOS")
}

func tlsProbe(ctx context.Context, host string, physical interfaceInfo, config Config) bool {
	name, port, err := parseEndpoint(host, 443)
	if err != nil || name == "" {
		return false
	}
	ip, err := resolveHost(ctx, name, physical, config)
	if err != nil {
		return false
	}
	conn, err := dialBound(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(int(port))), physical)
	if err != nil {
		return false
	}
	defer conn.Close()
	return tls.Client(conn, &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12}).HandshakeContext(ctx) == nil
}
