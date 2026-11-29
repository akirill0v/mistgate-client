package netcfg

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// ConfigureTunnel sets up a new, exclusively owned utun. Keep the device open
// until cleanup returns. A non-nil cleanup may also accompany a setup error
// if rollback failed; callers can retry it before closing the device.
func ConfigureTunnel(ctx context.Context, name string, dns []netip.Addr) (func() error, error) {
	if !dnsSupported {
		return nil, errors.New("Darwin supplemental DNS requires cgo")
	}
	return configureTunnel(ctx, name, dns, runDarwinCommand, setTunnelDNS)
}

func configureTunnel(ctx context.Context, name string, dns []netip.Addr, run func(context.Context, string, ...string) error, setDNS func(context.Context, string, []netip.Addr) (func() error, error)) (func() error, error) {
	unit, err := strconv.ParseUint(strings.TrimPrefix(name, "utun"), 10, 32)
	if err != nil || name != fmt.Sprintf("utun%d", unit) {
		return nil, errors.New("invalid utun name")
	}
	if len(dns) == 0 {
		return nil, errors.New("tunnel requires a DNS resolver")
	}
	for _, addr := range dns {
		if !addr.IsGlobalUnicast() || addr.Zone() != "" {
			return nil, fmt.Errorf("invalid tunnel DNS address: %s", addr)
		}
	}
	var undo []func(context.Context) error
	var mu sync.Mutex
	cleanup := func() error {
		mu.Lock()
		defer mu.Unlock()
		var err error
		for i := len(undo) - 1; i >= 0; i-- {
			if undo[i] == nil {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			e := undo[i](ctx)
			cancel()
			if e == nil {
				undo[i] = nil
			}
			err = errors.Join(err, e)
		}
		return err
	}
	fail := func(err error) (func() error, error) {
		if rollback := cleanup(); rollback != nil {
			return cleanup, errors.Join(err, rollback)
		}
		return nil, err
	}
	// Give Darwin a source address in each family; gVisor impersonates remote
	// addresses and does not need to own these addresses in its own stack.
	for _, args := range [][]string{
		{name, "inet", "198.18.0.1", "198.18.0.1", "netmask", "255.255.255.255"},
		{name, "inet6", "fd3d:6d69:7374::1", "prefixlen", "128"},
	} {
		// Once dispatched, let each mutation report its outcome even if setup is
		// canceled, so cancellation can't lose ownership of a partially added route.
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		if err := run(context.WithoutCancel(ctx), "/sbin/ifconfig", append(slices.Clone(args), "alias")...); err != nil {
			return fail(err)
		}
		undo = append(undo, func(ctx context.Context) error {
			return run(ctx, "/sbin/ifconfig", args[0], args[1], args[2], "-alias")
		})
	}
	// Split defaults take precedence without replacing the physical defaults.
	for _, dst := range []string{"0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"} {
		family := "-inet"
		if strings.Contains(dst, ":") {
			family = "-inet6"
		}
		args := []string{family, dst, "-interface", name}
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		if err := run(context.WithoutCancel(ctx), "/sbin/route", append([]string{"-n", "add"}, args...)...); err != nil {
			return fail(err)
		}
		undo = append(undo, func(ctx context.Context) error {
			return run(ctx, "/sbin/route", append([]string{"-n", "delete"}, args...)...)
		})
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	clearDNS, err := setDNS(ctx, name, dns)
	if err != nil {
		return fail(err)
	}
	undo = append(undo, func(context.Context) error { return clearDNS() })
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	return cleanup, nil
}

func runDarwinCommand(ctx context.Context, path string, args ...string) error {
	output, err := exec.CommandContext(ctx, path, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", path, strings.Join(args, " "), err, strings.TrimSpace(string(output)))
	}
	return nil
}

type uplinkFamily struct {
	index                             int
	interfaceName, gateway, addresses string
}

// Uplink is comparable so a caller can tear down and reconnect when the
// physical default's interface, gateway or assigned addresses change.
// A family without a usable physical default never uses an unbound socket.
type Uplink struct{ v4, v6 uplinkFamily }

func PhysicalUplink(ctx context.Context) (Uplink, error) {
	v4, e4 := physicalDefault(unix.AF_INET)
	v6, e6 := physicalDefault(unix.AF_INET6)
	if err := ctx.Err(); err != nil {
		return Uplink{}, err
	}
	if e4 != nil && e6 != nil {
		return Uplink{}, fmt.Errorf("no physical default route: %w", errors.Join(e4, e6))
	}
	return Uplink{v4, v6}, nil
}

func physicalDefault(family int) (uplinkFamily, error) {
	rib, err := route.FetchRIB(family, route.RIBTypeRoute, 0)
	if err != nil {
		return uplinkFamily{}, err
	}
	messages, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return uplinkFamily{}, err
	}
	for _, message := range messages {
		m, ok := message.(*route.RouteMessage)
		if !ok || m.Flags&unix.RTF_UP == 0 || m.Flags&(unix.RTF_IFSCOPE|unix.RTF_HOST|unix.RTF_REJECT|unix.RTF_BLACKHOLE) != 0 || len(m.Addrs) <= unix.RTAX_NETMASK || !zeroRouteAddr(m.Addrs[unix.RTAX_DST], family) || !zeroRouteAddr(m.Addrs[unix.RTAX_NETMASK], family) {
			continue
		}
		iface, err := net.InterfaceByIndex(m.Index)
		if err != nil {
			return uplinkFamily{}, err
		}
		if iface.Flags&net.FlagUp == 0 || iface.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 || strings.HasPrefix(iface.Name, "utun") {
			return uplinkFamily{}, fmt.Errorf("default is not on a physical interface: %s", iface.Name)
		}
		addrs, err := iface.Addrs()
		if err != nil {
			return uplinkFamily{}, err
		}
		var ips []string
		for _, addr := range addrs {
			if p, e := netip.ParsePrefix(addr.String()); e == nil && p.Addr().Is4() == (family == unix.AF_INET) {
				ips = append(ips, addr.String())
			}
		}
		slices.Sort(ips)
		return uplinkFamily{iface.Index, iface.Name, fmt.Sprint(m.Addrs[unix.RTAX_GATEWAY]), strings.Join(ips, ",")}, nil
	}
	return uplinkFamily{}, fmt.Errorf("no physical default for address family %d", family)
}

func zeroRouteAddr(addr route.Addr, family int) bool {
	switch a := addr.(type) {
	case *route.Inet4Addr:
		return family == unix.AF_INET && a.IP == [4]byte{}
	case *route.Inet6Addr:
		return family == unix.AF_INET6 && a.IP == [16]byte{}
	}
	return false
}

// Control is suitable for net.Dialer.Control and net.ListenConfig.Control.
// Darwin's IP_BOUND_IF/IPV6_BOUND_IF scope routing to the physical interface.
func (u Uplink) Control(network, _ string, c syscall.RawConn) error {
	var index, level, option int
	switch network {
	case "tcp4", "udp4":
		index, level, option = u.v4.index, unix.IPPROTO_IP, unix.IP_BOUND_IF
	case "tcp6", "udp6":
		index, level, option = u.v6.index, unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF
	default:
		return fmt.Errorf("cannot scope unknown socket family %q", network)
	}
	if index == 0 {
		return fmt.Errorf("no physical uplink for %s", network)
	}
	var sockErr error
	if err := c.Control(func(fd uintptr) { sockErr = unix.SetsockoptInt(int(fd), level, option, index) }); err != nil {
		return err
	}
	return sockErr
}
