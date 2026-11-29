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

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// ConfigureTunnel takes ownership of an exclusive utun. On setup failure it
// closes the device before returning. On success call cleanup to clear DNS
// before closing the device; do not close the device independently.
func ConfigureTunnel(ctx context.Context, name string, dns []netip.Addr, closeDevice func() error) (func() error, error) {
	if !dnsSupported {
		return nil, errors.Join(errors.New("Darwin supplemental DNS requires cgo"), closeDevice())
	}
	return configureTunnel(ctx, name, dns, closeDevice, runDarwinCommand, splitRouteOwner, net.InterfaceByName, setTunnelDNS)
}

func configureTunnel(ctx context.Context, name string, dns []netip.Addr, closeDevice func() error, run func(context.Context, string, ...string) error, routeOwner func(netip.Prefix) (int, error), getInterface func(string) (*net.Interface, error), setDNS func(context.Context, string, []netip.Addr) (func() error, error)) (_ func() error, err error) {
	var clearDNS func() error
	cleanup := sync.OnceValue(func() error {
		var err error
		if clearDNS != nil {
			err = clearDNS()
		}
		return errors.Join(err, closeDevice())
	})
	defer func() {
		if err != nil {
			err = errors.Join(err, cleanup())
		}
	}()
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
	// Give Darwin a source address in each family; gVisor impersonates remote
	// addresses and does not need to own these addresses in its own stack.
	for _, args := range [][]string{
		{name, "inet", "198.18.0.1", "198.18.0.1", "netmask", "255.255.255.255"},
		{name, "inet6", "fd3d:6d69:7374::1", "prefixlen", "128"},
	} {
		// Once dispatched, let each mutation report its outcome even if setup is
		// canceled, so cancellation can't lose ownership of a partially added route.
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := run(context.WithoutCancel(ctx), "/sbin/ifconfig", append(slices.Clone(args), "alias")...); err != nil {
			return nil, err
		}
	}
	// Capture routes preserve physical defaults. XNU utun disconnect detaches
	// the interface; protocol detach purges routes by rt_ifp under the route
	// lock (if_rtproto_del/if_rtdel). Never delete by prefix.
	// https://github.com/apple-oss-distributions/xnu/blob/main/bsd/net/if_utun.c
	// https://github.com/apple-oss-distributions/xnu/blob/main/bsd/net/dlil_subr.c
	// https://github.com/apple-oss-distributions/xnu/blob/main/bsd/net/if.c
	iface, err := getInterface(name)
	if err != nil {
		return nil, err
	}
	// A lingering 0.0.0.0/1 or ::/1 route would intercept XNU's IP_BOUND_IF/IPV6_BOUND_IF
	// all-zero fallback lookup and break physical-uplink egress with ENETUNREACH.
	for _, dst := range legacyZeroHalves {
		index, err := routeOwner(netip.MustParsePrefix(dst))
		if err != nil {
			return nil, err
		}
		if index != 0 {
			return nil, fmt.Errorf("route %s already exists on %s", dst, conflictTarget(index))
		}
	}
	for _, dst := range captureRoutes {
		prefix := netip.MustParsePrefix(dst)
		family := "-inet"
		if prefix.Addr().Is6() {
			family = "-inet6"
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		index, err := routeOwner(prefix)
		if err != nil {
			return nil, err
		}
		if index != 0 {
			return nil, fmt.Errorf("route %s already exists on %s", prefix, conflictTarget(index))
		}
		if err := run(context.WithoutCancel(ctx), "/sbin/route", "-n", "add", family, dst, "-interface", name); err != nil {
			return nil, err
		}
		index, err = routeOwner(prefix)
		if err != nil {
			return nil, err
		}
		if index != iface.Index {
			return nil, fmt.Errorf("route %s not installed on %s", prefix, name)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	clearDNS, err = setDNS(ctx, name, dns)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return cleanup, nil
}

func conflictTarget(index int) string {
	if index > 0 {
		if iface, err := net.InterfaceByIndex(index); err == nil {
			return fmt.Sprintf("%s (interface %d)", iface.Name, index)
		}
	}
	return fmt.Sprintf("interface %d", index)
}

func runDarwinCommand(ctx context.Context, path string, args ...string) error {
	output, err := exec.CommandContext(ctx, path, args...).CombinedOutput()
	if err == nil && path == "/sbin/route" && !routeAcknowledged(string(output), args[1], args[len(args)-1]) {
		err = errors.New("routing socket did not acknowledge change")
	}
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", path, strings.Join(args, " "), err, strings.TrimSpace(string(output)))
	}
	return nil
}

func routeAcknowledged(output, command, iface string) bool {
	line := strings.TrimSpace(output)
	return !strings.Contains(line, "\n") && strings.HasPrefix(line, command+" net ") && strings.HasSuffix(line, ": gateway "+iface)
}

// Capture all routable IPv4 (outside 0.0.0.0/8) and IPv6 (outside ::/8) without
// matching 0.0.0.0 or ::, which XNU's IP_BOUND_IF/IPV6_BOUND_IF fallback looks up
// masklessly to find the unscoped physical default route.
var captureRoutes = [...]string{
	"1.0.0.0/8", "2.0.0.0/7", "4.0.0.0/6", "8.0.0.0/5",
	"16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/1",
	"100::/8", "200::/7", "400::/6", "800::/5",
	"1000::/4", "2000::/3", "4000::/2", "8000::/1",
}

var legacyZeroHalves = [...]string{"0.0.0.0/1", "::/1"}

// CheckTunnelRoutes checks the owned capture routes, not more-specific routes or DNS policy.
func CheckTunnelRoutes(name string) error {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	return checkTunnelRoutes(iface.Index, cachedRouteOwner(routeTable))
}

func checkTunnelRoutes(index int, owner func(netip.Prefix) (int, error)) error {
	for _, dst := range captureRoutes {
		actual, err := owner(netip.MustParsePrefix(dst))
		if err != nil {
			return err
		}
		if actual != index {
			return fmt.Errorf("route %s no longer belongs to utun index %d", dst, index)
		}
	}
	return nil
}

func routeOwnerFrom(fetch func(int) ([]route.Message, error), prefix netip.Prefix) (int, error) {
	family := unix.AF_INET
	if prefix.Addr().Is6() {
		family = unix.AF_INET6
	}
	messages, err := fetch(family)
	if err != nil {
		return 0, err
	}
	return exactRouteOwner(prefix, messages), nil
}

func splitRouteOwner(prefix netip.Prefix) (int, error) {
	return routeOwnerFrom(routeTable, prefix)
}

func cachedRouteOwner(fetch func(int) ([]route.Message, error)) func(netip.Prefix) (int, error) {
	tables := make(map[int][]route.Message, 2)
	return func(prefix netip.Prefix) (int, error) {
		return routeOwnerFrom(func(family int) ([]route.Message, error) {
			if messages, ok := tables[family]; ok {
				return messages, nil
			}
			messages, err := fetch(family)
			if err != nil {
				return nil, err
			}
			tables[family] = messages
			return messages, nil
		}, prefix)
	}
}

func exactRouteOwner(prefix netip.Prefix, messages []route.Message) int {
	addr := prefix.Addr()
	mask := net.CIDRMask(prefix.Bits(), addr.BitLen())
	owner := 0
	for _, msg := range messages {
		m, ok := msg.(*route.RouteMessage)
		if !ok || m.Flags&unix.RTF_IFSCOPE != 0 || len(m.Addrs) <= unix.RTAX_DST {
			continue
		}
		var dst, netmask netip.Addr
		switch d := m.Addrs[unix.RTAX_DST].(type) {
		case *route.Inet4Addr:
			dst = netip.AddrFrom4(d.IP)
		case *route.Inet6Addr:
			dst = netip.AddrFrom16(d.IP)
		}
		if dst != addr {
			continue
		}
		if m.Flags&unix.RTF_HOST != 0 {
			if prefix.Bits() != addr.BitLen() {
				continue
			}
		} else {
			if len(m.Addrs) <= unix.RTAX_NETMASK {
				continue
			}
			switch rmask := m.Addrs[unix.RTAX_NETMASK].(type) {
			case *route.Inet4Addr:
				netmask = netip.AddrFrom4(rmask.IP)
			case *route.Inet6Addr:
				netmask = netip.AddrFrom16(rmask.IP)
			}
			if !slices.Equal(netmask.AsSlice(), []byte(mask)) {
				continue
			}
		}
		if m.Flags&unix.RTF_UP == 0 || m.Flags&(unix.RTF_REJECT|unix.RTF_BLACKHOLE|unix.RTF_GATEWAY) != 0 {
			return -1
		}
		if m.Index == 0 || owner != 0 {
			return -1 // Exact prefix occupied, but no unique direct owner.
		}
		owner = m.Index
	}
	return owner
}

func routeTable(family int) ([]route.Message, error) {
	rib, err := route.FetchRIB(family, route.RIBTypeRoute, 0)
	if err != nil {
		return nil, err
	}
	return route.ParseRIB(route.RIBTypeRoute, rib)
}

type uplinkFamily struct {
	index                             int
	interfaceName, gateway, addresses string
}

// Uplink is comparable so a caller can tear down and reconnect when the
// physical default's interface, gateway or assigned addresses change.
// A family without a usable physical default never uses an unbound socket.
type Uplink struct{ v4, v6 uplinkFamily }

// Interface returns the physical interface name for a numeric destination.
func (u Uplink) Interface(addr netip.Addr) (string, error) {
	family := u.v6
	if addr.Is4() {
		family = u.v4
	}
	if !addr.IsValid() || family.index == 0 {
		return "", fmt.Errorf("no physical uplink for destination family")
	}
	return family.interfaceName, nil
}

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
	messages, err := routeTable(family)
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
