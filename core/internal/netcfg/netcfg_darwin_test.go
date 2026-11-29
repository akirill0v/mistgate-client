package netcfg

import (
	"context"
	"errors"
	"maps"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func fakeUtun(name string) (*net.Interface, error) { return &net.Interface{Index: 42, Name: name}, nil }

func TestDarwinCaptureRoutesCoverage(t *testing.T) {
	if len(captureRoutes) != 16 {
		t.Fatalf("captureRoutes len = %d, want 16", len(captureRoutes))
	}

	var v4, v6 []netip.Prefix
	for _, raw := range captureRoutes {
		p, err := netip.ParsePrefix(raw)
		if err != nil || p != p.Masked() || p.String() != raw {
			t.Fatalf("non-canonical capture route %q (%v)", raw, err)
		}
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	if len(v4) != 8 || len(v6) != 8 {
		t.Fatalf("family counts = (%d, %d), want (8, 8)", len(v4), len(v6))
	}

	checkFamily := func(name string, prefixes []netip.Prefix, width, excludedBits uint) {
		t.Helper()
		covered := new(big.Int)
		for i, p := range prefixes {
			for _, q := range prefixes[:i] {
				if p.Overlaps(q) {
					t.Fatalf("%s overlapping capture prefixes %v and %v", name, p, q)
				}
			}
			covered.Add(covered, new(big.Int).Lsh(big.NewInt(1), width-uint(p.Bits())))
		}
		want := new(big.Int).Lsh(big.NewInt(1), width)
		want.Sub(want, new(big.Int).Lsh(big.NewInt(1), excludedBits))
		if covered.Cmp(want) != 0 {
			t.Fatalf("%s cover size = %s, want %s", name, covered, want)
		}
	}
	checkFamily("ipv4", v4, 32, 24)
	checkFamily("ipv6", v6, 128, 120)

	matchesCapture := func(s string) bool {
		addr := netip.MustParseAddr(s)
		for _, raw := range captureRoutes {
			if netip.MustParsePrefix(raw).Contains(addr) {
				return true
			}
		}
		return false
	}
	for _, excluded := range []string{"0.0.0.0", "::", "::1"} {
		if matchesCapture(excluded) {
			t.Errorf("excluded address %s matched captureRoutes", excluded)
		}
	}
	for _, captured := range []string{
		"1.1.1.1", "8.8.8.8", "10.0.0.1", "192.168.1.1", "255.255.255.254",
		"2001:4860:4860::8888", "2606:4700:4700::1111", "fd3d:6d69:7374::1",
	} {
		if !matchesCapture(captured) {
			t.Errorf("target address %s did not match captureRoutes", captured)
		}
	}
}

func TestCheckTunnelRoutes(t *testing.T) {
	bad := netip.MustParsePrefix("8000::/1")
	for _, got := range []int{42, 0, 7, -1} {
		err := checkTunnelRoutes(42, func(p netip.Prefix) (int, error) {
			if p == bad {
				return got, nil
			}
			return 42, nil
		})
		if (err == nil) != (got == 42) {
			t.Errorf("owner %d: %v", got, err)
		}
	}
}

func TestCachedRouteOwner(t *testing.T) {
	calls := map[int]int{}
	owner := cachedRouteOwner(func(family int) ([]route.Message, error) {
		calls[family]++
		return nil, nil
	})
	for _, raw := range captureRoutes {
		if _, err := owner(netip.MustParsePrefix(raw)); err != nil {
			t.Fatal(err)
		}
	}
	if calls[unix.AF_INET] != 1 || calls[unix.AF_INET6] != 1 {
		t.Fatalf("fetch counts = %v, want 1 per family", calls)
	}
}

func TestRouteAcknowledgement(t *testing.T) {
	for _, a := range []struct {
		output string
		want   bool
	}{
		{"add net 1.0.0.0: gateway utun42\n", true},
		{"route: writing to routing socket: File exists\nadd net 1.0.0.0: gateway utun42: File exists\n", false},
		{"", false},
	} {
		if routeAcknowledged(a.output, "add", "utun42") != a.want {
			t.Errorf("unexpected acknowledgement: %q", a.output)
		}
	}
}

func TestExactRouteOwner(t *testing.T) {
	p := netip.MustParsePrefix("1.0.0.0/8")
	m := &route.RouteMessage{
		Index: 42,
		Flags: unix.RTF_UP,
		Addrs: []route.Addr{
			unix.RTAX_DST:     &route.Inet4Addr{IP: p.Addr().As4()},
			unix.RTAX_NETMASK: &route.Inet4Addr{IP: [4]byte{255, 0, 0, 0}},
		},
	}
	for _, tc := range []struct {
		flags int
		want  int
	}{
		{unix.RTF_UP, 42},
		{unix.RTF_UP | unix.RTF_GATEWAY, -1},
		{unix.RTF_UP | unix.RTF_IFSCOPE, 0},
	} {
		m.Flags = tc.flags
		if got := exactRouteOwner(p, []route.Message{m}); got != tc.want {
			t.Errorf("flags %x: got %d, want %d", tc.flags, got, tc.want)
		}
	}
	m.Flags = unix.RTF_UP
	dup := &route.RouteMessage{
		Index: 43,
		Flags: unix.RTF_UP,
		Addrs: []route.Addr{
			unix.RTAX_DST:     &route.Inet4Addr{IP: p.Addr().As4()},
			unix.RTAX_NETMASK: &route.Inet4Addr{IP: [4]byte{255, 0, 0, 0}},
		},
	}
	if got := exactRouteOwner(p, []route.Message{m, dup}); got != -1 {
		t.Errorf("duplicate exact prefix: got %d, want -1", got)
	}
	m.Addrs[unix.RTAX_NETMASK] = &route.Inet4Addr{IP: [4]byte{254, 0, 0, 0}}
	if got := exactRouteOwner(p, []route.Message{m}); got != 0 {
		t.Errorf("different mask: got %d, want absent", got)
	}
}

func TestUplinkFailsClosedOnMissingFamily(t *testing.T) {
	u := Uplink{v4: uplinkFamily{index: 1}}
	for _, network := range []string{"tcp6", "udp6", "udp"} {
		if err := u.Control(network, "", nil); err == nil {
			t.Fatalf("unscoped %s socket", network)
		}
	}
}

func TestTunnelTransaction(t *testing.T) {
	dns := []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	for _, scenario := range []string{"success", "invalid", "alias", "legacy-conflict", "conflict", "partial-add", "DNS", "cancel"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			foreign := netip.MustParsePrefix("128.0.0.0/1")
			legacy := netip.MustParsePrefix("0.0.0.0/1")
			owners := map[netip.Prefix]int{netip.MustParsePrefix("0.0.0.0/0"): 7, netip.MustParsePrefix("::/0"): 8, netip.MustParsePrefix("::1/128"): 9}
			if scenario == "conflict" {
				owners[foreign] = 7
			}
			if scenario == "legacy-conflict" {
				owners[legacy] = 7
			}
			wantOwners := maps.Clone(owners)
			adds := 0
			fail := errors.New("injected setup failure")
			closeErr := errors.New("injected close error")
			var cleanupOrder []string
			run := func(_ context.Context, path string, args ...string) error {
				if path == "/sbin/ifconfig" && args[len(args)-1] == "alias" {
					if scenario == "alias" {
						return fail
					}
					return nil
				}
				if path != "/sbin/route" || args[1] != "add" {
					t.Fatalf("unexpected command %s %v", path, args)
				}
				dst := args[3]
				prefix := netip.MustParsePrefix(dst)
				if dst != captureRoutes[adds] {
					t.Fatalf("wrong route add: %v", args)
				}
				if owners[prefix] != 0 {
					t.Fatalf("touched existing route %s", prefix)
				}
				owners[prefix] = 42
				adds++
				if scenario == "partial-add" && adds == 2 {
					return fail
				}
				return nil
			}
			closeDevice := func() error {
				cleanupOrder = append(cleanupOrder, "close")
				for prefix, owner := range owners {
					if owner == 42 {
						delete(owners, prefix)
					}
				}
				return closeErr
			}
			setDNS := func(_ context.Context, name string, got []netip.Addr) (func() error, error) {
				wantAdds := len(captureRoutes)
				if !slices.Equal(got, dns) || name != "utun42" || adds != wantAdds || len(owners) != wantAdds+len(wantOwners) {
					t.Fatal(name, got, owners)
				}
				if scenario == "DNS" {
					return nil, fail
				}
				if scenario == "cancel" {
					cancel()
				}
				return func() error { cleanupOrder = append(cleanupOrder, "DNS"); return nil }, nil
			}
			name := "utun42"
			if scenario == "invalid" {
				name = "en0"
			}
			cleanup, err := configureTunnel(ctx, name, dns, closeDevice, run, func(p netip.Prefix) (int, error) { return owners[p], nil }, fakeUtun, setDNS)
			if scenario == "success" {
				if err != nil || cleanup == nil || len(cleanupOrder) != 0 {
					t.Fatal(err, cleanupOrder)
				}
				if !errors.Is(cleanup(), closeErr) || !errors.Is(cleanup(), closeErr) {
					t.Fatal("missing close error")
				}
			} else {
				if cleanup != nil || !errors.Is(err, closeErr) {
					t.Fatal(err)
				}
				if (scenario == "alias" || scenario == "DNS" || scenario == "partial-add") && !errors.Is(err, fail) {
					t.Fatal(err)
				}
				if scenario == "cancel" && !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
			}
			want := []string{"close"}
			if scenario == "success" || scenario == "cancel" {
				want = []string{"DNS", "close"}
			}
			if !slices.Equal(cleanupOrder, want) {
				t.Fatal(cleanupOrder)
			}
			if !maps.Equal(owners, wantOwners) {
				t.Fatalf("remaining routes = %v, want %v", owners, wantOwners)
			}
		})
	}
}
