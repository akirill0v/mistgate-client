package netcfg

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
)

func fakeUtun(name string) (*net.Interface, error) { return &net.Interface{Index: 42, Name: name}, nil }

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

func TestRouteAcknowledgement(t *testing.T) {
	for _, a := range []struct {
		output string
		want   bool
	}{
		{"add net 0.0.0.0: gateway utun42\n", true},
		{"route: writing to routing socket: File exists\nadd net 0.0.0.0: gateway utun42: File exists\n", false},
		{"", false},
	} {
		if routeAcknowledged(a.output, "add", "utun42") != a.want {
			t.Errorf("unexpected acknowledgement: %q", a.output)
		}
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
	for _, scenario := range []string{"success", "invalid", "alias", "conflict", "DNS", "cancel"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			foreign := netip.MustParsePrefix("128.0.0.0/1")
			owners := map[netip.Prefix]int{}
			if scenario == "conflict" {
				owners[foreign] = 7
			}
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
				prefix := netip.MustParsePrefix(args[3])
				if owners[prefix] != 0 {
					t.Fatalf("touched existing route %s", prefix)
				}
				owners[prefix] = 42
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
				if !slices.Equal(got, dns) || name != "utun42" || len(owners) != 4 {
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
				if (scenario == "alias" || scenario == "DNS") && !errors.Is(err, fail) {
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
			if scenario == "conflict" {
				if owners[foreign] != 7 {
					t.Fatal(owners)
				}
				delete(owners, foreign)
			}
			if len(owners) != 0 {
				t.Fatal(owners)
			}
		})
	}
}
