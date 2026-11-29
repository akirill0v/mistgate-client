package netcfg

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"testing"
)

func fakeUtun(name string) (*net.Interface, error) { return &net.Interface{Index: 42, Name: name}, nil }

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

func TestRouteConflictAndDeleteRetry(t *testing.T) {
	for _, replace := range []bool{false, true} {
		first, second := netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1")
		owners := map[netip.Prefix]int{second: 7}
		failed := errors.New("failed to delete owned route")
		deletes := 0
		run := func(_ context.Context, path string, args ...string) error {
			if path != "/sbin/route" {
				return nil
			}
			prefix := netip.MustParsePrefix(args[3])
			if prefix != first {
				t.Fatalf("touched pre-existing route: %s", prefix)
			}
			if args[1] == "add" {
				owners[prefix] = 42
				return nil
			}
			deletes++
			if deletes == 1 {
				return failed
			}
			delete(owners, prefix)
			return nil
		}
		dns := []netip.Addr{netip.MustParseAddr("1.1.1.1")}
		cleanup, err := configureTunnel(context.Background(), "utun42", dns, run, func(p netip.Prefix) (int, error) { return owners[p], nil }, fakeUtun, nil)
		if cleanup == nil || !errors.Is(err, failed) {
			t.Fatal(err)
		}
		if replace {
			owners[first] = 17
		}
		if err := cleanup(); err != nil {
			t.Fatal(err)
		}
		if owners[second] != 7 || (replace && (owners[first] != 17 || deletes != 1)) || (!replace && (owners[first] != 0 || deletes != 2)) {
			t.Fatalf("cleanup touched foreign route or failed to retry: %v (deletes %d)", owners, deletes)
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
	for _, failAt := range []int{0, 1, 4, 7} {
		t.Run(fmt.Sprint(failAt), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var added, removed []string
			count := 0
			owners := map[netip.Prefix]int{}
			fail := errors.New("injected failure")
			record := func(ctx context.Context, add bool, resource string) error {
				if add {
					count++
					if count == failAt {
						cancel()
						return fail
					}
					added = append(added, resource)
				} else {
					if ctx.Err() != nil {
						t.Error("cleanup inherited canceled setup context")
					}
					removed = append(removed, resource)
				}
				return nil
			}
			run := func(ctx context.Context, path string, args ...string) error {
				add := args[1] == "add" || args[len(args)-1] == "alias"
				if path == "/sbin/route" {
					if err := record(ctx, add, args[3]+"@"+args[5]); err != nil {
						return err
					}
					prefix := netip.MustParsePrefix(args[3])
					if add {
						owners[prefix] = 42
					} else {
						delete(owners, prefix)
					}
					return nil
				}
				return record(ctx, add, args[2]+"@"+args[0])
			}
			setDNS := func(ctx context.Context, name string, got []netip.Addr) (func() error, error) {
				if !reflect.DeepEqual(got, dns) || name != "utun42" {
					t.Fatal(name, got)
				}
				if err := record(ctx, true, "DNS"); err != nil {
					return nil, err
				}
				return func() error { return record(context.Background(), false, "DNS") }, nil
			}
			undo, err := configureTunnel(ctx, "utun42", dns, run, func(p netip.Prefix) (int, error) { return owners[p], nil }, fakeUtun, setDNS)
			if failAt != 0 {
				if !errors.Is(err, fail) {
					t.Fatal(err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				cancel()
				if err := undo(); err != nil {
					t.Fatal(err)
				}
				if err := undo(); err != nil {
					t.Fatal(err)
				}
			}
			want := 7
			if failAt != 0 {
				want = failAt - 1
			}
			expected := []string{"198.18.0.1@utun42", "fd3d:6d69:7374::1@utun42", "0.0.0.0/1@utun42", "128.0.0.0/1@utun42", "::/1@utun42", "8000::/1@utun42", "DNS"}
			if !slices.Equal(added, expected[:want]) {
				t.Fatalf("added %v", added)
			}
			slices.Reverse(added)
			if !slices.Equal(added, removed) {
				t.Fatalf("added %v removed %v want %d", added, removed, want)
			}
		})
	}
}
