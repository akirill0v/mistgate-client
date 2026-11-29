package netcfg

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"testing"
)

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
					return record(ctx, add, args[3]+"@"+args[5])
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
			undo, err := configureTunnel(ctx, "utun42", dns, run, setDNS)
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
