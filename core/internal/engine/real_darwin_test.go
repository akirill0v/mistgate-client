package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/mistgate/mistgate-client/core/internal/netcfg"
	"github.com/mistgate/mistgate-client/core/internal/profile"
	"github.com/mistgate/mistgate-client/core/internal/settings"
)

type darwinFakeTun struct {
	tun.Device
	done   chan struct{}
	closed func()
}

func (*darwinFakeTun) Name() (string, error)                    { return "utun42", nil }
func (*darwinFakeTun) BatchSize() int                           { return 1 }
func (t *darwinFakeTun) Read([][]byte, []int, int) (int, error) { <-t.done; return 0, net.ErrClosed }
func (t *darwinFakeTun) Close() error                           { t.closed(); close(t.done); return nil }

type darwinFakeOutbound struct{}

func (darwinFakeOutbound) DialTCP(context.Context, netip.AddrPort) (net.Conn, error) {
	return nil, net.ErrClosed
}
func (darwinFakeOutbound) ListenUDP(context.Context) (packetFlow, error) { return nil, net.ErrClosed }

func TestDarwinLifecycle(t *testing.T) {
	for _, mode := range []string{"disconnect", "setup error", "uplink loss"} {
		t.Run(mode, func(t *testing.T) {
			r := NewReal(func() ([]profile.Profile, error) {
				return []profile.Profile{{ID: "fake", Name: "fake", Protocol: "hysteria2"}}, nil
			}, func() settings.Settings { return settings.Settings{RouteMode: "all"} }, nil)
			var offline atomic.Bool
			var order []string
			errFake := errors.New("injected failure")
			r.ops = darwinOps{
				uplink: func(context.Context) (netcfg.Uplink, error) {
					if offline.Load() {
						return netcfg.Uplink{}, errFake
					}
					return netcfg.Uplink{}, nil
				},
				connect: func(_ context.Context, life context.Context, _ profile.Profile, _ netcfg.Uplink, _ []netip.Addr, _ int) (outbound, func() error, error) {
					return darwinFakeOutbound{}, func() error {
						if life.Err() == nil {
							t.Error("lifetime not canceled before close")
						}
						order = append(order, "protocol")
						return nil
					}, nil
				},
				open: func(int) (tun.Device, error) {
					return &darwinFakeTun{done: make(chan struct{}), closed: func() { order = append(order, "utun") }}, nil
				},
				configure: func(_ context.Context, name string, dns []netip.Addr, closeTun func() error) (func() error, error) {
					if name != "utun42" || len(dns) == 0 {
						t.Error("expected owned utun and DNS")
					}
					clear := func() error { order = append(order, "DNS"); return closeTun() }
					if mode == "setup error" {
						return nil, errors.Join(errFake, clear())
					}
					return clear, nil
				},
			}
			ctx, cancel := context.WithCancel(context.Background())
			_, err := r.Start(ctx, Target{Server: "fake"}, nil)
			cancel()
			t.Cleanup(r.Stop)
			if mode == "setup error" {
				if !errors.Is(err, errFake) {
					t.Fatalf("start: %v", err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if mode == "uplink loss" {
					offline.Store(true)
					select {
					case <-r.Changed():
					case <-time.After(3 * time.Second):
						t.Fatal("no network change signal")
					}
				} else {
					r.Stop()
				}
			}
			if !slices.Equal(order, []string{"DNS", "utun", "protocol"}) {
				t.Fatalf("cleanup order %v", order)
			}
			if _, err := r.DialVPN(context.Background(), "must-not-resolve.invalid", 443); !errors.Is(err, ErrNoTunnel) {
				t.Fatalf("closed tunnel dial: %v", err)
			}
		})
	}
}
