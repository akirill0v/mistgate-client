package engine

import (
	"context"
	"errors"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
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
	done     chan struct{}
	closed   func()
	readFail chan struct{}
	writeErr error
}

func (*darwinFakeTun) Name() (string, error) { return "utun42", nil }
func (*darwinFakeTun) BatchSize() int        { return 1 }
func (t *darwinFakeTun) Read([][]byte, []int, int) (int, error) {
	select {
	case <-t.done:
		return 0, net.ErrClosed
	case <-t.readFail:
		return 0, errors.New("injected read failure")
	}
}
func (t *darwinFakeTun) Write([][]byte, int) (int, error) { return 0, t.writeErr }
func (t *darwinFakeTun) Close() error                     { t.closed(); close(t.done); return nil }

type darwinFakeOutbound struct{ fail bool }

func (o darwinFakeOutbound) DialTCP(_ context.Context, target netip.AddrPort) (net.Conn, error) {
	if o.fail || target.String() != "192.0.2.5:8443" {
		return nil, net.ErrClosed
	}
	left, right := net.Pipe()
	right.Close()
	return left, nil
}
func (darwinFakeOutbound) ListenUDP(context.Context) (packetFlow, error) { return nil, net.ErrClosed }

func TestDarwinRefusesUnsupportedKillSwitch(t *testing.T) {
	for _, test := range []struct {
		mode string
		hold bool
	}{{"while", false}, {"always", false}, {"off", true}} {
		r := NewReal(func() ([]profile.Profile, error) { t.Fatal("protected start accessed profiles"); return nil, nil }, func() settings.Settings { return settings.Settings{KillSwitch: test.mode} }, nil)
		r.ops = darwinOps{} // any tunnel or networking work is a test failure
		_, err := r.Start(context.Background(), Target{Hold: test.hold}, func(Step) { t.Fatal("protected start reported progress") })
		if ErrorCode(err) != "kill_switch_unsupported" || r.Hold() || r.run != nil {
			t.Errorf("mode %q, hold %t: %v", test.mode, test.hold, err)
		}
	}
}

func TestDarwinLifecycle(t *testing.T) {
	for _, mode := range []string{"disconnect", "setup error", "egress error", "uplink loss", "route loss", "read error", "write error"} {
		t.Run(mode, func(t *testing.T) {
			r := NewReal(func() ([]profile.Profile, error) {
				return []profile.Profile{{ID: "fake", Name: "fake", Protocol: "hysteria2", Verify: "192.0.2.5:8443"}}, nil
			}, func() settings.Settings { return settings.Settings{RouteMode: "all", KillSwitch: "off"} }, nil)
			var offline, routeLost atomic.Bool
			routeTick := make(chan struct{}, 2)
			readFail := make(chan struct{})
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
					return darwinFakeOutbound{fail: mode == "egress error"}, func() error {
						if life.Err() == nil {
							t.Error("lifetime not canceled before close")
						}
						order = append(order, "protocol")
						return nil
					}, nil
				},
				open: func(int) (tun.Device, error) {
					return &darwinFakeTun{done: make(chan struct{}), readFail: readFail, writeErr: errFake, closed: func() { order = append(order, "utun") }}, nil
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
				checkRoutes: func(name string) error {
					if name != "utun42" {
						t.Errorf("route check interface = %q, want utun42", name)
						return errFake
					}
					select {
					case routeTick <- struct{}{}:
					default:
					}
					if routeLost.Load() {
						return errFake
					}
					return nil
				},
			}
			ctx, cancel := context.WithCancel(context.Background())
			_, err := r.Start(ctx, Target{Server: "fake"}, nil)
			cancel()
			t.Cleanup(r.Stop)
			if mode == "setup error" {
				if ErrorCode(err) != "tunnel_failed" || !errors.Is(err, errFake) {
					t.Fatalf("start: %v", err)
				}
			} else if mode == "egress error" {
				if ErrorCode(err) != "verify_failed" {
					t.Fatalf("start: %v", err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if mode != "disconnect" {
					switch mode {
					case "uplink loss":
						offline.Store(true)
					case "route loss":
						routeLost.Store(true)
					case "read error":
						close(readFail)
					case "write error":
						b, _ := r.active()
						pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData([]byte{0x45})})
						var list stack.PacketBufferList
						list.PushBack(pkt)
						b.link.WritePackets(list)
						pkt.DecRef()
					}
					select {
					case <-r.Changed():
					case <-time.After(3 * time.Second):
						t.Fatal("no network change signal")
					}
				} else {
					<-routeTick // setup check
					select {
					case <-routeTick:
					case <-time.After(3 * time.Second):
						t.Fatal("no healthy watchdog tick")
					}
					if b, _ := r.active(); b == nil {
						t.Fatal("healthy watchdog dropped tunnel")
					}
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
