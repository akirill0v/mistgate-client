package engine

import (
	"bytes"
	"context"
	"golang.org/x/net/dns/dnsmessage"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mistgate/mistgate-client/core/internal/geo"
	"github.com/mistgate/mistgate-client/core/internal/profile"
	"github.com/mistgate/mistgate-client/core/internal/settings"
)

func TestDarwinPanelDoHPolicy(t *testing.T) {
	for _, protocol := range []string{"awg", "hysteria2", "vless", "trusttunnel"} {
		p := profile.Profile{Protocol: protocol, PanelDoH: "https://example.org/dns-query"}
		if got := darwinPanelDoH(p, nil); got != (protocol != "awg") {
			t.Errorf("%s panel DoH = %t", protocol, got)
		}
		if darwinPanelDoH(p, []netip.Addr{netip.MustParseAddr("192.0.2.1")}) {
			t.Errorf("%s overrode custom DNS", protocol)
		}
		p.PanelDoH = ""
		if darwinPanelDoH(p, nil) {
			t.Errorf("%s enabled an absent resolver", protocol)
		}
	}
}

func TestDarwinFlowBlockingDoesNotChangeDNSPolicy(t *testing.T) {
	conf := settings.Settings{RouteMode: "all"}
	r := NewReal(nil, func() settings.Settings { return conf }, nil)
	b := gvisorBridge{names: func(string) (bool, netip.AddrPort) { return true, netip.AddrPort{} }, flowBlocks: r.darwinFlowBlocks}
	query := dnsQuery(t, 1, "ads.example.org", dnsmessage.TypeA, dnsmessage.ClassINET)
	_, end, _ := dnsQuestion(query)
	want := blockedAnswer(bytes.Clone(query), end)
	for _, mode := range []string{"all", "smart", "selected"} {
		conf.RouteMode = mode
		if got := b.blocksFlowName("ads.example.org"); got != (mode != "all") {
			t.Errorf("%s flow block=%t", mode, got)
		}
		app, local := net.Pipe()
		done := make(chan bool, 1)
		go func() {
			f := udpFlow{local: local, names: b.names}
			done <- f.dnsPacket(bytes.Clone(query))
		}()
		_ = app.SetReadDeadline(time.Now().Add(time.Second))
		var reply [512]byte
		n, err := app.Read(reply[:])
		app.Close()
		local.Close()
		if !<-done || err != nil || !bytes.Equal(reply[:n], want) {
			t.Fatalf("%s DNS block: %v", mode, err)
		}
	}
}

func TestDarwinLiveDestinationPolicy(t *testing.T) {
	conf := settings.Settings{RouteMode: "all", RouteRegion: "auto"}
	r := NewReal(nil, func() settings.Settings { return conf }, nil)
	p := profile.Profile{Verify: "192.0.2.5:443", PanelSplit: []profile.DNSSplit{{Suffixes: []string{"example.org"}, Servers: []netip.Addr{netip.MustParseAddr("2001:4860:4860::8888")}}}}
	v6 := false
	supports := func(a netip.Addr) bool { return a.Is4() || v6 }
	direct, _, name := r.darwinRoutePolicy(p, supports)
	vpn, bypass := darwinFakeOutbound{}, darwinFakeOutbound{}
	for _, mode := range []string{"all", "smart", "selected"} {
		conf.RouteMode = mode
		if got := r.EffectiveRoute(conf); got != mode {
			t.Fatalf("mode %s reported %s", mode, got)
		}
		for _, target := range []string{"8.8.4.4:443", "[2606:4700:4700::1001]:443", "192.0.2.5:443", "8.8.4.4:53"} {
			dst := netip.MustParseAddrPort(target)
			for _, has6 := range []bool{false, true} {
				v6 = has6
				_, got := selectOutbound(dst, "", nil, direct, appNone, vpn, bypass, supports)
				want := geo.ViaVPN
				if mode == "selected" && target != "192.0.2.5:443" && dst.Port() != 53 && supports(dst.Addr()) {
					want = geo.ViaDirect
				}
				if got != want {
					t.Fatalf("%s %s IPv6=%v: got %v, want %v", mode, target, has6, got, want)
				}
			}
		}
		for _, has6 := range []bool{false, true} {
			v6 = has6
			_, resolver := name("a.example.org")
			if resolver.IsValid() != (mode == "selected" && has6) {
				t.Fatalf("%s IPv6=%v: resolver %s", mode, has6, resolver)
			}
		}
	}
}

type darwinDNSRecorder struct {
	packetFlow
	ctx    context.Context
	target chan netip.AddrPort
}

func (f darwinDNSRecorder) WriteTo(_ []byte, target netip.AddrPort) error {
	f.target <- target
	return nil
}
func (f darwinDNSRecorder) ReadFrom() ([]byte, netip.AddrPort, error) {
	<-f.ctx.Done()
	return nil, netip.AddrPort{}, f.ctx.Err()
}
func (f darwinDNSRecorder) Close() error { return nil }

func TestDarwinDirectDNSFallsBackToVPN(t *testing.T) {
	r := NewReal(nil, func() settings.Settings { return settings.Settings{RouteMode: "selected"} }, nil)
	_, _, names := r.darwinRoutePolicy(profile.Profile{PanelSplit: []profile.DNSSplit{{Suffixes: []string{"example.org"}, Servers: []netip.Addr{netip.MustParseAddr("9.9.9.9")}}}}, func(a netip.Addr) bool { return a.Is4() })
	if _, addr := names("example.org"); addr.String() != "9.9.9.9:53" {
		t.Fatalf("regional resolver = %s", addr)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	app, local := net.Pipe()
	defer app.Close()
	vpn := darwinDNSRecorder{ctx: ctx, target: make(chan netip.AddrPort, 1)}
	target := netip.MustParseAddrPort("1.1.1.1:53")
	flow := udpFlow{local: local, remote: vpn, target: target, ctx: ctx, cancel: cancel, names: names, direct: darwinFakeOutbound{}, down: new(atomic.Int64)}
	flow.lastActivity.Store(time.Now().UnixNano())
	done := make(chan struct{})
	go func() { defer close(done); flow.run() }()
	defer func() { cancel(); <-done }()
	_ = app.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := app.Write(dnsQuery(t, 1, "example.org", dnsmessage.TypeA, dnsmessage.ClassINET)); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-vpn.target:
		if got != target {
			t.Fatalf("fallback target %s", got)
		}
	case <-time.After(time.Second):
		t.Fatal("no VPN fallback")
	}
}
