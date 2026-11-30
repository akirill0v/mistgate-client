package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"golang.org/x/net/dns/dnsmessage"
	"net"
	"net/netip"
	"os"
	"path/filepath"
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

func TestDarwinRefreshAutoRegionDetectsRegion(t *testing.T) {
	dataDir := t.TempDir()
	store, err := geo.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	var regionBody string
	for i := 0; i < 100; i++ {
		regionBody += fmt.Sprintf("198.18.0.%d/32\n", i)
	}
	regionBody += "203.0.113.7/32\n"
	if err := os.WriteFile(filepath.Join(dataDir, "geo", "ru.list"), []byte(regionBody), 0600); err != nil {
		t.Fatal(err)
	}
	conf := settings.Settings{RouteMode: "smart", RouteRegion: "auto"}
	r := NewReal(nil, func() settings.Settings { return conf }, store)
	r.ops.publicIP = func(context.Context) (netip.Addr, error) {
		return netip.MustParseAddr("203.0.113.7"), nil
	}
	done := make(chan struct{})
	r.RefreshAutoRegion(func() { close(done) })
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RefreshAutoRegion timed out")
	}
	routes := r.Routes(conf)
	if routes.Effective != "ru" || !routes.Available {
		t.Fatalf("Routes() = %+v, want Effective=ru Available=true", routes)
	}
	if got := r.EffectiveRoute(conf); got != "smart:ru" {
		t.Fatalf("EffectiveRoute() = %q, want smart:ru", got)
	}
	check := r.CheckSite(conf, "example.ru")
	if check.Route != geo.NameDirect || check.DNS != geo.NameDirect {
		t.Fatalf("CheckSite(example.ru) = %+v, want route=direct dns=direct", check)
	}
}

func TestDarwinRefreshAutoRegionFailureFallback(t *testing.T) {
	store, err := geo.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	conf := settings.Settings{RouteMode: "smart", RouteRegion: "auto"}
	r := NewReal(nil, func() settings.Settings { return conf }, store)
	r.ops.publicIP = func(context.Context) (netip.Addr, error) {
		return netip.Addr{}, errors.New("offline")
	}
	done := make(chan struct{})
	r.RefreshAutoRegion(func() { close(done) })
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RefreshAutoRegion timed out")
	}
	if got := r.EffectiveRoute(conf); got != "smart" {
		t.Fatalf("EffectiveRoute() = %q, want smart", got)
	}
	if got := r.Routes(conf).Effective; got != "none" {
		t.Fatalf("Routes().Effective = %q, want none", got)
	}
}

func TestDarwinDirectSiteAAAASuppressedWithoutIPv6(t *testing.T) {
	store, err := geo.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.SetRules(geo.Rules{
		VPN: geo.Selection{Sites: []string{"vpn.example"}},
	}); err != nil {
		t.Fatal(err)
	}
	conf := settings.Settings{RouteMode: "selected", RouteRegion: "none"}
	r := NewReal(nil, func() settings.Settings { return conf }, store)
	supports := func(a netip.Addr) bool { return a.Is4() }
	_, _, names := r.darwinRoutePolicy(profile.Profile{}, supports)

	query := dnsQuery(t, 0x4242, "direct.example", dnsmessage.TypeAAAA, dnsmessage.ClassINET)
	_, end, ok := dnsQuestion(query)
	if !ok {
		t.Fatal("dnsQuestion failed")
	}
	want := noData(bytes.Clone(query), end)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	app, local := net.Pipe()
	vpn := darwinDNSRecorder{ctx: ctx, target: make(chan netip.AddrPort, 1)}
	flow := udpFlow{
		local:        local,
		remote:       vpn,
		target:       netip.MustParseAddrPort("1.1.1.1:53"),
		ctx:          ctx,
		cancel:       cancel,
		names:        names,
		directFamily: supports,
		nameIsDirect: r.darwinNameIsDirect,
		noVPN6:       func() bool { return false },
		down:         new(atomic.Int64),
	}
	done := make(chan bool, 1)
	go func() {
		done <- flow.dnsPacket(bytes.Clone(query))
	}()
	_ = app.SetReadDeadline(time.Now().Add(time.Second))
	var reply [512]byte
	n, err := app.Read(reply[:])
	app.Close()
	local.Close()
	if !<-done || err != nil || !bytes.Equal(reply[:n], want) {
		t.Fatalf("direct AAAA suppression = %v, got %x, want %x", err, reply[:n], want)
	}
	select {
	case target := <-vpn.target:
		t.Fatalf("unexpected VPN DNS query to %s", target)
	default:
	}

	vpnQuery := dnsQuery(t, 0x4243, "vpn.example", dnsmessage.TypeAAAA, dnsmessage.ClassINET)
	app2, local2 := net.Pipe()
	flow2 := udpFlow{
		local:        local2,
		remote:       vpn,
		target:       netip.MustParseAddrPort("1.1.1.1:53"),
		ctx:          ctx,
		cancel:       cancel,
		names:        names,
		directFamily: supports,
		nameIsDirect: r.darwinNameIsDirect,
		noVPN6:       func() bool { return false },
		down:         new(atomic.Int64),
	}
	if handled := flow2.dnsPacket(bytes.Clone(vpnQuery)); handled {
		t.Fatal("VPN-routed AAAA was unexpectedly suppressed when noVPN6 is false")
	}
	app2.Close()
	local2.Close()
}
