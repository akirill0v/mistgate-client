package engine

import (
	"context"
	"errors"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"github.com/mistgate/mistgate-client/core/internal/netcfg"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mistgate/mistgate-client/core/internal/geo"
	"github.com/mistgate/mistgate-client/core/internal/profile"
	"github.com/mistgate/mistgate-client/core/internal/settings"
	"github.com/mistgate/mistgate-client/core/internal/stun"
)

type Real struct {
	geo                  *geo.Store
	load                 func() ([]profile.Profile, error)
	settings             func() settings.Settings
	AllowDest            func(netip.Addr) bool
	mu                   sync.Mutex
	run                  *darwinRun
	autoRegion           atomic.Pointer[string]
	autoRefreshing       bool
	autoRefreshAgain     bool
	autoRefreshCallbacks []func()
	changed              chan struct{}
	ops                  darwinOps
}

type darwinOps struct {
	uplink      func(context.Context) (netcfg.Uplink, error)
	connect     func(context.Context, context.Context, profile.Profile, netcfg.Uplink, []netip.Addr, int) (outbound, func() error, error)
	open        func(int) (tun.Device, error)
	configure   func(context.Context, string, []netip.Addr, func() error) (func() error, error)
	checkRoutes func(string) error
	publicIP    func(context.Context) (netip.Addr, error)
}
type darwinRun struct {
	ctx     context.Context
	cancel  context.CancelFunc
	done    chan struct{}
	profile profile.Profile
	bridge  *gvisorBridge
	out     outbound
}
type ownedDarwinTun struct {
	tun.Device
	closeDevice func() error
	fatal       chan error
}

func (t ownedDarwinTun) Close() error { return t.closeDevice() }

func (t ownedDarwinTun) failed(err error) {
	if err != nil {
		select {
		case t.fatal <- err:
		default:
		}
	}
}
func (t ownedDarwinTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := t.Device.Read(bufs, sizes, offset)
	t.failed(err)
	return n, err
}
func (t ownedDarwinTun) Write(bufs [][]byte, offset int) (int, error) {
	n, err := t.Device.Write(bufs, offset)
	if err == nil && n != len(bufs) {
		err = io.ErrShortWrite
	}
	t.failed(err)
	return n, err
}

func NewReal(load func() ([]profile.Profile, error), configured func() settings.Settings, geoStore *geo.Store, _ ...string) *Real {
	return &Real{
		load:     load,
		settings: configured,
		geo:      geoStore,
		changed:  make(chan struct{}, 1),
		ops: darwinOps{
			uplink:      netcfg.PhysicalUplink,
			connect:     connectDarwin,
			open:        openPacketUTun,
			configure:   netcfg.ConfigureTunnel,
			checkRoutes: netcfg.CheckTunnelRoutes,
			publicIP:    darwinPublicAddress,
		},
	}
}
func (r *Real) Start(ctx context.Context, target Target, report func(Step)) (info Info, err error) {
	configured := settings.Settings{KillSwitch: "off"}
	if r.settings != nil {
		configured = r.settings()
	}
	if target.Hold || configured.KillSwitch != "off" {
		return Info{}, failure("kill_switch_unsupported", "macOS kill switch is not available; no protection was applied")
	}
	r.mu.Lock()
	if r.run != nil {
		r.mu.Unlock()
		return Info{}, failure("tunnel_failed", "tunnel already running")
	}
	life, cancel := context.WithCancel(context.Background())
	run := &darwinRun{ctx: life, cancel: cancel, done: make(chan struct{})}
	r.run = run
	r.mu.Unlock()
	startup, endStartup := context.WithCancel(life)
	stop := context.AfterFunc(ctx, endStartup)
	defer endStartup()
	defer stop()
	var cleanup []func() error
	finish := func(notify bool) {
		notify = notify && life.Err() == nil
		cancel()
		for i := len(cleanup) - 1; i >= 0; i-- {
			if e := cleanup[i](); e != nil {
				slog.Warn("macOS tunnel cleanup failed", "error", e)
			}
		}
		r.mu.Lock()
		r.run = nil
		if notify {
			select {
			case r.changed <- struct{}{}:
			default:
			}
		}
		close(run.done)
		r.mu.Unlock()
	}
	defer func() {
		if err != nil {
			finish(false)
		}
	}()
	if r.load == nil {
		return Info{}, failure("no_profile", "no profiles")
	}
	profiles, err := r.load()
	if err != nil {
		return Info{}, err
	}
	p, ring, ok := profile.Ring(profiles, target.Server, target.Protocol, target.Sub, configured.Protocol, configured.Game)
	if !ok {
		return Info{}, failure("no_profile", "no matching profile")
	}
	if target.Server == "" || target.Server == "auto" {
		for _, candidate := range ring {
			if target.takes(candidate.ID) {
				p = candidate
				break
			}
		}
	}
	if err = startup.Err(); err != nil {
		return Info{}, err
	}
	step(report, StepResolve)
	uplink, err := r.ops.uplink(startup)
	if err != nil {
		return Info{}, &Failure{Code: "no_network", Err: err}
	}
	var awgDNS []netip.Addr
	mtu := configured.MTU
	if mtu == 0 {
		mtu = 1420
	}
	if p.AWG != nil {
		awgDNS = p.AWG.DNS
		mtu = min(mtu, p.AWG.MTU)
	}
	dns := tunnelDNS(configured.DNSAddrs(), awgDNS, p.PanelDNS, defaultTunnelDNS)
	step(report, StepHandshake)
	scopedLife := context.WithValue(life, uplinkKey{}, uplink)
	out, closeOut, err := r.ops.connect(context.WithValue(startup, uplinkKey{}, uplink), scopedLife, p, uplink, dns, mtu)
	if closeOut != nil {
		cleanup = append(cleanup, closeOut)
	}
	if err != nil {
		return Info{}, err
	}
	step(report, StepTunnel)
	raw, err := r.ops.open(mtu)
	if err != nil {
		return Info{}, err
	}
	closeTun := sync.OnceValue(raw.Close)
	cleanup = append(cleanup, closeTun)
	tunName, err := raw.Name()
	if err != nil {
		return Info{}, err
	}
	packetTun := ownedDarwinTun{raw, closeTun, make(chan error, 1)}
	r.geo.SetPanelSites(panelSites(p.PanelSplit), p.PanelBlockAds)
	cleanup = append(cleanup, func() error { r.geo.SetPanelSites(nil, false); return nil })
	var doh *dohResolver
	if darwinPanelDoH(p, configured.DNSAddrs()) {
		doh = newDoH(scopedLife, p.PanelDoH, p.PanelDoHIPs, out, dns[0])
		cleanup = append(cleanup, func() error { doh.close(); return nil })
	}
	supports := func(addr netip.Addr) bool { _, err := uplink.Interface(addr); return err == nil }
	shouldDirect, hasSites, names := r.darwinRoutePolicy(p, supports)
	var track *geo.Tracker
	if r.geo != nil {
		track = r.geo.Failures()
	}
	bridge, err := newGvisorBridge(scopedLife, packetTun, mtu, out, directOutbound{}, shouldDirect, hasSites, track, names, nil, doh, bridgePolicy{directFamily: supports, flowBlocks: r.darwinFlowBlocks, nameIsDirect: r.darwinNameIsDirect})
	if err != nil {
		return Info{}, err
	}
	cleanup = append(cleanup, func() error { bridge.Close(); return nil })
	clear, err := r.ops.configure(startup, tunName, dns, closeTun)
	if clear != nil {
		cleanup = append(cleanup, clear)
	}
	if err != nil {
		if startup.Err() != nil {
			return Info{}, startup.Err()
		}
		return Info{}, &Failure{Code: "tunnel_failed", Err: err}
	}
	step(report, StepVerify)
	if _, err := bridge.probe(startup, bridge.probeTargets(p.Verify), 5*time.Second); err != nil {
		if startup.Err() != nil {
			return Info{}, startup.Err()
		}
		return Info{}, failure("verify_failed", "verify tunnel connection: "+verifyReason(err))
	}
	select {
	case <-packetTun.fatal:
		return Info{}, failure("tunnel_failed", "utun packet I/O failed during setup")
	default:
	}
	if err := r.ops.checkRoutes(tunName); err != nil {
		return Info{}, &Failure{Code: "tunnel_failed", Err: err}
	}
	now, err := r.ops.uplink(startup)
	if err != nil {
		return Info{}, err
	}
	if now != uplink {
		return Info{}, failure("no_network", "physical network changed during setup")
	}
	if err := startup.Err(); err != nil {
		return Info{}, err
	}
	if !stop() && ctx.Err() != nil {
		return Info{}, ctx.Err()
	}
	r.mu.Lock()
	run.profile = p
	run.bridge = bridge
	run.out = out
	r.mu.Unlock()
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-life.Done():
				finish(false)
				return
			case <-packetTun.fatal:
			case <-ticker.C:
				now, err := r.ops.uplink(life)
				if err == nil && now == uplink && r.ops.checkRoutes(tunName) == nil {
					continue
				}
			}
			finish(true)
			return
		}
	}()
	name := p.Name
	if name == "" {
		name = p.ID
	}
	return Info{Server: name, ServerID: p.ID, Protocol: p.Protocol, Route: r.EffectiveRoute(r.routeSettings()), Purpose: p.Purpose}, nil
}
func (r *Real) Stop() {
	r.mu.Lock()
	run := r.run
	r.mu.Unlock()
	if run != nil {
		run.cancel()
		<-run.done
	}
}
func (r *Real) active() (*gvisorBridge, outbound) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.run == nil {
		return nil, nil
	}
	return r.run.bridge, r.run.out
}
func (*Real) Hold() bool         { return false }
func (*Real) SupportsHold() bool { return false }
func (*Real) Reapply()           {}
func (*Real) Stats() Traffic     { return Traffic{} }
func (r *Real) Received() uint64 {
	b, _ := r.active()
	if b == nil {
		return 0
	}
	return b.vpnRx.Load()
}
func (r *Real) Sent() uint64 {
	b, _ := r.active()
	if b == nil {
		return 0
	}
	return b.vpnTx.Load()
}
func (r *Real) Probe(ctx context.Context) error {
	b, _ := r.active()
	if b == nil {
		return ErrNoTunnel
	}
	for _, addr := range probeTargets("") {
		if target, err := netip.ParseAddrPort(addr); err == nil && b.reaches(ctx, target) == nil {
			return nil
		}
	}
	return errors.New("tunnel did not answer")
}
func (*Real) Proof(context.Context) string { return "" }
func (r *Real) Changed() <-chan struct{}   { return r.changed }
func (r *Real) Next(target Target, after string) (string, bool) {
	if r.load == nil {
		return "", false
	}
	profiles, err := r.load()
	if err != nil {
		return "", false
	}
	configured := r.settings()
	return profile.Next(profiles, target.Server, target.Protocol, target.Sub, configured.Protocol, configured.Game, after)
}

func (r *Real) Select(target Target) (Selection, bool) {
	if r.load == nil {
		return Selection{}, false
	}
	profiles, err := r.load()
	if err != nil {
		return Selection{}, false
	}
	configured := r.settings()
	home, ring, ok := profile.Ring(profiles, target.Server, target.Protocol, target.Sub, configured.Protocol, configured.Game)
	if !ok {
		return Selection{}, false
	}
	name := home.Name
	if name == "" {
		name = home.ID
	}
	selection := Selection{
		Home:  Info{Server: name, ServerID: home.ID, Protocol: home.Protocol, Purpose: home.Purpose},
		Order: make([]string, 0, len(ring)),
	}
	for _, p := range ring {
		selection.add(p)
	}
	for _, p := range profiles {
		if p.Sub == home.Sub && p.Purpose == profile.PurposeWhitelist {
			selection.Whitelist = p.ID
			break
		}
	}
	return selection, true
}

func (r *Real) Stale() bool {
	r.mu.Lock()
	run := r.run
	if run == nil || run.bridge == nil {
		r.mu.Unlock()
		return false
	}
	p := run.profile
	r.mu.Unlock()
	profiles, err := r.load()
	return err == nil && pathChanged(p, profiles)
}
func (*Real) Fastest(context.Context, Target, string) (string, bool) { return "", false }

func (*Real) Measure(context.Context, []string) (map[string]time.Duration, []string) { return nil, nil }

func (r *Real) DialVPN(ctx context.Context, host string, port uint16) (net.Conn, error) {
	r.mu.Lock()
	run := r.run
	r.mu.Unlock()
	if run == nil {
		return nil, ErrNoTunnel
	}
	r.mu.Lock()
	out := run.out
	r.mu.Unlock()
	var dial vpnDialer
	switch o := out.(type) {
	case hy2Outbound:
		dial = hy2Dialer(o)
	case vlessOutbound:
		dial = vlessDialer(o)
	case *ttOutbound:
		dial = ttDialer(o)
	case awgOutbound:
		dial = awgStackDialer(o.net, r.AllowDest)
	default:
		return nil, ErrNoTunnel
	}
	dialCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(run.ctx, cancel)
	defer stop()
	if run.ctx.Err() != nil {
		return nil, ErrNoTunnel
	}
	c, err := dial(dialCtx, host, port)
	if err != nil {
		return nil, err
	}
	return &runConn{Conn: c, stop: context.AfterFunc(run.ctx, func() { _ = c.Close() })}, nil
}
func (*Real) HomeAddr() string                                   { return "" }
func (*Real) RoutePath(settings.Settings, Target, string) string { return "" }
func resolveServerVia(ctx context.Context, resolver *net.Resolver, host string) (netip.Addr, error) {
	if err := ctx.Err(); err != nil {
		return netip.Addr{}, err
	}
	if address, err := netip.ParseAddr(host); err == nil {
		return address.Unmap(), nil
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addresses, err := resolver.LookupNetIP(lookupCtx, "ip", host)
	if err != nil || len(addresses) == 0 {
		return netip.Addr{}, errors.New("server lookup failed")
	}
	for _, address := range addresses {
		address = address.Unmap()
		if address.Is4() {
			return address, nil
		}
	}
	return addresses[0].Unmap(), nil
}

// AmneziaWG uses its configured tunnel DNS, not the panel DoH resolver.
func darwinPanelDoH(p profile.Profile, customDNS []netip.Addr) bool {
	return p.Protocol != "awg" && p.PanelDoH != "" && len(customDNS) == 0
}

func resolveDarwinEndpoint(ctx context.Context, u netcfg.Uplink, host string, port int) (netip.AddrPort, error) {
	if port <= 0 || port > 65535 {
		return netip.AddrPort{}, errors.New("invalid endpoint port")
	}
	resolver := &net.Resolver{PreferGo: true, Dial: (&net.Dialer{Control: u.Control}).DialContext}
	ip, err := resolveServerVia(ctx, resolver, host)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if _, err = u.Interface(ip); err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(ip, uint16(port)), nil
}

func resolveDarwinTTEndpoints(ctx context.Context, u netcfg.Uplink, p *profile.TrustTunnel) []netip.AddrPort {
	var endpoints []netip.AddrPort
	for _, address := range p.Addresses {
		host, port, e := net.SplitHostPort(address)
		if e != nil {
			continue
		}
		number, e := strconv.Atoi(port)
		if e != nil {
			continue
		}
		addr, e := resolveDarwinEndpoint(ctx, u, host, number)
		if e == nil {
			endpoints = append(endpoints, addr)
		}
	}
	return endpoints
}

func connectDarwin(ctx, lifetime context.Context, p profile.Profile, u netcfg.Uplink, dns []netip.Addr, mtu int) (outbound, func() error, error) {
	endpoint := func(host string, port int) (netip.AddrPort, error) {
		return resolveDarwinEndpoint(ctx, u, host, port)
	}
	switch p.Protocol {
	case "hysteria2":
		if p.Hy2 == nil {
			break
		}
		ap, err := endpoint(p.Hy2.Host, int(p.Hy2.Port))
		if err != nil {
			return nil, nil, err
		}
		c, err := startHy2Scoped(ctx, p.Hy2, ap, func() (socketControl, error) { return u.Control, nil }, true)
		if err != nil {
			return nil, nil, err
		}
		return hy2Outbound{c}, c.Close, nil
	case "vless":
		if p.VLESS == nil {
			break
		}
		ap, err := endpoint(p.VLESS.Host, int(p.VLESS.Port))
		if err != nil {
			return nil, nil, err
		}
		name, err := u.Interface(ap.Addr())
		if err != nil {
			return nil, nil, err
		}
		x, err := startVLESSScoped(ctx, p.VLESS, ap.Addr(), name, u.Control)
		if err != nil {
			return nil, nil, err
		}
		return vlessOutbound{x}, x.Close, nil
	case "awg":
		if p.AWG == nil {
			break
		}
		ap, err := endpoint(p.AWG.EndpointHost, int(p.AWG.EndpointPort))
		if err != nil {
			return nil, nil, err
		}
		ips := make([]netip.Addr, 0, len(p.AWG.Addresses))
		for _, a := range p.AWG.Addresses {
			ips = append(ips, a.Addr())
		}
		t, n, err := netstack.CreateNetTUN(ips, dns, mtu)
		if err != nil {
			return nil, nil, err
		}
		network := "udp4"
		if ap.Addr().Is6() {
			network = "udp6"
		}
		bind := &scopedAWGBind{network: network, listen: net.ListenConfig{Control: u.Control}}
		var awg *device.Device
		_, err = startAWGScoped(ctx, t, p.AWG, ap, bind, func(d *device.Device) bool { awg = d; return true })
		if err != nil {
			return nil, nil, err
		}
		return awgOutbound{n}, func() error { awg.Close(); return nil }, nil
	case "trusttunnel":
		if p.TT == nil {
			break
		}
		endpoints := resolveDarwinTTEndpoints(ctx, u, p.TT)
		if len(endpoints) == 0 {
			return nil, nil, errors.New("no TrustTunnel endpoints")
		}
		tt, err := startTTScoped(ctx, lifetime, p.TT, endpoints)
		if err != nil {
			return nil, nil, err
		}
		return tt, tt.Close, nil
	}
	return nil, nil, failure("no_profile", "unsupported or incomplete profile")
}

func (r *Real) autoRegionValue() string {
	if region := r.autoRegion.Load(); region != nil {
		return *region
	}
	return ""
}

func (r *Real) setAutoRegion(region string) { r.autoRegion.Store(&region) }

func (r *Real) RefreshAutoRegion(onChange func()) {
	configured := r.routeSettings()
	r.mu.Lock()
	if onChange != nil {
		r.autoRefreshCallbacks = append(r.autoRefreshCallbacks, onChange)
	}
	if r.autoRefreshing {
		r.autoRefreshAgain = true
		r.mu.Unlock()
		return
	}
	if configured.RouteMode != "smart" || !autoRoute(configured.RouteRegion) || r.autoRegionValue() != "" && r.autoRegionValue() != "none" {
		callbacks := r.autoRefreshCallbacks
		r.autoRefreshCallbacks = nil
		r.mu.Unlock()
		for _, callback := range callbacks {
			callback()
		}
		return
	}
	r.autoRefreshing = true
	r.mu.Unlock()
	go r.refreshAutoRegion()
}

func (r *Real) refreshAutoRegion() {
	for {
		configured := r.routeSettings()
		if configured.RouteMode == "smart" && autoRoute(configured.RouteRegion) {
			region := "none"
			if r.ops.publicIP != nil && r.geo != nil {
				if public, err := r.ops.publicIP(context.Background()); err == nil {
					if detected := r.geo.Detect(public, []string{"ru", "by", "kz", "cn", "ir", "tr"}); detected != "" {
						region = detected
					}
				}
			}
			r.setAutoRegion(region)
		}
		r.mu.Lock()
		if r.autoRefreshAgain {
			r.autoRefreshAgain = false
			r.mu.Unlock()
			continue
		}
		r.autoRefreshing = false
		callbacks := r.autoRefreshCallbacks
		r.autoRefreshCallbacks = nil
		r.mu.Unlock()
		for _, callback := range callbacks {
			callback()
		}
		return
	}
}

func autoRoute(region string) bool { return region == "" || region == "auto" }

func darwinPublicAddress(ctx context.Context) (netip.Addr, error) {
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	uplink, err := netcfg.PhysicalUplink(lookupCtx)
	if err != nil {
		return netip.Addr{}, err
	}
	resolver := &net.Resolver{PreferGo: true, Dial: (&net.Dialer{Control: uplink.Control}).DialContext}
	addresses, err := resolver.LookupNetIP(lookupCtx, "ip4", "stun.l.google.com")
	if err != nil {
		return netip.Addr{}, errors.New("cannot resolve STUN server")
	}
	var server netip.Addr
	for _, address := range addresses {
		address = address.Unmap()
		if address.Is4() {
			server = address
			break
		}
	}
	if !server.IsValid() {
		return netip.Addr{}, errors.New("STUN server has no IPv4 address")
	}
	if _, err := uplink.Interface(server); err != nil {
		return netip.Addr{}, errors.New("no physical route to STUN server")
	}
	listen := net.ListenConfig{Control: uplink.Control}
	conn, err := listen.ListenPacket(lookupCtx, "udp4", ":0")
	if err != nil {
		return netip.Addr{}, errors.New("cannot open physical STUN socket")
	}
	defer conn.Close()
	public, err := stun.Query(lookupCtx, conn, netip.AddrPortFrom(server, 19302), 2*time.Second)
	if err != nil {
		return netip.Addr{}, errors.New("STUN did not return an address")
	}
	return public, nil
}
