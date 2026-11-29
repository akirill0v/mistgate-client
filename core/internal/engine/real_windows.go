//go:build windows

package engine

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"github.com/apernet/hysteria/core/v2/client"
	coreerrs "github.com/apernet/hysteria/core/v2/errors"
	"github.com/mistgate/mistgate-client/core/internal/diag"
	"github.com/mistgate/mistgate-client/core/internal/firewall"
	"github.com/mistgate/mistgate-client/core/internal/geo"
	"github.com/mistgate/mistgate-client/core/internal/netcfg"
	"github.com/mistgate/mistgate-client/core/internal/profile"
	"github.com/mistgate/mistgate-client/core/internal/settings"
	"github.com/mistgate/mistgate-client/core/internal/stun"
	ttclient "github.com/mistgate/mistgate-client/core/internal/trusttunnel"
	"github.com/mistgate/mistgate-client/core/internal/xray"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

var killSwitchWarning sync.Once

type Real struct {
	load        func() ([]profile.Profile, error)
	getSettings func() settings.Settings
	geo         *geo.Store
	verify      string

	lifecycle            sync.Mutex
	mu                   sync.Mutex
	gatewayMu            sync.Mutex
	current              *realRun
	resolved             map[string]netip.Addr
	autoRegion           atomic.Pointer[string] // read by every flow's routing, so not under mu (setFirewall holds mu for a whole transaction)
	autoRefreshing       bool
	autoRefreshAgain     bool
	autoRefreshCallbacks []func()
	changed              chan struct{}
	interfaceChanges     chan struct{}
	routeCB              *winipcfg.RouteChangeCallback
	interfaceCB          *winipcfg.InterfaceChangeCallback
	gatewayInterfaces    map[winipcfg.LUID]struct{}
	panelSplit           atomic.Pointer[[]profile.DNSSplit] // the panel's regional resolvers of the profile last started

	// AllowDest, when set before the first connect, vets the addresses a name resolves to inside DialVPN.
	AllowDest func(netip.Addr) bool
}

type realRun struct {
	ctx     context.Context // ends with the run: connections made by DialVPN end with it
	dial    vpnDialer       // set when the tunnel is verified, nil before
	cancel  context.CancelFunc
	tunnel  *realTunnel
	hold    bool
	verify  string
	probeIP netip.Addr
	rtt     time.Duration
	awgID   string          // the AmneziaWG profile in use (empty for Hysteria2): nothing else may handshake with its key
	awgKey  string          // the fingerprint of that key: a profile with the same key is as much in use
	profile profile.Profile // what the tunnel was built from, as the subscriptions gave it (Stale compares it)
	luid    uint64
	dns     []netip.Addr

	lastRX      uint64
	lastTX      uint64
	lastStatsAt time.Time
}

type realTunnel struct {
	mu      sync.Mutex
	closed  bool
	noIPv6  bool // the panel's word for this path, set before the bridge exists
	adapter *netcfg.Adapter
	client  client.Client
	vless   *xray.Instance
	tt      *ttOutbound
	bridge  *gvisorBridge
	awg     *device.Device
}

func NewReal(load func() ([]profile.Profile, error), getSettings func() settings.Settings, geoStore *geo.Store, verifyOverride ...string) *Real {
	verify := ""
	if len(verifyOverride) != 0 {
		verify = verifyOverride[0]
	}
	r := &Real{
		load:              load,
		getSettings:       getSettings,
		geo:               geoStore,
		verify:            verify,
		resolved:          make(map[string]netip.Addr),
		changed:           make(chan struct{}, 1),
		interfaceChanges:  make(chan struct{}, 1),
		gatewayInterfaces: make(map[winipcfg.LUID]struct{}),
	}
	diag.LiveAWG = func() (string, string, time.Duration) {
		r.mu.Lock()
		defer r.mu.Unlock()
		if run := r.current; run != nil && run.probeIP.IsValid() {
			return run.awgID, run.awgKey, run.rtt
		}
		return "", "", 0
	}
	if gateways, err := ipv4GatewayInterfaces(); err == nil {
		r.gatewayInterfaces = gateways
	}
	callback, err := winipcfg.RegisterRouteChangeCallback(func(_ winipcfg.MibNotificationType, route *winipcfg.MibIPforwardRow2) {
		netcfg.InvalidateRoutes() // any route: direct flows read the table from a cache
		if route == nil || route.DestinationPrefix.Prefix().Bits() != 0 {
			return
		}
		if !r.isTunnelInterface(route.InterfaceLUID) {
			r.signalChange()
		}
	})
	if err != nil {
		slog.Warn("route change monitor unavailable")
	} else {
		r.routeCB = callback
	}
	interfaceCallback, err := winipcfg.RegisterInterfaceChangeCallback(func(_ winipcfg.MibNotificationType, iface *winipcfg.MibIPInterfaceRow) {
		netcfg.InvalidateRoutes()
		if iface == nil || iface.Family != windows.AF_INET {
			return
		}
		r.gatewayMu.Lock()
		defer r.gatewayMu.Unlock()
		gateways, err := ipv4GatewayInterfaces()
		if err != nil {
			return
		}
		r.mu.Lock()
		changedGateway := false
		tunnelLUID := uint64(0)
		if r.current != nil {
			if adapter := r.current.tunnel.adapterSnapshot(); adapter != nil {
				tunnelLUID = adapter.LUID()
			}
		}
		for luid := range r.gatewayInterfaces {
			if luid != winipcfg.LUID(tunnelLUID) {
				if _, exists := gateways[luid]; !exists {
					changedGateway = true
				}
			}
		}
		for luid := range gateways {
			if luid != winipcfg.LUID(tunnelLUID) {
				if _, exists := r.gatewayInterfaces[luid]; !exists {
					changedGateway = true
				}
			}
		}
		_, hadGateway := r.gatewayInterfaces[iface.InterfaceLUID]
		_, hasGateway := gateways[iface.InterfaceLUID]
		r.gatewayInterfaces = gateways
		isTunnel := tunnelLUID != 0 && tunnelLUID == uint64(iface.InterfaceLUID)
		r.mu.Unlock()
		if changedGateway || !isTunnel && (hadGateway || hasGateway) {
			select {
			case r.interfaceChanges <- struct{}{}:
			default:
			}
		}
	})
	if err != nil {
		slog.Warn("interface change monitor unavailable")
	} else {
		r.interfaceCB = interfaceCallback
		go r.debounceInterfaceChanges(time.Second)
	}
	return r
}

func (r *Real) Changed() <-chan struct{} { return r.changed }

func (r *Real) isTunnelInterface(luid winipcfg.LUID) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.current == nil {
		return false
	}
	adapter := r.current.tunnel.adapterSnapshot()
	return adapter != nil && adapter.LUID() == uint64(luid)
}

func (r *Real) signalChange() {
	select {
	case r.changed <- struct{}{}:
	default:
	}
}

func (r *Real) debounceInterfaceChanges(quiet time.Duration) {
	var timer *time.Timer
	var timerC <-chan time.Time
	var last time.Time
	for {
		select {
		case <-r.interfaceChanges:
			last = time.Now()
			if timer == nil {
				timer = time.NewTimer(quiet)
			} else {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(quiet)
			}
			timerC = timer.C
		case <-timerC:
			timerC = nil
			if delay := debounceDelay(last, time.Now(), quiet); delay > 0 {
				timer.Reset(delay)
				timerC = timer.C
				continue
			}
			last = time.Time{}
			r.signalChange()
		}
	}
}

func ipv4GatewayInterfaces() (map[winipcfg.LUID]struct{}, error) {
	routes, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return nil, err
	}
	gateways := make(map[winipcfg.LUID]struct{})
	for _, route := range routes {
		if route.DestinationPrefix.Prefix().Bits() == 0 && !route.NextHop.Addr().IsUnspecified() {
			gateways[route.InterfaceLUID] = struct{}{}
		}
	}
	return gateways, nil
}

func (r *Real) EffectiveRoute(configured settings.Settings) string {
	switch configured.RouteMode {
	case "selected":
		return "selected"
	case "all":
		return "all"
	}
	region := r.routeRegion(configured)
	if !geo.ValidRegion(region) || r.geo == nil {
		return "smart"
	}
	if _, available := r.geo.Region(region); !available {
		return "smart"
	}
	return "smart:" + region
}

func (r *Real) RoutePath(configured settings.Settings, target Target, activeProtocol string) string {
	protocol := activeProtocol
	if protocol == "" || protocol == "auto" {
		if r.load != nil {
			if profiles, err := r.load(); err == nil {
				if selected, ok := profile.PickForSettings(profiles, target.Server, target.Protocol, target.Sub, configured.Protocol, configured.Game); ok {
					protocol = selected.Protocol
				}
			}
		}
	}
	if protocol == "" || protocol == "auto" {
		protocol = target.Protocol
	}
	if protocol == "" || protocol == "auto" {
		protocol = configured.Protocol
	}
	if protocol == "awg" && configured.RouteMode == "all" {
		return "native"
	}
	return "forwarder"
}

func (r *Real) routeRegion(configured settings.Settings) string {
	region := configured.RouteRegion
	if region == "" {
		region = "auto"
	}
	if region == "auto" {
		region = r.autoRegionValue()
	}
	if region == "auto" || region == "none" || !geo.ValidRegion(region) {
		return ""
	}
	return region
}

func (r *Real) routeDirect(address netip.Addr, name string) bool {
	return r.routeDirectNames(address, name, nil)
}

func (r *Real) routeDirectNames(address netip.Addr, name string, remembered []string) bool {
	configured := r.settings()
	var region *geo.Set
	var rules *geo.SiteRules
	if r.geo != nil {
		rules = r.geo.ActiveSiteRules()
		if configured.RouteMode == "smart" {
			if cc := r.routeRegion(configured); cc != "" {
				region, _ = r.geo.Region(cc)
			}
		}
	}
	return directByRulesNames(address, name, remembered, configured.RouteMode, region, rules)
}

// nameRoute is the bridge's view of a host name: blocked, or the regional resolver its DNS question goes to (zero: the
// VPN as before). It runs for every DNS question of the machine, so it only reads.
func (r *Real) nameRoute(name string) (block bool, resolver netip.AddrPort) {
	configured := r.settings()
	var rules *geo.SiteRules
	if r.geo != nil {
		rules = r.geo.ActiveSiteRules()
	}
	region := r.routeRegion(configured)
	// In "all" DecideName only blocks (the panel's ad list); nothing else applies there.
	switch route, _ := geo.DecideName(name, configured.RouteMode, region, rules); route {
	case geo.NameBlock:
		return true, netip.AddrPort{}
	case geo.NameDirect:
		// With programs on the VPN list the question is asked by the system's DNS service, not by the program, so a
		// name that is not on the list cannot be told from the program's own. Everything goes through the VPN then;
		// a direct name resolved in the clear at a regional resolver would leak the program's.
		if configured.RouteMode == "selected" && appsListed("selected", rules) {
			return false, netip.AddrPort{}
		}
		return false, r.directResolver(name, region, rules)
	}
	return false, netip.AddrPort{}
}

// directResolver is nameResolver over the panel's split of the profile last started and the lists loaded so far.
func (r *Real) directResolver(name, region string, rules *geo.SiteRules) netip.AddrPort {
	var split []profile.DNSSplit
	if p := r.panelSplit.Load(); p != nil {
		split = *p
	}
	return nameResolver(name, region, split, func(collection string) bool { return rules.InPanelSite(collection, name) })
}

// CheckSite is routes.check: where the forwarder would send a site now, by the code the flows use.
func (r *Real) CheckSite(configured settings.Settings, name string) geo.Check {
	region := r.routeRegion(configured)
	return r.geo.CheckName(configured.RouteMode, region, name, r.directResolver(name, region, r.geo.ActiveSiteRules()).IsValid())
}

func (r *Real) Routes(configured settings.Settings) geo.Routes {
	return r.geo.Routes(configured.RouteMode, configured.RouteRegion, r.autoRegionValue())
}

func (r *Real) autoRegionValue() string {
	if region := r.autoRegion.Load(); region != nil {
		return *region
	}
	return ""
}

func (r *Real) setAutoRegion(region string) { r.autoRegion.Store(&region) }

func (r *Real) RefreshAutoRegion(onChange func()) {
	configured := r.settings()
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
		configured := r.settings()
		if configured.RouteMode == "smart" && autoRoute(configured.RouteRegion) {
			region := "none"
			if public, err := publicAddress(context.Background()); err == nil && r.geo != nil {
				if detected := r.geo.Detect(public, []string{"ru", "by", "kz", "cn", "ir", "tr"}); detected != "" {
					region = detected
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

func publicAddress(ctx context.Context) (netip.Addr, error) {
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	resolver := &net.Resolver{PreferGo: true}
	resolver.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		server, err := netip.ParseAddr(strings.Trim(host, "[]"))
		if err == nil && server.Is4() {
			index, err := netcfg.PhysicalInterfaceIndexFor(server)
			if err != nil {
				return nil, err
			}
			return (&net.Dialer{Control: netcfg.SocketControl(index)}).DialContext(ctx, network, address)
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	addresses, err := resolver.LookupNetIP(lookupCtx, "ip4", "stun.l.google.com")
	if err != nil {
		return netip.Addr{}, errors.New("cannot resolve STUN server")
	}
	var server netip.Addr
	for _, address := range addresses {
		if address.Is4() {
			server = address
			break
		}
	}
	if !server.IsValid() {
		return netip.Addr{}, errors.New("STUN server has no IPv4 address")
	}
	index, err := netcfg.PhysicalInterfaceIndexFor(server)
	if err != nil {
		return netip.Addr{}, errors.New("no physical route to STUN server")
	}
	var listen net.ListenConfig
	listen.Control = netcfg.SocketControl(index)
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

func (r *Real) Start(ctx context.Context, target Target, report func(Step)) (info Info, retErr error) {
	runCtx, run, startErr := r.startRun(ctx, target.Hold)
	defer func() {
		if retErr != nil {
			r.finish(run)
		}
	}()
	if startErr != nil {
		if runCtx.Err() != nil {
			return Info{}, runCtx.Err()
		}
		return Info{}, failure("tunnel_failed", "enable firewall rules")
	}
	if err := runCtx.Err(); err != nil {
		return Info{}, err
	}

	if r.load == nil {
		return Info{}, failure("no_subscription", "load profiles")
	}
	profiles, err := r.load()
	if err != nil {
		return Info{}, failure("no_subscription", "load profiles")
	}
	if err := runCtx.Err(); err != nil {
		return Info{}, err
	}
	configured := r.settings()
	selected, ok := profile.PickForSettings(profiles, target.Server, target.Protocol, target.Sub, configured.Protocol, configured.Game)
	if !ok {
		return Info{}, failure("no_subscription", "select profile")
	}
	defer func() {
		if retErr != nil && info.ServerID == "" {
			name := selected.Name
			if name == "" {
				name = selected.ID
			}
			info = Info{Server: name, ServerID: selected.ID, Protocol: selected.Protocol, Purpose: selected.Purpose}
		}
	}()
	// Auto is the path that answers quickest now, wave by wave (see AutoWaves). No answer from any: the first path of
	// the first wave.
	if target.Server == "" || target.Server == "auto" {
		_, ring, _ := profile.Ring(profiles, target.Server, target.Protocol, target.Sub, configured.Protocol, configured.Game)
		candidates := ring[:0:0]
		for _, p := range ring {
			if !configured.Game || p.Protocol == selected.Protocol { // Game mode has chosen the protocol
				candidates = append(candidates, p)
			}
		}
		if !slices.ContainsFunc(candidates, func(p profile.Profile) bool { return !slices.Contains(target.Avoid, p.ID) }) {
			candidates = ring // the chosen protocol failed on every path: the others may be tried
		}
		waves := profile.AutoWaves(candidates, target.Avoid)
		answered := false
		if i := slices.IndexFunc(candidates, func(p profile.Profile) bool { return target.takes(p.ID) }); i >= 0 {
			selected, answered, waves = candidates[i], true, nil // the path that worked lately here: no race
		}
		if !hasDefaultRoute() {
			waves = waves[:min(len(waves), 1)] // no network: nothing will answer, and three waves are ten seconds of waiting
		}
		for _, wave := range waves {
			if best := quickestOf(runCtx, wave); best >= 0 {
				selected, answered = wave[best], true
				break
			}
			if err := runCtx.Err(); err != nil {
				return Info{}, err
			}
		}
		if err := runCtx.Err(); err != nil {
			return Info{}, err
		}
		if !answered && len(waves) > 0 {
			selected = waves[0][0]
		}
	}
	started := selected // as the subscriptions gave it: the override below is not theirs
	if r.verify != "" {
		selected.Verify = r.verify
	}
	split := selected.PanelSplit
	r.panelSplit.Store(&split)
	r.geo.SetPanelSites(panelSites(split), selected.PanelBlockAds)
	run.tunnel.mu.Lock()
	run.tunnel.noIPv6 = selected.NoIPv6 || selected.TT != nil && !selected.TT.HasIPv6
	run.tunnel.mu.Unlock()
	host, port, err := selected.Endpoint()
	if err != nil {
		return Info{}, failure("no_subscription", "read profile endpoint")
	}

	// AmneziaWG: the round trip is the tunnel's own handshake. A measuring handshake beside it would be one more
	// burst of junk and an initiation to the same port, which a flood guard on the way counts against this address.
	var before time.Duration

	step(report, StepResolve)
	var serverIP netip.Addr
	var endpoint netip.AddrPort
	var ttEndpoints []netip.AddrPort
	if selected.Protocol == "trusttunnel" {
		ttEndpoints, err = resolveTTAddresses(runCtx, r, run, selected.TT, target.Hold)
		if len(ttEndpoints) > 0 {
			endpoint = ttEndpoints[0]
			serverIP = endpoint.Addr()
		}
	} else {
		serverIP, err = r.resolveServer(runCtx, run, host, target.Hold)
		if err == nil {
			endpoint = netip.AddrPortFrom(serverIP, port)
		}
	}
	if err != nil || !serverIP.IsValid() {
		if runCtx.Err() != nil {
			return Info{}, runCtx.Err()
		}
		if !hasDefaultRoute() {
			return Info{}, failure("offline", "resolve server: no default route")
		}
		return Info{}, failure("server_not_found", "resolve server")
	}
	if err := runCtx.Err(); err != nil {
		return Info{}, err
	}
	r.setAutoRegion("")
	route := "all"
	useForwarder := configured.RouteMode == "smart" || configured.RouteMode == "selected"
	if configured.RouteMode == "selected" {
		route = "selected"
	} else if configured.RouteMode == "smart" {
		route = "smart"
		region := configured.RouteRegion
		if region == "" {
			region = "auto"
		}
		if region == "auto" {
			r.setAutoRegion("none")
			if public, err := publicAddress(runCtx); err == nil && r.geo != nil {
				if detected := r.geo.Detect(public, []string{"ru", "by", "kz", "cn", "ir", "tr"}); detected != "" {
					r.setAutoRegion(detected)
				}
			}
			region = r.autoRegionValue()
		}
		if region != "none" && geo.ValidRegion(region) && r.geo != nil {
			if _, available := r.geo.Region(region); available {
				route = "smart:" + region
			}
		}
	}
	// The tunnel check must go through the tunnel whatever the rules say: in "selected" its address is not selected,
	// would go direct, and the check would say nothing about the tunnel (or fail where that address is blocked).
	var probeAddrs []netip.Addr
	for _, target := range probeTargets(selected.Verify) {
		if parsed, err := netip.ParseAddrPort(target); err == nil {
			probeAddrs = append(probeAddrs, parsed.Addr())
		}
	}
	shouldDirect := func(address netip.Addr, name string, remembered []string) bool {
		return !slices.Contains(probeAddrs, address) && r.routeDirectNames(address, name, remembered)
	}
	hasSiteRules := func() bool {
		if r.geo == nil {
			return false
		}
		rules := r.geo.ActiveSiteRules()
		if rules == nil {
			return false
		}
		switch r.settings().RouteMode {
		case "smart":
			return rules.HasDirect || rules.HasBlock
		case "selected":
			return rules.HasVPN || rules.HasBlock
		default:
			// ponytail: the panel's ad list blocks DNS answers only in "all"; reading the name of every TCP flow there
			// would cost each connection a round trip. Upgrade = return rules.Ads.Len() != 0 here.
			return false
		}
	}
	// Per-program rules: a flow is looked up only while the rules of the current mode name some program.
	apps := &appRouter{
		owners: processOwners,
		listed: func() bool { return appsListed(r.settings().RouteMode, r.geo.ActiveSiteRules()) },
		rule:   func(path string) appVerdict { return appRule(r.settings().RouteMode, r.geo.ActiveSiteRules(), path) },
		plain:  func(address netip.Addr) bool { return slices.Contains(probeAddrs, address) },
		blocks: func() bool {
			rules := r.geo.ActiveSiteRules()
			return rules != nil && rules.HasBlock
		},
	}
	var track *geo.Tracker // "all" has no forwarder decision to second-guess
	if useForwarder {
		track = r.geo.Failures()
	}

	var awgNet *netstack.Net
	var awgStack bool // AmneziaWG runs its own stack behind the forwarder, not on the adapter itself
	var hy2Client client.Client
	var vlessOut vlessOutbound
	var ttOut *ttOutbound
	var awgDNS []netip.Addr
	// The settings read here are the ones this attempt uses; a change makes the manager start a new attempt.
	customDNS, customMTU := configured.DNSAddrs(), configured.MTU
	var awgMTU int
	if selected.Protocol == "awg" {
		awgMTU = selected.AWG.MTU
		awgDNS = tunnelDNS(customDNS, selected.AWG.DNS, selected.PanelDNS, defaultTunnelDNS)
		if customMTU != 0 && customMTU < awgMTU {
			awgMTU = customMTU // a size above the server's own only breaks packets
		}
	}

	step(report, StepHandshake)
	if selected.Protocol == "hysteria2" {
		hy2Client, err = startHy2(runCtx, selected.Hy2, endpoint)
		if err != nil {
			if runCtx.Err() != nil {
				return Info{}, runCtx.Err()
			}
			var authErr coreerrs.AuthError
			if errors.As(err, &authErr) {
				return Info{}, failure("auth_rejected", "Hysteria2 handshake: authentication rejected")
			}
			return Info{}, failure("no_server_answers", "Hysteria2 handshake")
		}
		if !run.tunnel.setClient(hy2Client) {
			return Info{}, context.Canceled
		}
	} else if selected.Protocol == "vless" {
		x, err := startVLESS(runCtx, selected.VLESS, serverIP)
		if err != nil {
			if runCtx.Err() != nil {
				return Info{}, runCtx.Err()
			}
			if errors.Is(err, errVLESSPort) {
				return Info{}, failure("no_server_answers", "VLESS: the server's port does not answer")
			}
			if errors.Is(err, xray.ErrRejected) {
				return Info{}, failure("auth_rejected", "VLESS handshake: server rejected the client")
			}
			if !errors.Is(err, xray.ErrNoAnswer) {
				return Info{}, failure("tunnel_failed", "VLESS configuration")
			}
			return Info{}, failure("no_server_answers", "VLESS handshake")
		}
		if !run.tunnel.setVLESS(x) {
			return Info{}, context.Canceled
		}
		vlessOut = vlessOutbound{x: x}
	} else if selected.Protocol == "trusttunnel" {
		ttOut, err = startTT(runCtx, selected.TT, ttEndpoints)
		if err != nil {
			if runCtx.Err() != nil {
				return Info{}, runCtx.Err()
			}
			switch {
			case ttclient.IsRefusal(err):
				return Info{}, failure("auth_rejected", "TrustTunnel endpoint refused the handshake")
			case errors.Is(err, ttclient.ErrCertificate):
				return Info{}, failure("tunnel_failed", "TrustTunnel certificate verification")
			case errors.Is(err, ttclient.ErrALPN):
				return Info{}, failure("no_server_answers", "TrustTunnel endpoint does not support HTTP/2")
			default:
				return Info{}, failure("no_server_answers", "TrustTunnel handshake")
			}
		}
		endpoint = ttOut.Endpoint()
		serverIP = endpoint.Addr()
		if !run.tunnel.setTT(ttOut) {
			return Info{}, context.Canceled
		}
	} else {
		adapter, err := netcfg.Create(awgMTU)
		if err != nil {
			return Info{}, failure("no_server_answers", "AmneziaWG handshake: create adapter")
		}
		if !run.tunnel.setAdapter(adapter) {
			return Info{}, context.Canceled
		}
		awgTun := adapter.Device()
		// A profile with an IPv6 address goes through the forwarder in "Everything" too: only the forwarder finds out
		// that the server routes no IPv6 and turns it away at once (see noVPN6). On the plain adapter Windows would
		// send IPv6 into a path that carries nothing, and an app without an IPv4 fallback would hang.
		// ponytail: costs the second stack's throughput; a probe on the plain adapter that drops its IPv6 route if this shows.
		// The panel's ad block lives in the forwarder too: only its DNS answers can drop a name, the plain adapter has none.
		awgStack = useForwarder || selected.PanelBlockAds || slices.ContainsFunc(selected.AWG.Addresses, func(a netip.Prefix) bool { return a.Addr().Is6() })
		if awgStack {
			// ponytail: two stacks in a row cost throughput; a packet-level split would be faster.
			addresses := make([]netip.Addr, 0, len(selected.AWG.Addresses))
			for _, address := range selected.AWG.Addresses {
				addresses = append(addresses, address.Addr())
			}
			var err error
			awgTun, awgNet, err = netstack.CreateNetTUN(addresses, awgDNS, awgMTU)
			if err != nil {
				return Info{}, failure("tunnel_failed", "AmneziaWG tunnel: create userspace stack")
			}
		}
		before, err = startAWGHandshake(runCtx, awgTun, selected.AWG, endpoint, run.tunnel)
		if err != nil {
			if runCtx.Err() != nil {
				return Info{}, runCtx.Err()
			}
			return Info{}, failure("no_server_answers", "AmneziaWG handshake")
		}
	}

	step(report, StepTunnel)
	if err := runCtx.Err(); err != nil {
		return Info{}, err
	}
	adapter := run.tunnel.adapterSnapshot()
	if selected.Protocol == "hysteria2" || selected.Protocol == "vless" || selected.Protocol == "trusttunnel" {
		// both carry the traffic in this process: the adapter is only a door to the forwarder
		name, via := "Hysteria2", outbound(hy2Outbound{client: hy2Client})
		if selected.Protocol == "vless" {
			name, via = "VLESS", vlessOut
		} else if selected.Protocol == "trusttunnel" {
			name, via = "TrustTunnel", ttOut
		}
		mtu := 1500
		if customMTU != 0 {
			mtu = customMTU
		}
		adapter, err = netcfg.Create(mtu)
		if err != nil {
			return Info{}, failure("tunnel_failed", name+" tunnel: create adapter")
		}
		if !run.tunnel.setAdapter(adapter) {
			return Info{}, context.Canceled
		}
		dns := tunnelDNS(customDNS, selected.PanelDNS, defaultTunnelDNS)
		configured = r.settings()
		if err := r.setFirewall(run, configured.KillSwitch == "off", adapter.LUID(), dns, configured.LAN); err != nil {
			if runCtx.Err() != nil {
				return Info{}, runCtx.Err()
			}
			if !consoleFirewallUnavailable(err) || configured.KillSwitch == "always" {
				return Info{}, failure("tunnel_failed", "enable firewall rules")
			}
		}
		if err := adapter.Configure(netcfg.Config{
			MTU:       mtu,
			Addresses: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")},
			DNS:       dns,
			Bypass:    serverIP,
		}); err != nil {
			if runCtx.Err() != nil {
				return Info{}, runCtx.Err()
			}
			if errors.Is(err, netcfg.ErrNoRoute) {
				return Info{}, failure("offline", name+" tunnel: no bypass route")
			}
			return Info{}, failure("tunnel_failed", name+" tunnel configuration")
		}
		if err := runCtx.Err(); err != nil {
			return Info{}, err
		}
		// The preset's DoH carries the questions the VPN would get in the clear, unless the person set a DNS of their own.
		// The adapter and the firewall keep the plain address: the bridge takes the questions before they leave.
		var doh *dohResolver
		if selected.PanelDoH != "" && len(customDNS) == 0 {
			doh = newDoH(runCtx, selected.PanelDoH, selected.PanelDoHIPs, via, dns[0])
		}
		if err := run.tunnel.createBridge(runCtx, adapter.Device(), mtu, via, directOutbound{}, shouldDirect, hasSiteRules, track, r.nameRoute, apps, doh); err != nil {
			if runCtx.Err() != nil {
				return Info{}, runCtx.Err()
			}
			return Info{}, failure("tunnel_failed", name+" tunnel bridge")
		}
	} else {
		if adapter == nil {
			return Info{}, context.Canceled
		}
		dns := awgDNS
		configured = r.settings()
		if err := r.setFirewall(run, configured.KillSwitch == "off", adapter.LUID(), dns, configured.LAN); err != nil {
			if runCtx.Err() != nil {
				return Info{}, runCtx.Err()
			}
			if !consoleFirewallUnavailable(err) || configured.KillSwitch == "always" {
				return Info{}, failure("tunnel_failed", "enable firewall rules")
			}
		}
		if err := adapter.Configure(netcfg.Config{
			MTU:       awgMTU,
			Addresses: selected.AWG.Addresses,
			DNS:       dns,
			Bypass:    serverIP,
		}); err != nil {
			if runCtx.Err() != nil {
				return Info{}, runCtx.Err()
			}
			if errors.Is(err, netcfg.ErrNoRoute) {
				return Info{}, failure("offline", "AmneziaWG tunnel: no bypass route")
			}
			return Info{}, failure("tunnel_failed", "AmneziaWG tunnel configuration")
		}
		if awgStack {
			if awgNet == nil {
				return Info{}, failure("tunnel_failed", "AmneziaWG userspace stack is unavailable")
			}
			if err := run.tunnel.createBridge(runCtx, adapter.Device(), awgMTU, awgOutbound{net: awgNet}, directOutbound{}, shouldDirect, hasSiteRules, track, r.nameRoute, apps, nil); err != nil {
				if runCtx.Err() != nil {
					return Info{}, runCtx.Err()
				}
				return Info{}, failure("tunnel_failed", "AmneziaWG tunnel bridge")
			}
		}
	}

	step(report, StepVerify)
	verify := selected.Verify
	localIP, ok := firstIPv4(selected, adapter)
	if !ok {
		return Info{}, failure("verify_failed", "verify tunnel: no IPv4 address")
	}
	rtt, err := run.tunnel.probe(runCtx, localIP, verify, 5*time.Second)
	if err != nil {
		if runCtx.Err() != nil {
			return Info{}, runCtx.Err()
		}
		return Info{}, failure("verify_failed", "verify tunnel connection: "+verifyReason(err))
	}
	if err := runCtx.Err(); err != nil {
		return Info{}, err
	}

	serverName := selected.Name
	if serverName == "" {
		serverName = selected.ID
	}
	info = Info{Server: serverName, ServerID: selected.ID, Protocol: selected.Protocol, Route: route, Purpose: selected.Purpose}
	var proxyDial vpnDialer
	switch {
	case selected.Protocol == "hysteria2":
		proxyDial = hy2Dialer(hy2Outbound{client: hy2Client})
	case selected.Protocol == "vless":
		proxyDial = vlessDialer(vlessOut)
	case selected.Protocol == "trusttunnel":
		proxyDial = ttDialer(ttOut)
	case awgStack:
		proxyDial = awgStackDialer(awgNet, r.AllowDest)
	default:
		proxyDial = awgPlainDialer(localIP, adapter, awgDNS, r.AllowDest)
	}
	r.mu.Lock()
	if r.current != run || runCtx.Err() != nil {
		r.mu.Unlock()
		return Info{}, context.Canceled
	}
	run.dial = proxyDial
	_ = rtt // the tunnel check's time is not the server's: see keepLatency
	if selected.Protocol == "awg" {
		run.awgID, run.awgKey, run.rtt = selected.ID, selected.AWG.ClientKeyID(), before
	}
	run.verify = verify
	run.probeIP = localIP
	run.profile = started
	r.mu.Unlock()
	go r.keepLatency(runCtx, run, selected)
	return info, nil
}

const latencyEvery = 5 * time.Minute

// keepLatency keeps the number the window shows beside the speed: one round trip to the server in use, measured
// the way the server list measures it (a handshake outside the tunnel), now and about every 5 minutes (a fifth
// either way, so that the clients of one server do not measure together). The tunnel's own probes cannot give it:
// with the forwarder they are answered inside this process.
func (r *Real) keepLatency(ctx context.Context, run *realRun, p profile.Profile) {
	if p.Protocol == "awg" {
		return // its key is the tunnel's: the time of the tunnel's own handshake stays
	}
	for {
		if rtt, err := diag.Latency(ctx, p, fastestTimeout); err == nil {
			r.mu.Lock()
			if r.current == run {
				run.rtt = rtt
			}
			r.mu.Unlock()
		}
		timer := time.NewTimer(latencyEvery*4/5 + rand.N(latencyEvery*2/5))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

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

// fastestTimeout bounds each server's handshake in Fastest.
const fastestTimeout = 3 * time.Second

// Paths of a wave start one after another, not in one burst; once one has answered the rest get this long.
const (
	waveStagger      = 250 * time.Millisecond
	waveJitter       = 150 * time.Millisecond
	afterFirstAnswer = 1500 * time.Millisecond
)

// roundOf makes one handshake to each profile's server, staggered, and returns how long each took to answer (0: no
// answer). With grace it stops afterFirstAnswer after the first answer; without, it waits for every one.
func roundOf(ctx context.Context, profiles []profile.Profile, grace bool) []time.Duration {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel() // the handshakes still running when the answers are in
	type answer struct {
		i   int
		rtt time.Duration // 0: no answer
	}
	answers := make(chan answer, len(profiles)) // room for every one, so that no goroutine waits to be heard
	for i, p := range profiles {
		go func() {
			timer := time.NewTimer(time.Duration(i)*waveStagger + rand.N(waveJitter))
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-ctx.Done():
				answers <- answer{i: i}
				return
			}
			rtt, err := diag.Handshake(ctx, p, fastestTimeout)
			if err != nil {
				rtt = 0
			}
			answers <- answer{i, rtt}
		}()
	}
	round := make([]time.Duration, len(profiles))
	var wait <-chan time.Time
collect:
	for range profiles {
		select {
		case a := <-answers:
			round[a.i] = a.rtt
			if grace && a.rtt > 0 && wait == nil {
				timer := time.NewTimer(afterFirstAnswer)
				defer timer.Stop()
				wait = timer.C
			}
		case <-wait:
			break collect
		case <-ctx.Done():
			break collect
		}
	}
	return round
}

// quickestOf returns the index of the best of the profiles that answered a round: the quickest direct path, or the
// quickest at all when no direct one did. -1: none answered.
func quickestOf(ctx context.Context, profiles []profile.Profile) int {
	round := roundOf(ctx, profiles, true)
	best := -1
	for i, rtt := range round {
		if rtt <= 0 {
			continue
		}
		if best < 0 || profiles[i].Direct() && !profiles[best].Direct() || profiles[i].Direct() == profiles[best].Direct() && rtt < round[best] {
			best = i
		}
	}
	return best
}

func (r *Real) Measure(ctx context.Context, ids []string) (map[string]time.Duration, []string) {
	if r.load == nil {
		return nil, nil
	}
	profiles, err := r.load()
	if err != nil {
		return nil, nil
	}
	var tried []profile.Profile
	var skipped []string
	for _, p := range profiles {
		switch _, live := diag.LiveGuard(p); {
		case !slices.Contains(ids, p.ID):
		case live:
			skipped = append(skipped, p.ID)
		default:
			tried = append(tried, p)
		}
	}
	rtts := map[string]time.Duration{}
	for i, rtt := range roundOf(ctx, tried, false) {
		if rtt > 0 {
			rtts[tried[i].ID] = rtt
		}
	}
	return rtts, skipped
}

func (r *Real) Fastest(ctx context.Context, target Target, except string) (string, bool) {
	if r.load == nil {
		return "", false
	}
	profiles, err := r.load()
	if err != nil {
		return "", false
	}
	configured := r.settings()
	others := profile.Others(profiles, target.Server, target.Protocol, target.Sub, configured.Protocol, configured.Game, except)
	others = slices.DeleteFunc(others, func(p profile.Profile) bool { return slices.Contains(target.Avoid, p.ID) }) // Auto's own
	for _, wave := range profile.AutoWaves(others, nil) {
		if best := quickestOf(ctx, wave); best >= 0 {
			return wave[best].ID, true
		}
		if ctx.Err() != nil {
			break
		}
	}
	return "", false
}

func (r *Real) Stale() bool {
	r.mu.Lock()
	run := r.current
	up := run != nil && run.dial != nil // dial is set once the tunnel is verified
	var started profile.Profile
	if up {
		started = run.profile
	}
	r.mu.Unlock()
	if !up || r.load == nil {
		return false
	}
	profiles, err := r.load()
	if err != nil {
		return false // a failed read is no reason to cut the tunnel
	}
	return pathChanged(started, profiles)
}

func (r *Real) startRun(ctx context.Context, hold bool) (context.Context, *realRun, error) {
	r.lifecycle.Lock()
	runCtx, cancel := context.WithCancel(ctx)
	run := &realRun{ctx: runCtx, cancel: cancel, tunnel: &realTunnel{}, hold: hold, lastStatsAt: time.Now()}
	r.mu.Lock()
	old := r.current
	r.current = run
	r.mu.Unlock()
	var err error
	if hold {
		settings := r.settings()
		err = r.setFirewall(run, false, 0, nil, settings.LAN)
		if consoleFirewallUnavailable(err) && settings.KillSwitch != "always" {
			err = nil
		}
	}
	if old != nil {
		old.cancel()
		old.tunnel.Close()
	}
	if !hold {
		firewall.DisableFirewall()
	}
	r.lifecycle.Unlock()
	return runCtx, run, err
}

func (r *Real) finish(run *realRun) {
	r.lifecycle.Lock()
	defer r.lifecycle.Unlock()
	r.mu.Lock()
	current := r.current == run
	r.mu.Unlock()
	if current {
		if !run.hold {
			firewall.DisableFirewall()
		}
		r.mu.Lock()
		if r.current == run {
			r.current = nil
		}
		r.mu.Unlock()
	}
	run.cancel()
	run.tunnel.Close()
}

func (r *Real) Stop() {
	r.lifecycle.Lock()
	r.mu.Lock()
	run := r.current
	r.current = nil
	r.mu.Unlock()
	if run != nil {
		run.cancel()
		run.tunnel.Close()
	}
	firewall.DisableFirewall()
	r.lifecycle.Unlock()
}

// ponytail: always is open before service startup and after a crash; upgrade = persistent (non-dynamic) rules installed by the service.
func (r *Real) Hold() bool {
	r.lifecycle.Lock()
	defer r.lifecycle.Unlock()
	_, cancel := context.WithCancel(context.Background())
	run := &realRun{cancel: cancel, tunnel: &realTunnel{}, hold: true, lastStatsAt: time.Now()}
	r.mu.Lock()
	old := r.current
	r.current = run
	r.mu.Unlock()
	configured := r.settings()
	err := r.setFirewall(run, false, 0, nil, configured.LAN)
	if old != nil {
		old.cancel()
		old.tunnel.Close()
	}
	if err != nil {
		consoleFirewallUnavailable(err)
		r.mu.Lock()
		if r.current == run {
			r.current = nil
		}
		r.mu.Unlock()
		cancel()
		run.tunnel.Close()
		firewall.DisableFirewall()
		return false
	}
	return true
}

func (r *Real) Reapply() {
	r.lifecycle.Lock()
	defer r.lifecycle.Unlock()
	configured := r.settings()
	r.mu.Lock()
	run := r.current
	if run == nil {
		r.mu.Unlock()
		return
	}
	adapter := run.tunnel.adapterSnapshot()
	luid := run.luid
	if adapter != nil {
		luid = adapter.LUID()
	}
	dns := append([]netip.Addr(nil), run.dns...)
	doNotRestrict := adapter != nil && configured.KillSwitch == "off"
	if adapter == nil && run.hold {
		doNotRestrict = false
	}
	if adapter == nil && !run.hold {
		r.mu.Unlock()
		return
	}
	r.mu.Unlock()
	if err := r.setFirewall(run, doNotRestrict, luid, dns, configured.LAN); err != nil && !consoleFirewallUnavailable(err) {
		slog.Error("could not reapply firewall rules", "error", err)
	}
}

func (r *Real) setFirewall(run *realRun, doNotRestrict bool, luid uint64, dns []netip.Addr, allowLAN bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if run != nil && r.current != run {
		return context.Canceled
	}
	if run != nil {
		run.luid = luid
		run.dns = append([]netip.Addr(nil), dns...)
	}
	return firewall.EnableFirewall(luid, doNotRestrict, allowLAN, dns)
}

func (r *Real) settings() settings.Settings {
	if r.getSettings != nil {
		return r.getSettings()
	}
	return settings.Defaults()
}

func consoleFirewallUnavailable(err error) bool {
	if errors.Is(err, windows.ERROR_NO_SUCH_GROUP) {
		killSwitchWarning.Do(func() { slog.Warn("kill switch is off: not running as the Windows service") })
		return true
	}
	return false
}

func (r *Real) Stats() Traffic {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.current == nil {
		return Traffic{}
	}
	run := r.current
	adapter := run.tunnel.adapterSnapshot()
	if adapter == nil {
		return Traffic{RTTMS: run.rtt.Milliseconds()}
	}
	rx, tx := adapter.Counters()
	now := time.Now()
	elapsed := now.Sub(run.lastStatsAt)
	var rxBPS, txBPS int64
	if elapsed > 0 {
		rxBPS = int64(float64(rx-run.lastRX) * float64(8*time.Second) / float64(elapsed))
		txBPS = int64(float64(tx-run.lastTX) * float64(8*time.Second) / float64(elapsed))
	}
	run.lastRX, run.lastTX, run.lastStatsAt = rx, tx, now
	return Traffic{RXBPS: rxBPS, TXBPS: txBPS, RTTMS: run.rtt.Milliseconds()}
}

func (r *Real) Received() uint64 {
	rx, _ := r.counters()
	return rx
}

func (r *Real) Sent() uint64 {
	_, tx := r.counters()
	return tx
}

// counters are the bytes in and out of the VPN side of this tunnel (the adapter's when there is no forwarder).
func (r *Real) counters() (rx, tx uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.current == nil || r.current.tunnel == nil {
		return 0, 0
	}
	if rx, tx, forwarded := r.current.tunnel.forwardedCounters(); forwarded {
		return rx, tx
	}
	adapter := r.current.tunnel.adapterSnapshot()
	if adapter == nil {
		return 0, 0
	}
	return adapter.Counters()
}

func (r *Real) Probe(ctx context.Context) error {
	r.mu.Lock()
	run := r.current
	if run == nil || !run.probeIP.IsValid() || run.tunnel.adapterSnapshot() == nil {
		r.mu.Unlock()
		return errors.New("no active tunnel")
	}
	probeIP, verify := run.probeIP, run.verify
	r.mu.Unlock()
	rtt, err := run.tunnel.probe(ctx, probeIP, verify, 3*time.Second)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.current != run {
		return context.Canceled
	}
	_ = rtt // not the server's time (the forwarder answers the probe itself): keepLatency measures that
	return nil
}

// Proof fetches a little data through the tunnel's own way out (DialVPN), outside the route rules.
func (r *Real) Proof(ctx context.Context) string { return diag.Proof(ctx, r.DialVPN) }

func (r *Real) resolveServer(ctx context.Context, run *realRun, host string, hold bool) (netip.Addr, error) {
	key := strings.ToLower(strings.TrimSuffix(host, "."))
	if address, err := netip.ParseAddr(host); err == nil {
		return address.Unmap(), nil
	}
	if hold {
		// ponytail: a name seen before is answered from memory; a new one is asked in the clear from this process, outside
		// the tunnel, as before the first connect. Upgrade = ask through an authenticated tunnel-side resolver.
		r.mu.Lock()
		address, ok := r.resolved[key]
		r.mu.Unlock()
		if ok {
			return address, nil
		}
	}
	var address netip.Addr
	err := errors.New("server lookup failed")
	if hold {
		// The held firewall closes Windows' own resolver (it asks from another process) and lets this service's
		// sockets through: a server not seen before (the user picked another one while connected) is asked for by
		// the service itself, of the same resolvers. Without this the pick ended in "server not found".
		address, err = resolveServerVia(ctx, ownResolver, host)
	}
	if err != nil {
		address, err = resolveServer(ctx, host)
	}
	if err != nil {
		return netip.Addr{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.current != run {
		return netip.Addr{}, context.Canceled
	}
	r.resolved[key] = address
	return address, nil
}

func resolveTTAddresses(ctx context.Context, r *Real, run *realRun, p *profile.TrustTunnel, hold bool) ([]netip.AddrPort, error) {
	if p == nil || len(p.Addresses) == 0 {
		return nil, ttclient.ErrConfig
	}
	endpoints := make([]netip.AddrPort, 0, len(p.Addresses))
	for _, address := range p.Addresses {
		host, portText, err := net.SplitHostPort(address)
		if err != nil {
			continue
		}
		port, err := strconv.ParseUint(portText, 10, 16)
		if err != nil || port == 0 {
			continue
		}
		ip, err := r.resolveServer(ctx, run, host, hold)
		if err == nil {
			endpoints = append(endpoints, netip.AddrPortFrom(ip, uint16(port)))
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	if len(endpoints) == 0 {
		return nil, ttclient.ErrEndpoint
	}
	return endpoints, nil
}

func probeTunnel(ctx context.Context, localIP netip.Addr, verify string, timeout time.Duration) (time.Duration, error) {
	var lastErr error
	for _, target := range probeTargets(verify) {
		dialCtx, cancel := context.WithTimeout(ctx, timeout)
		started := time.Now()
		conn, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IP(localIP.AsSlice())}}).DialContext(dialCtx, "tcp", target)
		rtt := time.Since(started)
		cancel()
		if err == nil {
			_ = conn.Close()
			return rtt, nil
		}
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no tunnel verification target")
	}
	return 0, lastErr
}

// probe is the tunnel check. With the forwarder it goes through the VPN's own exit (see gvisorBridge.reaches); the
// plain adapter (AmneziaWG without its own stack) has nothing in between, so a connection from its address is honest.
func (t *realTunnel) probe(ctx context.Context, localIP netip.Addr, verify string, timeout time.Duration) (time.Duration, error) {
	t.mu.Lock()
	bridge := t.bridge
	t.mu.Unlock()
	if bridge != nil {
		if targets := bridge.probeTargets(verify); len(targets) > 0 {
			return bridge.probe(ctx, targets, timeout)
		}
	}
	return probeTunnel(ctx, localIP, verify, timeout)
}

func (t *realTunnel) setAdapter(adapter *netcfg.Adapter) bool {
	t.mu.Lock()
	if !t.closed {
		t.adapter = adapter
		t.mu.Unlock()
		return true
	}
	t.mu.Unlock()
	_ = adapter.Close()
	return false
}

func (t *realTunnel) setClient(hclient client.Client) bool {
	t.mu.Lock()
	if !t.closed {
		t.client = hclient
		t.mu.Unlock()
		return true
	}
	t.mu.Unlock()
	_ = hclient.Close()
	return false
}

func (t *realTunnel) setVLESS(x *xray.Instance) bool {
	t.mu.Lock()
	if !t.closed {
		t.vless = x
		t.mu.Unlock()
		return true
	}
	t.mu.Unlock()
	_ = x.Close()
	return false
}

func (t *realTunnel) setTT(out *ttOutbound) bool {
	t.mu.Lock()
	if !t.closed {
		t.tt = out
		t.mu.Unlock()
		return true
	}
	t.mu.Unlock()
	_ = out.Close()
	return false
}

func (t *realTunnel) createBridge(ctx context.Context, tunDevice tun.Device, mtu int, vpn, direct outbound, shouldDirect func(netip.Addr, string, []string) bool, hasSiteRules func() bool, track *geo.Tracker, names func(string) (bool, netip.AddrPort), apps *appRouter, doh *dohResolver) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return context.Canceled
	}
	bridge, err := newGvisorBridge(ctx, tunDevice, mtu, vpn, direct, shouldDirect, hasSiteRules, track, names, apps, doh)
	if err != nil {
		return err
	}
	if t.noIPv6 {
		// ponytail: the probe has already started and finds the same; a constructor argument would save its two dials.
		bridge.noVPN6.Store(true)
	}
	t.bridge = bridge
	return nil
}

func (t *realTunnel) setAWG(awg *device.Device) bool {
	t.mu.Lock()
	if !t.closed {
		t.awg = awg
		t.mu.Unlock()
		return true
	}
	t.mu.Unlock()
	awg.Close()
	return false
}

// forwardedCounters: with the forwarder, the bytes that came from the VPN side and went to it (the adapter also carries
// direct traffic).
func (t *realTunnel) forwardedCounters() (rx, tx uint64, forwarded bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.bridge == nil {
		return 0, 0, false
	}
	return t.bridge.vpnRx.Load(), t.bridge.vpnTx.Load(), true
}

func (t *realTunnel) adapterSnapshot() *netcfg.Adapter {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.adapter
}

func (t *realTunnel) Close() {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	t.closed = true
	bridge, awg, hclient, adapter, vless, tt := t.bridge, t.awg, t.client, t.adapter, t.vless, t.tt
	t.bridge, t.awg, t.client, t.adapter, t.vless, t.tt = nil, nil, nil, nil, nil, nil
	t.mu.Unlock()
	if bridge != nil {
		bridge.Close()
	}
	if awg != nil {
		awg.Close()
	}
	if hclient != nil {
		// Beside, not in line: while the client reconnects it holds its lock through the whole handshake, and a
		// disconnect must not wait seconds for a server that is not answering.
		go func() { _ = hclient.Close() }()
	}
	if vless != nil {
		_ = vless.Close()
	}
	if tt != nil {
		_ = tt.Close()
	}
	if adapter != nil {
		_ = adapter.Close()
	}
}

// ownResolver asks the network's resolvers from this process, not through Windows' DNS service.
var ownResolver = &net.Resolver{PreferGo: true}

func resolveServer(ctx context.Context, host string) (netip.Addr, error) {
	return resolveServerVia(ctx, net.DefaultResolver, host)
}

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

func hasDefaultRoute() bool {
	for _, family := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		rows, err := winipcfg.GetIPForwardTable2(family)
		if err != nil {
			continue
		}
		for _, row := range rows {
			prefix := row.DestinationPrefix.Prefix()
			if prefix.IsValid() && prefix.Bits() == 0 {
				return true
			}
		}
	}
	return false
}

func firstIPv4(p profile.Profile, adapter *netcfg.Adapter) (netip.Addr, bool) {
	if p.Protocol == "awg" && p.AWG != nil {
		for _, address := range p.AWG.Addresses {
			if address.Addr().Is4() {
				return address.Addr(), true
			}
		}
		return netip.Addr{}, false
	}
	return netip.MustParseAddr("198.18.0.1"), adapter != nil
}

func startHy2(ctx context.Context, p *profile.Hy2, endpoint netip.AddrPort) (client.Client, error) {
	return startHy2Scoped(ctx, p, endpoint, func() (socketControl, error) {
		index, err := netcfg.PhysicalInterfaceIndexFor(endpoint.Addr())
		return netcfg.SocketControl(index), err
	}, false)
}
func startVLESS(ctx context.Context, p *profile.VLESS, server netip.Addr) (*xray.Instance, error) {
	return startVLESSScoped(ctx, p, server, "", nil)
}
func startAWGHandshake(ctx context.Context, tunDevice tun.Device, p *profile.AWG, endpoint netip.AddrPort, tunnel *realTunnel) (time.Duration, error) {
	return startAWGScoped(ctx, tunDevice, p, endpoint, conn.NewDefaultBind(), tunnel.setAWG)
}
