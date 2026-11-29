package diag

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mistgate/mistgate-client/core/internal/profile"
	"github.com/mistgate/mistgate-client/core/internal/safe"
)

type Server struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Verdict  string `json:"verdict"`
	Reason   string `json:"reason"`
	RTTMS    int64  `json:"rtt_ms"`
}

type Result struct {
	AtUnix  int64  `json:"at_unix"`
	Sub     string `json:"sub"`
	Network struct {
		Kind string `json:"kind"`
	} `json:"network"`
	Servers []Server `json:"servers"`
	// For the block report only, never sent to the window: the VPN was up when the check began, and the one server (a
	// path id) that was answered from the live tunnel instead of being tried outside it.
	VPN  bool   `json:"-"`
	Live string `json:"-"`
	// Route: blocking by address on the way out. Hop is the first silent hop when blocked, the path length when ok.
	Route struct {
		Verdict string `json:"verdict"`
		Hop     int    `json:"hop"`
		Total   int    `json:"total"`
	} `json:"route"`
	UDP struct {
		Verdict string `json:"verdict"`
	} `json:"udp"`
	NAT struct {
		Verdict string `json:"verdict"`
	} `json:"nat"`
	DNS struct {
		Verdict  string `json:"verdict"`
		Checked  int    `json:"checked"`
		Replaced int    `json:"replaced"`
	} `json:"dns"`
	Foreign struct {
		Verdict string `json:"verdict"`
		Total   int    `json:"total"`
		Open    int    `json:"open"`
	} `json:"foreign"`
	// Freeze: a download from a foreign host that stalls after the first kilobytes.
	Freeze struct {
		Verdict string         `json:"verdict"`
		Targets []FreezeTarget `json:"targets"`
	} `json:"freeze"`
	// Speed: a download and an upload through the tunnel; "skipped" when the VPN is down.
	Speed Speed `json:"speed"`
	// Neighbours: other VPNs, DPI-bypass tools and packet-interception drivers on this machine.
	Neighbours []Neighbour `json:"neighbours"`
}

type State struct {
	State  string  `json:"state"`
	Step   int     `json:"step"`
	Pct    int     `json:"pct"`
	Error  string  `json:"error"`
	Result *Result `json:"result"`
}

type Config struct {
	Profiles func() ([]profile.Profile, error)
	// Tunnel reports whether the VPN is up: then names can be resolved through it, which the network cannot touch.
	Tunnel func() bool
	// Connected names the server the VPN is connected to, as the session status does ("" when it does not know).
	Connected      func() string
	Logger         *slog.Logger
	STUNServers    []string
	DNSNames       []string
	DoHResolvers   []string
	ForeignHosts   []string
	ProfileTimeout time.Duration
	Hy2Timeout     time.Duration
	AWGTimeout     time.Duration
	TCPTimeout     time.Duration
	STUNTimeout    time.Duration
	DNSTimeout     time.Duration
	DoHTimeout     time.Duration
	ForeignTimeout time.Duration
}

type Runner struct {
	config   Config
	publish  func(State)
	mu       sync.Mutex
	state    State
	cancel   context.CancelFunc
	next     *string // a start asked for while a cancelled run is still winding down: its subscription
	pending  []State
	dispatch bool
}

var (
	errNoAnswer     = errors.New("no answer")
	errAuthRejected = errors.New("authentication rejected")
	errBadConfig    = errors.New("bad configuration")
)

func NewRunner(config Config, publish func(State)) *Runner {
	if config.STUNServers == nil {
		config.STUNServers = []string{"stun.l.google.com:19302", "stun.cloudflare.com:3478"}
	}
	if config.DNSNames == nil {
		config.DNSNames = []string{"www.facebook.com", "www.instagram.com", "x.com", "www.linkedin.com", "discord.com", "www.youtube.com", "rutracker.org", "www.bbc.com"}
	}
	if config.DoHResolvers == nil {
		config.DoHResolvers = []string{"https://dns.google/dns-query", "https://cloudflare-dns.com/dns-query", "https://dns.quad9.net/dns-query"}
	}
	if config.ForeignHosts == nil {
		config.ForeignHosts = []string{"github.com", "www.wikipedia.org", "www.cloudflare.com", "www.amazon.com", "www.microsoft.com", "www.apple.com", "stackoverflow.com", "www.mozilla.org", "www.debian.org", "www.python.org"}
	}
	setDuration(&config.ProfileTimeout, 6*time.Second)
	setDuration(&config.Hy2Timeout, 6*time.Second)
	setDuration(&config.AWGTimeout, 5*time.Second)
	setDuration(&config.TCPTimeout, 2*time.Second)
	setDuration(&config.STUNTimeout, 1500*time.Millisecond)
	setDuration(&config.DNSTimeout, 2*time.Second)
	setDuration(&config.DoHTimeout, 4*time.Second)
	setDuration(&config.ForeignTimeout, 4*time.Second)
	return &Runner{config: config, publish: publish, state: State{State: "idle"}}
}

func setDuration(value *time.Duration, fallback time.Duration) {
	if *value <= 0 {
		*value = fallback
	}
}

func (r *Runner) Start(sub string) State {
	r.mu.Lock()
	if r.cancel != nil {
		// A cancelled run has not left yet: the new one starts when it does (see run), and shows as running now.
		flush := false
		if r.state.State == "failed" && r.state.Error == "cancelled" {
			r.next = &sub
			r.state.State, r.state.Step, r.state.Pct, r.state.Error = "running", 0, 0, ""
			flush = r.queueLocked()
		}
		state := cloneState(r.state)
		r.mu.Unlock()
		if flush {
			r.flush()
		}
		return state
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	r.state.State, r.state.Step, r.state.Pct, r.state.Error = "running", 0, 0, ""
	flush := r.queueLocked()
	state := cloneState(r.state)
	r.mu.Unlock()
	if flush {
		r.flush()
	}
	go func() {
		defer safe.Recover("diag")
		r.run(ctx, sub)
	}()
	return state
}

func (r *Runner) Cancel() State {
	r.mu.Lock()
	cancel := r.cancel
	changed := cancel != nil && r.state.State == "running"
	r.next = nil
	if changed {
		r.state.State, r.state.Error = "failed", "cancelled"
	}
	state := cloneState(r.state)
	flush := changed && r.queueLocked()
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if changed {
		if flush {
			r.flush()
		}
	}
	return state
}

func (r *Runner) Get() State {
	r.mu.Lock()
	defer r.mu.Unlock()
	return cloneState(r.state)
}

func (r *Runner) run(ctx context.Context, sub string) {
	result, err := r.check(ctx, sub)
	r.mu.Lock()
	if r.next != nil { // cancelled, and a new run is waiting for this one to leave
		sub, r.next = *r.next, nil
		ctx, cancel := context.WithCancel(context.Background())
		r.cancel = cancel
		r.mu.Unlock()
		go func() {
			defer safe.Recover("diag")
			r.run(ctx, sub)
		}()
		return
	}
	if r.state.State == "failed" && r.state.Error == "cancelled" {
		r.cancel = nil
		r.mu.Unlock()
		return
	}
	switch {
	case ctx.Err() != nil:
		r.state.State, r.state.Error = "failed", "cancelled"
	case err != nil:
		r.state.State, r.state.Error = "failed", errorCode(err)
	default:
		r.state.State, r.state.Step, r.state.Pct, r.state.Error = "done", 4, 100, ""
		r.state.Result = result
	}
	r.cancel = nil
	flush := r.queueLocked()
	r.mu.Unlock()
	if flush {
		r.flush()
	}
}

func (r *Runner) check(ctx context.Context, sub string) (*Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r.config.Profiles == nil {
		return nil, errors.New("no_subscription")
	}
	profiles, err := r.config.Profiles()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, errors.New("no_subscription")
	}
	if sub == "" && len(profiles) > 0 {
		sub = profiles[0].Sub
	}
	selected := make([]profile.Profile, 0)
	for _, p := range profiles {
		if p.Sub == sub {
			selected = append(selected, p)
		}
	}
	if sub == "" || len(selected) == 0 {
		return nil, errors.New("no_subscription")
	}
	physical, err := physicalNetwork()
	if err != nil || physical.Index == 0 {
		return nil, errors.New("offline")
	}
	result := &Result{Sub: sub, Servers: make([]Server, len(selected))}
	result.Network.Kind = physical.Kind
	if result.VPN = r.config.Tunnel != nil && r.config.Tunnel(); result.VPN && LiveAWG != nil {
		result.Live, _, _ = LiveAWG()
	}
	result.Neighbours = neighbours(scanLocal())
	r.log("neighbours", fmt.Sprintf("found=%d", len(result.Neighbours)))
	anyServerOK, anyHostAlive := checkProfiles(ctx, selected, physical, r.config, result.Servers)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.log("servers", serverCounts(result.Servers))
	r.advance(1, 20)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	result.Route.Verdict = "unknown"
	if r.config.Tunnel != nil && r.config.Tunnel() {
		// ponytail: with the VPN up an echo would leave through the tunnel; upgrade = host routes for the references
		r.log("route", "skipped: the VPN is up")
	} else {
		result.Route.Verdict, result.Route.Hop, result.Route.Total = checkRoute(ctx, icmpEcho)
		r.log("route", fmt.Sprintf("verdict=%s hop=%d total=%d", result.Route.Verdict, result.Route.Hop, result.Route.Total))
	}
	r.advance(2, 40)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stunPorts := checkSTUN(ctx, physical, r.config)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	result.NAT.Verdict = natVerdict(stunPorts)
	r.log("udp", fmt.Sprintf("stun_answers=%d server_ok=%t host_alive=%t", len(stunPorts), anyServerOK, anyHostAlive))
	r.advance(3, 60)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	result.DNS.Verdict = "unknown"
	if runtime.GOOS != "darwin" { // physical DNS comparison is not available on Darwin
		local, doh := checkDNS(ctx, physical, r.config)
		result.DNS.Checked, result.DNS.Replaced = dnsReplacementCounts(local, doh)
		result.DNS.Verdict = dnsVerdict(local, doh, result.DNS.Checked, result.DNS.Replaced)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.log("dns", fmt.Sprintf("verdict=%s checked=%d replaced=%d", result.DNS.Verdict, result.DNS.Checked, result.DNS.Replaced))
	r.advance(4, 80)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// the download runs beside the foreign check (it is the slower one), so the steps stay the same
	var facts string
	var wait sync.WaitGroup
	wait.Add(1)
	go func() {
		defer wait.Done()
		defer safe.Recover("diag")
		result.Freeze.Verdict, result.Freeze.Targets, facts = checkFreeze(ctx, freezeClient(physical))
	}()
	result.Foreign.Total, result.Foreign.Open = checkForeign(ctx, physical, r.config)
	wait.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.log("freeze", fmt.Sprintf("verdict=%s bytes/idle (control, targets):%s", result.Freeze.Verdict, facts))
	// after the freeze downloads: they use the same link, and would eat into the measurement
	result.Speed.Verdict = "skipped"
	if r.config.Tunnel != nil && r.config.Tunnel() {
		result.Speed = checkSpeed(ctx, speedClient())
		if r.config.Connected != nil {
			result.Speed.Server = r.config.Connected()
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	r.log("speed", fmt.Sprintf("verdict=%s down=%.1f up=%.1f first=%.1f last=%.1f", result.Speed.Verdict, result.Speed.DownMbps, result.Speed.UpMbps, result.Speed.FirstMbps, result.Speed.LastMbps))
	result.Foreign.Verdict = foreignVerdict(result.Foreign.Total, result.Foreign.Open)
	result.UDP.Verdict = udpVerdict(len(stunPorts) > 0, anyServerOK, result.Foreign.Open > 0, anyHostAlive)
	if result.Foreign.Open == 0 {
		result.UDP.Verdict = "unknown"
		result.DNS.Verdict = "unknown"
	}
	r.log("foreign", fmt.Sprintf("verdict=%s total=%d open=%d", result.Foreign.Verdict, result.Foreign.Total, result.Foreign.Open))
	result.AtUnix = time.Now().Unix()
	return result, nil
}

func (r *Runner) advance(step, pct int) {
	r.mu.Lock()
	if r.state.State != "running" || step <= r.state.Step || r.next != nil { // next: the caller is the cancelled run
		r.mu.Unlock()
		return
	}
	r.state.Step, r.state.Pct = step, pct
	flush := r.queueLocked()
	r.mu.Unlock()
	if flush {
		r.flush()
	}
}

func (r *Runner) log(step, detail string) {
	if r.config.Logger != nil {
		r.config.Logger.Info("diagnostic step " + step + " done: " + detail)
	}
}

func (r *Runner) queueLocked() bool {
	if r.publish == nil {
		return false
	}
	r.pending = append(r.pending, cloneState(r.state))
	if r.dispatch {
		return false
	}
	r.dispatch = true
	return true
}

func (r *Runner) flush() {
	for {
		r.mu.Lock()
		if len(r.pending) == 0 {
			r.dispatch = false
			r.mu.Unlock()
			return
		}
		state := r.pending[0]
		r.pending = r.pending[1:]
		r.mu.Unlock()
		r.publish(state)
	}
}

func cloneState(state State) State {
	if state.Result != nil {
		result := *state.Result
		result.Servers = append([]Server(nil), state.Result.Servers...)
		state.Result = &result
	}
	return state
}

func errorCode(err error) string {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return "cancelled"
	}
	var coded interface{ ErrorCode() string }
	if errors.As(err, &coded) {
		return coded.ErrorCode()
	}
	return err.Error()
}

func checkProfiles(ctx context.Context, profiles []profile.Profile, physical interfaceInfo, config Config, results []Server) (anyOK, anyAlive bool) {
	limit := make(chan struct{}, 4)
	var wait sync.WaitGroup
	aliveResults := make([]bool, len(profiles))
	for i, p := range profiles {
		wait.Add(1)
		go func(i int, p profile.Profile) {
			defer wait.Done()
			defer safe.Recover("diag")
			select {
			case limit <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-limit }()
			server, hostIsAlive := checkProfile(ctx, p, physical, config)
			results[i] = server
			aliveResults[i] = hostIsAlive
		}(i, p)
	}
	wait.Wait()
	for i, server := range results {
		anyOK = anyOK || server.Verdict == "ok"
		anyAlive = anyAlive || aliveResults[i]
	}
	return anyOK, anyAlive
}

func checkProfile(ctx context.Context, p profile.Profile, physical interfaceInfo, config Config) (Server, bool) {
	server := serverForProfile(p)
	host, port, err := p.Endpoint()
	if err != nil {
		return server, false
	}
	resolveCtx, cancel := context.WithTimeout(ctx, config.DNSTimeout)
	ip, err := resolveHost(resolveCtx, host, physical, config)
	cancel()
	if err != nil {
		server.Verdict, server.Reason = "down", "not_found"
		return server, false
	}
	// the server's own route decides the interface: it may sit on a local or a second network
	physical = interfaceFor(ip, physical)
	endpoint := netip.AddrPortFrom(ip, port)
	timeout := config.Hy2Timeout
	if p.Protocol == "awg" {
		timeout = config.AWGTimeout
	}
	attemptCtx, cancel := context.WithTimeout(ctx, minDuration(config.ProfileTimeout, timeout))
	rtt, err := attemptProfile(attemptCtx, p, endpoint, physical, config)
	cancel()
	if err == nil {
		server.Verdict, server.Reason = "ok", ""
		server.RTTMS = rtt.Milliseconds()
		return server, false
	}
	switch {
	case errors.Is(err, errAuthRejected):
		server.Verdict, server.Reason = "config", "auth_rejected"
		return server, false
	case errors.Is(err, errBadConfig):
		server.Verdict, server.Reason = "config", "bad_config"
		return server, false
	case !errors.Is(err, errNoAnswer):
		return server, false
	}
	ports := uniquePorts(port, 443, 80)
	alive := hostAlive(ctx, func(ctx context.Context, network, address string) (net.Conn, error) {
		return dialBound(ctx, network, address, physical)
	}, ip.String(), ports, config.TCPTimeout)
	// ponytail: a dead service on a live host can look blocked; upgrade = combine with panel node health.
	if alive {
		server.Verdict, server.Reason = "blocked", "udp_no_answer"
		if p.Protocol == "vless" || p.Protocol == "trusttunnel" { // TCP all the way: UDP has nothing to do with it
			server.Reason = "no_answer"
		}
		return server, true
	}
	server.Verdict, server.Reason = "down", "no_answer"
	return server, false
}

// LiveAWG tells which AmneziaWG profile the tunnel is using now, the fingerprint of its client key (see
// profile.AWG.ClientKeyID) and its round trip (the engine sets it). A second handshake with that key, from another
// socket, makes the server send its answers there: the live tunnel goes silent until it handshakes again. So no check
// ever handshakes that profile, nor another one with the same key (a subscription may hold two entries of one key): it is
// answered with the live number. Hysteria2 has no such rule: every connection is its own.
var LiveAWG func() (id, key string, rtt time.Duration)

// LiveGuard says whether p must not be handshaken now (it is the AmneziaWG profile in use, or has its key), with the live
// round trip to answer in its place.
func LiveGuard(p profile.Profile) (time.Duration, bool) {
	if LiveAWG == nil {
		return 0, false
	}
	id, key, rtt := LiveAWG()
	if id == "" || id != p.ID && (key == "" || p.AWG == nil || key != p.AWG.ClientKeyID()) {
		return 0, false
	}
	return max(rtt, time.Millisecond), true
}

// Handshake is one handshake attempt to p's server outside the tunnel, on the physical interface, resolve included,
// in timeout at most. It returns the round trip. The engine uses it to find the quickest server.
func Handshake(ctx context.Context, p profile.Profile, timeout time.Duration) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	endpoint, physical, err := resolveProfile(ctx, p)
	if err != nil {
		return 0, err
	}
	return attemptProfile(ctx, p, endpoint, physical, Config{AWGTimeout: timeout})
}

// Latency is the round trip to p's server, for a number on the screen. For VLESS and TrustTunnel, one TCP connect to
// the server's port is the same circle, without a session through the server every time the number is asked for.
func Latency(ctx context.Context, p profile.Profile, timeout time.Duration) (time.Duration, error) {
	if p.Protocol != "vless" && p.Protocol != "trusttunnel" {
		return Handshake(ctx, p, timeout)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	endpoint, physical, err := resolveProfile(ctx, p)
	if err != nil {
		return 0, err
	}
	started := time.Now()
	network := "tcp6"
	if endpoint.Addr().Is4() {
		network = "tcp4"
	}
	conn, err := dialBound(ctx, network, endpoint.String(), physical)
	if err != nil {
		return 0, errNoAnswer
	}
	rtt := time.Since(started)
	_ = conn.Close()
	return rtt, nil
}

// resolveProfile is p's server as an address, and the physical interface that reaches it.
func resolveProfile(ctx context.Context, p profile.Profile) (netip.AddrPort, interfaceInfo, error) {
	host, port, err := p.Endpoint()
	if err != nil {
		return netip.AddrPort{}, interfaceInfo{}, err
	}
	physical, err := physicalNetwork()
	if err != nil {
		return netip.AddrPort{}, interfaceInfo{}, err
	}
	ip, err := serverAddrs.resolve(ctx, host, func(ctx context.Context, name string) (netip.Addr, error) {
		return resolveHost(ctx, name, physical, Config{})
	})
	if err != nil {
		return netip.AddrPort{}, interfaceInfo{}, err
	}
	return netip.AddrPortFrom(ip, port), interfaceFor(ip, physical), nil
}

// serverAddrs keeps the addresses of servers for the probes (Handshake, Latency), which come in rounds and every few
// minutes; a server's address rarely moves. The checks of the network (checkProfile and the rest) ask DNS afresh: the
// person looks at the live answer there.
var serverAddrs = &addrCache{now: time.Now}

const serverAddrTTL = 30 * time.Minute

type addrCache struct {
	mu     sync.Mutex
	byName map[string]cachedAddr
	now    func() time.Time
}

type cachedAddr struct {
	ip    netip.Addr
	until time.Time
}

// resolve answers from the cache while an answer is fresh. Only an answer is kept, never a failure.
func (c *addrCache) resolve(ctx context.Context, host string, lookup func(context.Context, string) (netip.Addr, error)) (netip.Addr, error) {
	c.mu.Lock()
	hit, ok := c.byName[host]
	c.mu.Unlock()
	if ok && c.now().Before(hit.until) {
		return hit.ip, nil
	}
	ip, err := lookup(ctx, host)
	if err != nil {
		return netip.Addr{}, err
	}
	c.mu.Lock()
	if c.byName == nil {
		c.byName = map[string]cachedAddr{}
	}
	c.byName[host] = cachedAddr{ip: ip, until: c.now().Add(serverAddrTTL)}
	c.mu.Unlock()
	return ip, nil
}

func serverForProfile(p profile.Profile) Server {
	return Server{ID: p.ID, Name: p.Name, Protocol: p.Protocol, Verdict: "app", Reason: "engine_error"}
}

func uniquePorts(port uint16, extra ...uint16) []uint16 {
	ports := make([]uint16, 0, len(extra)+1)
	seen := map[uint16]bool{}
	for _, p := range append(extra, port) {
		if p != 0 && !seen[p] {
			seen[p] = true
			ports = append(ports, p)
		}
	}
	return ports
}

type dialContextFunc func(context.Context, string, string) (net.Conn, error)

func hostAlive(ctx context.Context, dial dialContextFunc, host string, ports []uint16, timeout time.Duration) bool {
	checkCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	type outcome struct{ alive bool }
	results := make(chan outcome, len(ports))
	for _, port := range ports {
		go func(port uint16) {
			result := outcome{}
			defer safe.Recover("diag")
			defer func() { results <- result }()
			dialCtx, stop := context.WithTimeout(checkCtx, timeout)
			defer stop()
			conn, err := dial(dialCtx, "tcp4", net.JoinHostPort(host, strconv.Itoa(int(port))))
			if conn != nil {
				_ = conn.Close()
			}
			result.alive = err == nil || connectionRefused(err)
		}(port)
	}
	for range ports {
		select {
		case outcome := <-results:
			if outcome.alive {
				return true
			}
		case <-ctx.Done():
			return false
		}
	}
	return false
}

func connectionRefused(err error) bool {
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.Errno(10061)) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "connection refused") || strings.Contains(strings.ToLower(err.Error()), "actively refused")
}

func serverCounts(servers []Server) string {
	counts := map[string]int{}
	for _, server := range servers {
		counts[server.Verdict]++
	}
	return fmt.Sprintf("ok=%d blocked=%d down=%d config=%d app=%d", counts["ok"], counts["blocked"], counts["down"], counts["config"], counts["app"])
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

func udpVerdict(stunAnswered, serverOK, tcpOpen, hostAlive bool) string {
	if stunAnswered || serverOK {
		return "ok"
	}
	if tcpOpen || hostAlive {
		return "blocked"
	}
	return "unknown"
}

func foreignVerdict(total, open int) string {
	if open == 0 {
		return "unknown"
	}
	if total-open >= 2 {
		return "cut"
	}
	return "ok"
}

func natVerdict(ports []uint16) string {
	if len(ports) < 2 {
		return "unknown"
	}
	if ports[0] == ports[1] {
		return "open"
	}
	return "limited"
}

func parseEndpoint(value string, defaultPort uint16) (string, uint16, error) {
	if host, port, err := net.SplitHostPort(value); err == nil {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return "", 0, errors.New("invalid endpoint")
		}
		return host, uint16(n), nil
	}
	if strings.Count(value, ":") > 1 && strings.HasPrefix(value, "[") {
		return "", 0, errors.New("invalid endpoint")
	}
	if value == "" || defaultPort == 0 {
		return "", 0, errors.New("invalid endpoint")
	}
	return value, defaultPort, nil
}

func numericAddress(host string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return ip, err == nil && ip.Is4()
}
