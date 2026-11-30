//go:build windows || darwin

package engine

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"github.com/mistgate/mistgate-client/core/internal/safe"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/mistgate/mistgate-client/core/internal/geo"
	ttclient "github.com/mistgate/mistgate-client/core/internal/trusttunnel"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// How long a UDP flow may stay silent. Windows sends every DNS question from a port of its own, so those flows are many
// and one question each: they go sooner.
var (
	hy2UDPIdleTimeout = 60 * time.Second // variables for the test
	dnsUDPIdleTimeout = 10 * time.Second
)

type gvisorBridge struct {
	tun          tun.Device
	vpn          outbound
	vpnRx        atomic.Uint64 // bytes that arrived from the VPN side: the link guard's sign of a live server
	vpnTx        atomic.Uint64 // bytes that went out to it: with vpnRx, the sign of a stall
	direct       outbound
	shouldDirect func(netip.Addr, string, []string) bool
	hasSiteRules func() bool
	apps         *appRouter   // nil: no program has a rule of its own
	track        *geo.Tracker // nil: flows are not watched for "doesn't open?"
	dns          *dnsMemory
	stack        *stack.Stack
	link         *channel.Endpoint
	ctx          context.Context
	cancel       context.CancelFunc

	// names says, for a host name, whether it is blocked and which resolver (zero: none) its DNS question is sent to
	// directly. nil: DNS questions and TLS names are left alone.
	names   func(name string) (block bool, resolver netip.AddrPort)
	dnsDown atomic.Int64 // unix nanoseconds until which regional resolvers are not tried, after one was silent
	// doh: the preset's DoH resolver for the questions that go through the VPN; nil leaves them plain.
	doh *dohResolver
	// noVPN6: the VPN carries no IPv6 (an AmneziaWG server that hands out an address and routes nothing, a Hysteria2
	// server without IPv6). Asked once when the tunnel comes up. Names that go through the VPN then get no IPv6
	// addresses and IPv6 connections are refused at once, so every app uses IPv4 instead of waiting on a dead path.
	noVPN6       atomic.Bool
	directFamily func(netip.Addr) bool
	flowBlocks   func() bool
	nameIsDirect func(string) bool

	mu     sync.Mutex
	closed bool
	flows  map[*udpFlow]struct{}
	wg     sync.WaitGroup
}

type bridgePolicy struct {
	directFamily func(netip.Addr) bool
	flowBlocks   func() bool
	nameIsDirect func(string) bool
}

func newGvisorBridge(parent context.Context, tunDevice tun.Device, mtu int, vpn, direct outbound, shouldDirect func(netip.Addr, string, []string) bool, hasSiteRules func() bool, track *geo.Tracker, names func(string) (bool, netip.AddrPort), apps *appRouter, doh *dohResolver, policy ...bridgePolicy) (*gvisorBridge, error) {
	if vpn == nil {
		return nil, errors.New("VPN outbound is unavailable")
	}
	ctx, cancel := context.WithCancel(parent)
	link := channel.New(1024, uint32(mtu), "")
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	fail := func() {
		cancel()
		link.Close()
		st.Close()
	}
	if err := st.CreateNIC(1, link); err != nil {
		fail()
		return nil, errors.New("attach gVisor stack to tunnel")
	}
	if err := st.SetPromiscuousMode(1, true); err != nil {
		fail()
		return nil, errors.New("enable gVisor promiscuous mode")
	}
	if err := st.SetSpoofing(1, true); err != nil {
		fail()
		return nil, errors.New("enable gVisor address spoofing")
	}
	st.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: 1},
		{Destination: header.IPv6EmptySubnet, NIC: 1},
	})

	bridge := &gvisorBridge{
		tun:          tunDevice,
		vpn:          vpn,
		direct:       direct,
		shouldDirect: shouldDirect,
		hasSiteRules: hasSiteRules,
		apps:         apps,
		track:        track,
		names:        names,
		doh:          doh,
		dns:          &dnsMemory{entries: make(map[netip.Addr]dnsEntry)},
		stack:        st,
		link:         link,
		ctx:          ctx,
		cancel:       cancel,
		flows:        make(map[*udpFlow]struct{}),
	}
	if len(policy) > 0 {
		bridge.directFamily, bridge.flowBlocks, bridge.nameIsDirect = policy[0].directFamily, policy[0].flowBlocks, policy[0].nameIsDirect
	}
	tcpForwarder := tcp.NewForwarder(st, 0, 1024, bridge.forwardTCP)
	udpForwarder := udp.NewForwarder(st, func(req *udp.ForwarderRequest) bool {
		bridge.forwardUDP(req)
		return true // every UDP flow is ours; an unhandled one would get an ICMP unreachable
	})
	st.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpForwarder.HandlePacket)
	st.SetTransportProtocolHandler(udp.ProtocolNumber, udpForwarder.HandlePacket)

	bridge.vpn = countedOutbound{vpn, &bridge.vpnRx, &bridge.vpnTx}
	bridge.wg.Add(2)
	go bridge.readTun()
	go bridge.writeTun()
	go bridge.checkVPN6()
	return bridge, nil
}

// vpn6Probes are public IPv6 resolvers' HTTPS ports: one answer through the VPN means IPv6 works there.
var vpn6Probes = []netip.AddrPort{netip.MustParseAddrPort("[2606:4700:4700::1111]:443"), netip.MustParseAddrPort("[2001:4860:4860::8888]:443")}

func isVLESS(o outbound) bool {
	if counted, ok := o.(countedOutbound); ok {
		o = counted.outbound
	}
	_, ok := o.(vlessOutbound)
	return ok
}

func (b *gvisorBridge) checkVPN6() {
	ctx, cancel := context.WithTimeout(b.ctx, 3*time.Second)
	defer cancel()
	answers := make(chan bool, len(vpn6Probes))
	for _, target := range vpn6Probes {
		go func() { answers <- b.reaches(ctx, target) == nil }()
	}
	for range vpn6Probes {
		if <-answers {
			return
		}
	}
	if b.ctx.Err() == nil {
		b.noVPN6.Store(true)
	}
}

// reaches dials target through the VPN itself and says whether it answered. A connection made from the adapter's
// address would end in this bridge's own stack, which may accept it before anything is dialed (a flow is accepted first
// to read its name; a VLESS dial is only a request in flight), so it would say nothing about the server.
func (b *gvisorBridge) reaches(ctx context.Context, target netip.AddrPort) error {
	// The check is the service's own dial: TrustTunnel's stream cap must not hold it behind the applications.
	conn, err := b.vpn.DialTCP(ttclient.ServiceDial(ctx), target)
	if err != nil {
		return err
	}
	defer conn.Close()
	if isVLESS(b.vpn) { // a handshake that comes back proves the way
		return tls.Client(conn, &tls.Config{InsecureSkipVerify: true}).HandshakeContext(ctx)
	}
	return nil
}

// probeTargets are the tunnel check's addresses that can be dialed through the VPN: literal addresses only. A VLESS
// check is a TLS handshake, so it needs a TLS port: any other verify target is replaced by the default ones.
func (b *gvisorBridge) probeTargets(verify string) []netip.AddrPort {
	if verify != "" && isVLESS(b.vpn) {
		if target, err := netip.ParseAddrPort(verify); err != nil || target.Port() != 443 {
			verify = ""
		}
	}
	var targets []netip.AddrPort
	for _, text := range probeTargets(verify) {
		if target, err := netip.ParseAddrPort(text); err == nil {
			targets = append(targets, target)
		}
	}
	return targets
}

// probe is the tunnel check: the first of targets that answers through the VPN, each given timeout.
func (b *gvisorBridge) probe(ctx context.Context, targets []netip.AddrPort, timeout time.Duration) (time.Duration, error) {
	lastErr := errors.New("no tunnel verification target")
	for _, target := range targets {
		dialCtx, cancel := context.WithTimeout(ctx, timeout)
		started := time.Now()
		err := b.reaches(dialCtx, target)
		rtt := time.Since(started)
		cancel()
		if err == nil {
			return rtt, nil
		}
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		lastErr = err
		// one address of the check may be out of the server's reach while the tunnel is fine: worth a line, not a failure
		slog.Info("tunnel check: an address did not answer: " + verifyReason(err))
	}
	return 0, lastErr
}

func (b *gvisorBridge) readTun() {
	defer b.wg.Done()
	const batch = 16
	buffers := make([][]byte, batch)
	sizes := make([]int, batch)
	for i := range buffers {
		buffers[i] = make([]byte, 65536)
	}
	for {
		n, err := b.tun.Read(buffers, sizes, 0)
		if err != nil {
			return
		}
		for i := 0; i < n; i++ {
			size := sizes[i]
			if size <= 0 || size > len(buffers[i]) {
				continue
			}
			data := buffers[i][:size] // MakeWithData copies it, so the read buffer is free for the next read
			packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data)})
			switch data[0] >> 4 {
			case 4:
				b.link.InjectInbound(ipv4.ProtocolNumber, packet)
			case 6:
				b.link.InjectInbound(ipv6.ProtocolNumber, packet)
			}
			packet.DecRef()
		}
	}
}

func (b *gvisorBridge) writeTun() {
	defer b.wg.Done()
	for {
		packet := b.link.ReadContext(b.ctx)
		if packet == nil {
			return
		}
		view := packet.ToView()
		data := view.AsSlice()
		_, _ = b.tun.Write([][]byte{data}, 0)
		view.Release()
		packet.DecRef()
	}
}

func (b *gvisorBridge) startForward(fn func()) bool {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return false
	}
	b.wg.Add(1)
	b.mu.Unlock()
	go func() {
		defer b.wg.Done()
		defer safe.Recover("flow") // one flow, not the service
		fn()
	}()
	return true
}

func (b *gvisorBridge) forwardTCP(req *tcp.ForwarderRequest) {
	id := req.ID()
	address, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !ok {
		req.Complete(true)
		return
	}
	target := netip.AddrPortFrom(address.Unmap(), id.LocalPort)
	// No IPv6 through the VPN and none beside it: refuse before accepting, so the app turns to IPv4 at once. (Accepted
	// first, to read the name, the connection would hang on a path that carries nothing.)
	if target.Addr().Is6() && b.noVPN6.Load() && !b.canDirect(target.Addr()) {
		req.Complete(true)
		return
	}
	// This goroutine is the flow's own, so waiting here for the owner of the socket stalls nothing else.
	srcAddr, _ := netip.AddrFromSlice(id.RemoteAddress.AsSlice())
	app := b.appWait(false, netip.AddrPortFrom(srcAddr.Unmap(), id.RemotePort), target)
	// IPv6 beside the VPN, but this flow is the VPN's (a program kept on it, an address no rule sends direct): refuse
	// as above.
	if b.deadEnd6(target, app) {
		req.Complete(true)
		return
	}
	needsName, watching := b.readsName(app, target.Port())
	var remote net.Conn
	var local *gonet.TCPConn
	var sniffed []byte
	var watch *flowWatch
	if needsName {
		var queue waiter.Queue
		endpoint, endpointErr := req.CreateEndpoint(&queue)
		if endpointErr != nil {
			req.Complete(true)
			return
		}
		req.Complete(false)
		local = gonet.NewTCPConn(&queue, endpoint)
		name := ""
		if target.Port() == 443 || target.Port() == 80 {
			name, sniffed = sniffTCPName(local, target.Port())
		}
		if b.blocksFlowName(name) {
			_ = local.Close()
			return
		}
		watching = watching && name != ""
		var err error
		var route geo.Route
		remote, route, err = b.dialTCPName(b.ctx, target, name, app)
		if err != nil {
			// A cancelled context is the app closing, not the site failing.
			if watching && b.ctx.Err() == nil {
				b.track.Fail(route, name, time.Now())
			}
			// We cannot send a RST after accepting the local endpoint, so close it.
			_ = local.Close()
			return
		}
		for len(sniffed) > 0 {
			n, writeErr := remote.Write(sniffed)
			if n > 0 {
				sniffed = sniffed[n:]
			}
			if writeErr != nil || n == 0 {
				if watching && b.ctx.Err() == nil {
					b.track.Fail(route, name, time.Now())
				}
				_ = local.Close()
				_ = remote.Close()
				return
			}
		}
		if watching {
			watch = &flowWatch{track: b.track, route: route, name: name}
		}
	} else {
		var err error
		remote, _, err = b.dialTCPName(b.ctx, target, "", app)
		if err != nil {
			req.Complete(true)
			return
		}
	}
	if local == nil {
		var queue waiter.Queue
		endpoint, endpointErr := req.CreateEndpoint(&queue)
		if endpointErr != nil {
			_ = remote.Close()
			req.Complete(true)
			return
		}
		req.Complete(false)
		local = gonet.NewTCPConn(&queue, endpoint)
	}
	if !b.startForward(func() { proxyTCP(local, remote, watch) }) {
		_ = local.Close()
		_ = remote.Close()
	}
}

func (b *gvisorBridge) blocksFlowName(name string) bool {
	if name == "" || b.names == nil || b.flowBlocks != nil && !b.flowBlocks() {
		return false
	}
	block, _ := b.names(name)
	return block
}

// readsName says whether a TCP flow is accepted first and read for its name before it is dialed, and whether the
// tracker watches it. Watching a TLS flow needs its name, so port 443 is read even without site rules. A flow decided by
// its program is not the site's doing: it is not watched, and needs a name only to be blocked by it.
func (b *gvisorBridge) readsName(app appVerdict, port uint16) (needsName, watching bool) {
	if app != appNone {
		return (port == 443 || port == 80) && b.apps.blocks(), false
	}
	watching = b.track != nil && port == 443
	return b.hasSiteRules != nil && b.hasSiteRules() || watching, watching
}

var noAnswerAfter = 10 * time.Second // a variable for the test

// flowWatch reads the answers of one TLS flow for the tracker: the first byte is a success; a close, a reset or
// 10 s of silence before it is a failure. Read runs on the one goroutine that copies remote -> local.
type flowWatch struct {
	track   *geo.Tracker
	route   geo.Route
	name    string
	remote  net.Conn
	closing atomic.Bool // proxyTCP is ending the flow itself (the app went away), so a read error is not the site's
	started bool
	got     bool
	silent  bool // the 10 s ran out and the failure is counted
}

func (w *flowWatch) Read(p []byte) (int, error) {
	if !w.started {
		w.started = true
		_ = w.remote.SetReadDeadline(time.Now().Add(noAnswerAfter))
	}
	for {
		n, err := w.remote.Read(p)
		if w.got || err == nil && n == 0 {
			return n, err
		}
		if n > 0 {
			w.got = true
			if !w.silent {
				_ = w.remote.SetReadDeadline(time.Time{})
			}
			w.track.OK(w.route, w.name, time.Now())
			return n, err
		}
		var timeout net.Error
		if !w.silent && errors.As(err, &timeout) && timeout.Timeout() {
			w.silent = true
			w.track.Fail(w.route, w.name, time.Now())
			_ = w.remote.SetReadDeadline(time.Time{})
			continue
		}
		// ponytail: a reset first noticed by a write (A side) is not counted, TLS clients do not write before the reply.
		if !w.silent && !w.closing.Load() {
			w.track.Fail(w.route, w.name, time.Now())
		}
		return n, err
	}
}

func proxyTCP(local, remote net.Conn, watch *flowWatch) {
	var answers io.Reader = remote
	if watch != nil {
		watch.remote = remote
		answers = watch
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(remote, local)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(local, answers)
		done <- struct{}{}
	}()
	<-done
	if watch != nil {
		watch.closing.Store(true)
	}
	_ = local.Close()
	_ = remote.Close()
	<-done
}

func (b *gvisorBridge) forwardUDP(req *udp.ForwarderRequest) {
	id := req.ID()
	address, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !ok {
		return
	}
	target := netip.AddrPortFrom(address.Unmap(), id.LocalPort)
	srcAddr, _ := netip.AddrFromSlice(id.RemoteAddress.AsSlice())
	src := netip.AddrPortFrom(srcAddr.Unmap(), id.RemotePort)
	// This runs on the packet pump (readTun), which must never wait: finding the owner of the socket may wait for a
	// table snapshot, and the outbound's ListenUDP may redial a dead QUIC session for seconds. So the endpoint is made
	// first (the flow's next packets queue on it instead of starting new requests) and the rest runs on the flow's goroutine.
	app, ready := b.appQuick(true, src, target)
	var queue waiter.Queue
	endpoint, err := req.CreateEndpoint(&queue)
	if err != nil {
		return
	}
	local := gonet.NewUDPConn(&queue, endpoint)
	if !b.startForward(func() {
		if !ready {
			app = b.appResolve(true, src)
		}
		b.runUDP(local, target, app)
	}) {
		_ = local.Close()
	}
}

// runUDP gives an accepted flow its outbound once the program is known.
func (b *gvisorBridge) runUDP(local net.Conn, target netip.AddrPort, app appVerdict) {
	flowCtx, cancel := context.WithCancel(b.ctx)
	remote, err := b.listenUDP(flowCtx, target, app)
	if err != nil {
		cancel()
		_ = local.Close()
		return
	}
	b.serveUDP(local, remote, target, flowCtx, cancel)
}

func (b *gvisorBridge) serveUDP(local net.Conn, remote packetFlow, target netip.AddrPort, flowCtx context.Context, cancel context.CancelFunc) {
	flow := &udpFlow{
		local:  local,
		remote: remote,
		target: target,
		ctx:    flowCtx,
		cancel: cancel,
		dns:    b.dns,
	}
	if target.Port() == 53 {
		flow.names, flow.direct, flow.down, flow.noVPN6, flow.doh = b.names, b.direct, &b.dnsDown, b.noVPN6.Load, b.doh
		flow.directFamily, flow.nameIsDirect = b.canDirect, b.nameIsDirect
	}
	flow.lastActivity.Store(time.Now().UnixNano())
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		flow.close()
		return
	}
	b.flows[flow] = struct{}{}
	b.mu.Unlock()
	if !b.startForward(func() {
		defer b.removeFlow(flow)
		flow.run()
	}) {
		b.removeFlow(flow)
		flow.close()
	}
}

func (b *gvisorBridge) removeFlow(flow *udpFlow) {
	b.mu.Lock()
	delete(b.flows, flow)
	b.mu.Unlock()
}

type udpFlow struct {
	local        net.Conn // the app's side; a *gonet.UDPConn
	remote       packetFlow
	target       netip.AddrPort
	ctx          context.Context
	cancel       context.CancelFunc
	lastActivity atomic.Int64
	dns          *dnsMemory
	once         sync.Once

	// Set for port 53 only; names == nil leaves every packet alone.
	names        func(string) (bool, netip.AddrPort)
	direct       outbound
	down         *atomic.Int64
	noVPN6       func() bool  // port 53 only: the VPN carries no IPv6
	doh          *dohResolver // port 53 only; nil: questions for the VPN stay plain
	directFamily func(netip.Addr) bool
	nameIsDirect func(string) bool

	sendMu  sync.Mutex // the VPN flow takes one writer at a time (Hysteria2 reuses one send buffer)
	mu      sync.Mutex // guards the fields below; never held across a send
	dflow   packetFlow // the flow to the regional resolver, made at the first direct question
	dtarget netip.AddrPort
	pending map[uint16]*dnsAsk
	closed  bool
}

// dnsAsk is a question sent to a regional resolver and not yet answered.
type dnsAsk struct {
	payload []byte
	end     int // where its question section ends
	timer   *time.Timer
}

var (
	dnsDirectWait  = 2 * time.Second  // silence after which the question goes through the VPN as before
	dnsDirectPause = 30 * time.Second // after one such silence, regional resolvers rest this long (a blocked one would cost every question 2 s)
)

// dnsPacket handles a DNS question on its way out and says whether it did: a blocked name is answered here, and a
// name that goes direct is sent to the regional resolver. Everything else, and every failure, returns false and the
// packet goes through the VPN.
func (f *udpFlow) dnsPacket(payload []byte) bool {
	name, end, ok := dnsQuestion(payload)
	if !ok {
		// Another kind of question (TXT, a name with "_"...) is not ours to judge, but it belongs in the DoH too.
		return len(payload) > 12 && payload[2]&0xF8 == 0 && f.askDoH(payload)
	}
	block, resolver := false, netip.AddrPort{}
	if f.names != nil {
		block, resolver = f.names(name)
	}
	if block {
		_, _ = f.local.Write(blockedAnswer(payload, end))
		return true
	}
	isAAAA := payload[end-4] == 0 && payload[end-3] == dnsTypeAAAA
	// A name that goes direct on a machine without IPv6 beside the tunnel must not get IPv6 addresses: the app would
	// connect to one, the flow could not leave, and the app would not fall back to IPv4.
	if isAAAA && !f.canDirect6() && (resolver.IsValid() || f.nameIsDirect != nil && f.nameIsDirect(name)) {
		_, _ = f.local.Write(noData(payload, end))
		return true
	}
	// A name that goes through a VPN without IPv6 gets no IPv6 addresses (see noVPN6).
	if !resolver.IsValid() && isAAAA && f.noVPN6 != nil && f.noVPN6() {
		_, _ = f.local.Write(noData(payload, end))
		return true
	}
	if !resolver.IsValid() || f.direct == nil || time.Now().UnixNano() < f.down.Load() {
		return f.askDoH(payload)
	}
	return f.askDirect(payload, end, resolver) || f.askDoH(payload)
}

func (f *udpFlow) canDirect6() bool {
	if f.directFamily != nil {
		return f.directFamily(netip.IPv6Loopback())
	}
	return directIPv6()
}

// askDoH sends a question that goes through the VPN to the DoH resolver, when there is one and it is not resting. The
// round runs on its own goroutine (the read loop must not wait); a failure sends the same question through the VPN.
func (f *udpFlow) askDoH(payload []byte) bool {
	if !f.doh.ready() {
		return false
	}
	go func() {
		defer func() {
			if r := recover(); r != nil {
				safe.Report("doh round", r)
			}
		}()
		answer := f.doh.ask(f.ctx, payload)
		if f.ctx.Err() != nil {
			return
		}
		if answer == nil {
			f.doh.rest()
			_ = f.send(payload)
			return
		}
		if f.dns != nil {
			f.dns.remember(answer)
		}
		f.lastActivity.Store(time.Now().UnixNano())
		if _, err := f.local.Write(answer); err != nil {
			f.close()
		}
	}()
	return true
}

func (f *udpFlow) askDirect(payload []byte, end int, resolver netip.AddrPort) bool {
	f.mu.Lock()
	flow, target, closed := f.dflow, f.dtarget, f.closed
	f.mu.Unlock()
	if closed || flow != nil && target != resolver {
		return false
	}
	if flow == nil {
		var err error
		if flow, err = f.direct.ListenUDP(f.ctx); err != nil {
			return false
		}
		f.mu.Lock()
		if f.closed {
			f.mu.Unlock()
			_ = flow.Close()
			return false
		}
		f.dflow, f.dtarget = flow, resolver
		f.mu.Unlock()
		go f.readDirect(flow, resolver)
	}
	id := uint16(payload[0])<<8 | uint16(payload[1])
	ask := &dnsAsk{payload: payload, end: end}
	f.mu.Lock()
	if f.pending == nil {
		f.pending = make(map[uint16]*dnsAsk)
	}
	old := f.pending[id]
	var oldTimer *time.Timer
	if old != nil {
		oldTimer = old.timer
	}
	f.pending[id] = ask
	f.mu.Unlock()
	if old != nil {
		if oldTimer != nil {
			oldTimer.Stop()
		}
		// The same id again before an answer: a repeat of the same question simply takes its place; another
		// question would leave the first with no answer from either side, so that one goes through the VPN.
		if !bytes.Equal(old.payload[2:old.end], payload[2:end]) {
			_ = f.send(old.payload)
		}
	}
	if err := flow.WriteTo(payload, resolver); err != nil {
		f.settle(id, ask)
		f.down.Store(time.Now().Add(dnsDirectPause).UnixNano())
		return false
	}
	timer := time.AfterFunc(dnsDirectWait, func() { f.fallback(id, ask) })
	f.mu.Lock()
	if f.pending[id] == ask {
		ask.timer = timer
		timer = nil
	}
	f.mu.Unlock()
	if timer != nil { // answered, or the flow closed, before the timer existed
		timer.Stop()
	}
	return true
}

// settle takes a question off the pending list, if it is still the one for id.
func (f *udpFlow) settle(id uint16, ask *dnsAsk) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pending[id] != ask {
		return false
	}
	delete(f.pending, id)
	if ask.timer != nil {
		ask.timer.Stop()
	}
	return true
}

// fallback asks through the VPN a question the regional resolver left unanswered.
func (f *udpFlow) fallback(id uint16, ask *dnsAsk) {
	if !f.settle(id, ask) {
		return
	}
	f.down.Store(time.Now().Add(dnsDirectPause).UnixNano())
	_ = f.send(ask.payload)
}

func (f *udpFlow) send(payload []byte) error {
	f.sendMu.Lock()
	defer f.sendMu.Unlock()
	return f.remote.WriteTo(payload, f.target)
}

// readDirect hands the app the answers of the regional resolver. An answer counts only for a pending question: same
// id and same question section.
func (f *udpFlow) readDirect(flow packetFlow, resolver netip.AddrPort) {
	for {
		payload, source, err := flow.ReadFrom()
		if err != nil {
			return
		}
		if source != resolver || len(payload) < 2 {
			continue
		}
		id := uint16(payload[0])<<8 | uint16(payload[1])
		f.mu.Lock()
		ask := f.pending[id]
		f.mu.Unlock()
		if ask == nil || len(payload) < ask.end || !bytes.Equal(payload[12:ask.end], ask.payload[12:ask.end]) || !f.settle(id, ask) {
			continue
		}
		if f.dns != nil {
			f.dns.remember(payload)
		}
		f.lastActivity.Store(time.Now().UnixNano())
		if _, err := f.local.Write(payload); err != nil {
			f.close()
			return
		}
	}
}

func (f *udpFlow) run() {
	defer f.close()
	done := make(chan struct{}, 2)
	// a panic in either half (the DNS reader takes what any program sent) ends this flow only
	failed := func(r any) {
		if r != nil {
			safe.Report("udp flow", r)
			done <- struct{}{}
		}
	}
	go func() {
		defer func() { failed(recover()) }()
		buf := make([]byte, 65535)
		for {
			// No deadline: closing local (the idle timer, the context, the other side) wakes this read with an error.
			n, err := f.local.Read(buf)
			if err != nil {
				done <- struct{}{}
				return
			}
			f.lastActivity.Store(time.Now().UnixNano())
			payload := append([]byte(nil), buf[:n]...)
			if (f.names != nil || f.noVPN6 != nil || f.doh != nil || f.nameIsDirect != nil) && f.dnsPacket(payload) {
				continue
			}
			if err := f.send(payload); err != nil {
				done <- struct{}{}
				return
			}
		}
	}()
	go func() {
		defer func() { failed(recover()) }()
		for {
			payload, source, err := f.remote.ReadFrom()
			if err != nil {
				done <- struct{}{}
				return
			}
			if source != f.target {
				continue
			}
			if f.target.Port() == 53 && f.dns != nil {
				f.dns.remember(payload)
			}
			f.lastActivity.Store(time.Now().UnixNano())
			if _, err := f.local.Write(payload); err != nil {
				done <- struct{}{}
				return
			}
		}
	}()

	// One timer, moved to what is left of the idle time each time it fires: a flow that is silent wakes no one twice.
	idleTimeout := hy2UDPIdleTimeout
	if f.target.Port() == 53 {
		idleTimeout = dnsUDPIdleTimeout
	}
	idle := time.NewTimer(idleTimeout)
	defer idle.Stop()
	idleC := idle.C
	ctxDone := f.ctx.Done()
	completed := 0
	for completed < 2 {
		select {
		case <-done:
			completed++
			f.close()
			ctxDone, idleC = nil, nil
		case <-ctxDone:
			f.close()
			ctxDone, idleC = nil, nil
		case <-idleC:
			if rest := idleTimeout - time.Since(time.Unix(0, f.lastActivity.Load())); rest > 0 {
				idle.Reset(rest)
			} else {
				f.close()
				ctxDone, idleC = nil, nil
			}
		}
	}
}

func (f *udpFlow) close() {
	f.once.Do(func() {
		f.cancel()
		f.mu.Lock()
		f.closed = true
		dflow := f.dflow
		for _, ask := range f.pending {
			if ask.timer != nil {
				ask.timer.Stop()
			}
		}
		clear(f.pending)
		f.mu.Unlock()
		_ = f.remote.Close()
		if dflow != nil {
			_ = dflow.Close()
		}
		_ = f.local.Close()
	})
}

func (b *gvisorBridge) Close() {
	if b == nil {
		return
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.closed = true
	flows := make([]*udpFlow, 0, len(b.flows))
	for flow := range b.flows {
		flows = append(flows, flow)
	}
	b.mu.Unlock()

	b.cancel()
	b.doh.close()
	for _, flow := range flows {
		flow.close()
	}
	b.link.Close()
	b.stack.Close()
	_ = b.tun.Close()
	b.wg.Wait()
}

// deadEnd6 says whether an IPv6 flow would go into a VPN that carries no IPv6, judged before the flow is accepted: by
// its program, its address and the names remembered for it.
// ponytail: a site rule known only by the name inside the flow is not seen here, so such a site loses its direct IPv6
// and goes direct over IPv4; read the name first if that ever matters. UDP is left alone: QUIC gives up by itself.
func (b *gvisorBridge) deadEnd6(target netip.AddrPort, app appVerdict) bool {
	if !target.Addr().Is6() || !b.noVPN6.Load() {
		return false
	}
	_, route := selectOutbound(target, "", b.rememberedNames(target, app, ""), b.shouldDirect, app, b.vpn, b.direct, b.canDirect)
	return route == geo.ViaVPN
}

// rememberedNames are the names the resolver gave this address: what the rules have when a flow shows no name.
func (b *gvisorBridge) rememberedNames(target netip.AddrPort, app appVerdict, name string) []string {
	if app == appNone && name == "" && b.hasSiteRules != nil && b.hasSiteRules() && b.dns != nil {
		return b.dns.lookupNames(target.Addr())
	}
	return nil
}

func (b *gvisorBridge) dialTCP(ctx context.Context, target netip.AddrPort) (net.Conn, error) {
	conn, _, err := b.dialTCPName(ctx, target, "", appNone)
	return conn, err
}

// dialTCPName also says which route the flow was given, even when the dial fails.
func (b *gvisorBridge) dialTCPName(ctx context.Context, target netip.AddrPort, name string, app appVerdict) (net.Conn, geo.Route, error) {
	out, route := selectOutbound(target, name, b.rememberedNames(target, app, name), b.shouldDirect, app, b.vpn, b.direct, b.canDirect)
	conn, err := out.DialTCP(ctx, target)
	return conn, route, err
}

func (b *gvisorBridge) listenUDP(ctx context.Context, target netip.AddrPort, app appVerdict) (packetFlow, error) {
	name := ""
	var remembered []string
	if app == appNone && target.Port() != 53 && b.hasSiteRules != nil && b.hasSiteRules() && b.dns != nil {
		remembered = b.dns.lookupNames(target.Addr())
	}
	out, _ := selectOutbound(target, name, remembered, b.shouldDirect, app, b.vpn, b.direct, b.canDirect)
	return out.ListenUDP(ctx)
}

func defaultDirectFamily(addr netip.Addr) bool { return addr.Is4() || directIPv6() }
func (b *gvisorBridge) canDirect(addr netip.Addr) bool {
	if b.directFamily != nil {
		return b.directFamily(addr)
	}
	return defaultDirectFamily(addr)
}

// selectOutbound: the program's verdict replaces the site and address rules in its own direction. The DNS port, the
// addresses that cannot go direct and IPv6 without a direct path stay as they are (block works before this, by name).
func selectOutbound(target netip.AddrPort, name string, remembered []string, shouldDirect func(netip.Addr, string, []string) bool, app appVerdict, vpn, direct outbound, family ...func(netip.Addr) bool) (outbound, geo.Route) {
	address := target.Addr()
	canDirect := defaultDirectFamily
	if len(family) > 0 {
		canDirect = family[0]
	}
	if app == appVPN {
		return vpn, geo.ViaVPN
	}
	// Keep the adapter's configured DNS resolver on the VPN.
	if direct != nil && target.Port() != 53 && directAddressAllowed(address) && (app == appDirect || shouldDirect != nil && shouldDirect(address, name, remembered)) && canDirect(address) {
		return direct, geo.ViaDirect
	}
	return vpn, geo.ViaVPN
}

// countedOutbound counts what arrives through the VPN (and, in tx, what goes out; nil: not counted). The adapter's own
// counter will not do here: in the forwarder modes it also counts the answers of direct flows, and a busy machine would
// hide a dead server for ever.
type countedOutbound struct {
	outbound
	rx, tx *atomic.Uint64
}

func (o countedOutbound) DialTCP(ctx context.Context, target netip.AddrPort) (net.Conn, error) {
	conn, err := o.outbound.DialTCP(ctx, target)
	if err != nil {
		return nil, err
	}
	return countedConn{conn, o.rx, o.tx}, nil
}

func (o countedOutbound) ListenUDP(ctx context.Context) (packetFlow, error) {
	flow, err := o.outbound.ListenUDP(ctx)
	if err != nil {
		return nil, err
	}
	return countedFlow{flow, o.rx, o.tx}, nil
}

type countedConn struct {
	net.Conn
	rx, tx *atomic.Uint64
}

func (c countedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if c.tx != nil {
		c.tx.Add(uint64(n))
	}
	return n, err
}

func (c countedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.rx.Add(uint64(n))
	return n, err
}

type countedFlow struct {
	packetFlow
	rx, tx *atomic.Uint64
}

func (f countedFlow) WriteTo(payload []byte, to netip.AddrPort) error {
	err := f.packetFlow.WriteTo(payload, to)
	if err == nil && f.tx != nil {
		f.tx.Add(uint64(len(payload)))
	}
	return err
}

func (f countedFlow) ReadFrom() ([]byte, netip.AddrPort, error) {
	payload, source, err := f.packetFlow.ReadFrom()
	f.rx.Add(uint64(len(payload)))
	return payload, source, err
}
