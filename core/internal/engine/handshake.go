//go:build windows || darwin

package engine

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/apernet/hysteria/core/v2/client"
	"github.com/apernet/hysteria/extras/v2/obfs"
	"github.com/apernet/hysteria/extras/v2/transport/udphop"
	"github.com/mistgate/mistgate-client/core/internal/profile"
	"github.com/mistgate/mistgate-client/core/internal/xray"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type socketControl = func(string, string, syscall.RawConn) error
type hy2ObfsFactory struct {
	kind     string
	password []byte
	listen   func() (net.PacketConn, error)
}

func (f hy2ObfsFactory) New(net.Addr) (net.PacketConn, error) {
	listen := f.listen
	if listen == nil {
		listen = func() (net.PacketConn, error) { return net.ListenUDP("udp", nil) }
	}
	packetConn, err := listen()
	if err != nil {
		return nil, errors.New("open Hysteria2 UDP socket")
	}
	return wrapHy2Obfs(packetConn, f.kind, f.password)
}

func wrapHy2Obfs(packetConn net.PacketConn, kind string, password []byte) (net.PacketConn, error) {
	var wrapped net.PacketConn
	var err error
	if kind == "none" {
		return packetConn, nil
	}
	if kind == "gecko" {
		wrapped, err = obfs.WrapPacketConnGecko(packetConn, obfs.GeckoOptions{Password: password})
	} else {
		wrapped, err = obfs.WrapPacketConnSalamander(packetConn, password)
	}
	if err != nil {
		_ = packetConn.Close()
		return nil, errors.New("configure Hysteria2 obfuscation")
	}
	return wrapped, nil
}

type hy2HopFactory struct {
	kind     string
	password []byte
	interval time.Duration
	control  socketControl
	ipv6     bool
}

func (f hy2HopFactory) New(addr net.Addr) (net.PacketConn, error) {
	hopAddr, ok := addr.(*udphop.UDPHopAddr)
	if !ok {
		return nil, errors.New("invalid Hysteria2 port hopping address")
	}
	listenUDP := func() (net.PacketConn, error) {
		var config net.ListenConfig
		config.Control = f.control
		network := "udp4"
		if f.ipv6 {
			network = "udp6"
		}
		return config.ListenPacket(context.Background(), network, ":0")
	}
	interval := udphop.HopIntervalConfig{}
	if f.interval > 0 {
		interval.Min, interval.Max = f.interval, f.interval
	}
	packetConn, err := udphop.NewUDPHopPacketConn(hopAddr, interval, listenUDP)
	if err != nil {
		return nil, errors.New("open Hysteria2 hopping socket")
	}
	return wrapHy2Obfs(packetConn, f.kind, f.password)
}

func startHy2Scoped(ctx context.Context, p *profile.Hy2, endpoint netip.AddrPort, socket func() (socketControl, error), scopeAll bool) (client.Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if p.Insecure {
		slog.Warn("Hysteria2 TLS verification is disabled")
	}
	connectCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	type result struct {
		client client.Client
		err    error
	}
	done := make(chan result, 1)
	go func() {
		var serverAddr net.Addr = &net.UDPAddr{IP: net.IP(endpoint.Addr().AsSlice()), Port: int(endpoint.Port()), Zone: endpoint.Addr().Zone()}
		var connFactory client.ConnFactory
		if p.Ports != "" {
			hopAddr, err := udphop.ResolveUDPHopAddr(net.JoinHostPort(endpoint.Addr().String(), p.Ports))
			if err != nil {
				done <- result{err: errors.New("configure Hysteria2 port hopping")}
				return
			}
			control, err := socket()
			if err != nil {
				done <- result{err: errors.New("select Hysteria2 physical interface")}
				return
			}
			serverAddr = hopAddr
			connFactory = hy2HopFactory{
				kind: p.Obfs, password: []byte(p.ObfsPassword), interval: p.HopInterval,
				control: control, ipv6: endpoint.Addr().Is6(),
			}
		} else if scopeAll {
			control, err := socket()
			if err != nil {
				done <- result{err: err}
				return
			}
			network := "udp4"
			if endpoint.Addr().Is6() {
				network = "udp6"
			}
			conf := net.ListenConfig{Control: control}
			connFactory = hy2ObfsFactory{kind: p.Obfs, password: []byte(p.ObfsPassword), listen: func() (net.PacketConn, error) { return conf.ListenPacket(context.Background(), network, ":0") }}
		} else if p.Obfs != "none" {
			connFactory = hy2ObfsFactory{kind: p.Obfs, password: []byte(p.ObfsPassword)}
		}
		tlsConfig := client.TLSConfig{ServerName: p.ServerName}
		if p.HasPin {
			pin := p.PinSHA256
			tlsConfig.InsecureSkipVerify = true
			tlsConfig.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 {
					return errors.New("server certificate missing")
				}
				sum := sha256.Sum256(rawCerts[0])
				if subtle.ConstantTimeCompare(sum[:], pin[:]) != 1 {
					return errors.New("server certificate pin mismatch")
				}
				return nil
			}
		} else {
			tlsConfig.InsecureSkipVerify = p.Insecure
		}
		config := &client.Config{ServerAddr: serverAddr, Auth: p.Auth, TLSConfig: tlsConfig, ConnFactory: connFactory}
		hclient, err := client.NewReconnectableClient(func() (*client.Config, error) { return config, nil }, nil, false)
		done <- result{client: hclient, err: err}
	}()
	select {
	case outcome := <-done:
		return outcome.client, outcome.err
	case <-connectCtx.Done():
		go func() {
			outcome := <-done
			if outcome.client != nil {
				_ = outcome.client.Close()
			}
		}()
		return nil, connectCtx.Err()
	}
}

var errVLESSPort = errors.New("VLESS port does not answer")

// startVLESS starts Xray for p and proves the path with a whole handshake through the server before any adapter exists,
// as the Hysteria2 client does by connecting: Xray itself connects only when the first stream is asked for. The
// instance is closed on every failure.
func startVLESSScoped(ctx context.Context, p *profile.VLESS, server netip.Addr, iface string, control socketControl) (*xray.Instance, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// A closed or filtered port first: over xhttp Xray reports it only in its own log, which is off, and the check
	// below would call it a rejected key.
	dialer := net.Dialer{Timeout: 3 * time.Second, Control: control}
	probe, err := dialer.DialContext(ctx, "tcp", netip.AddrPortFrom(server, uint16(p.Port)).String())
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errVLESSPort
	}
	_ = probe.Close()
	x, err := xray.Start(p, server, iface)
	if err != nil {
		return nil, err
	}
	checkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := x.CheckAny(checkCtx); err != nil {
		_ = x.Close()
		return nil, err
	}
	return x, nil
}

// startAWGHandshake brings the device up and waits for the first handshake. The time it returns is from the
// initiation to the answer, to 5 ms: the round trip the window shows.
func startAWGScoped(ctx context.Context, tunDevice tun.Device, p *profile.AWG, endpoint netip.AddrPort, bind conn.Bind, setAWG func(*device.Device) bool) (time.Duration, error) {
	if err := ctx.Err(); err != nil {
		_ = tunDevice.Close()
		return 0, err
	}
	gated := newGatedTun(tunDevice)
	awgDevice := device.NewDevice(gated, bind, device.NewLogger(device.LogLevelSilent, ""))
	if !setAWG(awgDevice) {
		return 0, context.Canceled
	}
	if err := awgDevice.IpcSet(p.UAPI(endpoint)); err != nil {
		gated.release()
		awgDevice.Close()
		return 0, errors.New("configure AmneziaWG device")
	}
	gated.release()
	if err := awgDevice.Up(); err != nil {
		awgDevice.Close()
		return 0, errors.New("start AmneziaWG device")
	}
	keyBytes, err := hex.DecodeString(p.ServerKey)
	if err != nil || len(keyBytes) != 32 {
		awgDevice.Close()
		return 0, errors.New("decode AmneziaWG peer key")
	}
	var serverKey [32]byte
	copy(serverKey[:], keyBytes)
	peer := awgDevice.LookupPeer(device.NoisePublicKey(serverKey))
	if peer == nil {
		awgDevice.Close()
		return 0, errors.New("find AmneziaWG peer")
	}
	sent := time.Now()
	if err := peer.SendHandshakeInitiation(false); err != nil {
		awgDevice.Close()
		return 0, errors.New("send AmneziaWG handshake")
	}
	if err := waitAWGHandshake(ctx, awgDevice, p.ServerKey, 10*time.Second); err != nil {
		awgDevice.Close()
		return 0, err
	}
	return time.Since(sent), nil
}

type gatedTun struct {
	tun.Device
	first     sync.Once
	readyOnce sync.Once
	closeOnce sync.Once
	ready     chan struct{}
	done      chan struct{}
	closeErr  error
}

func newGatedTun(device tun.Device) *gatedTun {
	return &gatedTun{Device: device, ready: make(chan struct{}), done: make(chan struct{})}
}

func (g *gatedTun) release() { g.readyOnce.Do(func() { close(g.ready) }) }

func (g *gatedTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	first := false
	g.first.Do(func() { first = true })
	if first {
		select {
		case <-g.ready:
			return 0, nil
		case <-g.done:
			return 0, net.ErrClosed
		}
	}
	return g.Device.Read(bufs, sizes, offset)
}

func (g *gatedTun) Close() error {
	g.closeOnce.Do(func() {
		close(g.done)
		g.closeErr = g.Device.Close()
	})
	return g.closeErr
}

func waitAWGHandshake(ctx context.Context, awgDevice *device.Device, serverKey string, timeout time.Duration) error {
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		text, err := awgDevice.IpcGet()
		if err == nil && awgHandshakeSeen(text, serverKey) {
			return nil
		}
		select {
		case <-ticker.C:
		case <-timer.C:
			return errors.New("wait for AmneziaWG handshake timed out")
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func awgHandshakeSeen(text, serverKey string) bool {
	scanner := bufio.NewScanner(strings.NewReader(text))
	var activePeer bool
	for scanner.Scan() {
		key, value, ok := strings.Cut(scanner.Text(), "=")
		if !ok {
			continue
		}
		if key == "public_key" {
			activePeer = strings.EqualFold(value, serverKey)
		} else if activePeer && key == "last_handshake_time_sec" {
			seconds, err := strconv.ParseInt(value, 10, 64)
			return err == nil && seconds > 0
		}
	}
	return false
}
