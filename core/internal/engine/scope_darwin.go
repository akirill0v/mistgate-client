package engine

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"sync"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/mistgate/mistgate-client/core/internal/netcfg"
)

type uplinkKey struct{}

func directSocketControl(ctx context.Context, addr netip.Addr) (socketControl, error) {
	uplink, ok := ctx.Value(uplinkKey{}).(netcfg.Uplink)
	if !ok {
		var err error
		uplink, err = netcfg.PhysicalUplink(ctx)
		if err != nil {
			return nil, err
		}
	}
	_, err := uplink.Interface(addr)
	return uplink.Control, err
}

var directIPv6 = func() bool {
	uplink, err := netcfg.PhysicalUplink(context.Background())
	if err != nil {
		return false
	}
	_, err = uplink.Interface(netip.IPv6Loopback())
	return err == nil
}

// AWG configures one numeric peer; listen only on its family and bind before opening the socket.
type scopedAWGBind struct {
	network string
	listen  net.ListenConfig
	mu      sync.Mutex
	socket  *net.UDPConn
}

func (b *scopedAWGBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.socket != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	c, err := b.listen.ListenPacket(context.Background(), b.network, ":"+strconv.Itoa(int(port)))
	if err != nil {
		return nil, 0, err
	}
	socket := c.(*net.UDPConn)
	b.socket = socket
	receive := func(packets [][]byte, sizes []int, endpoints []conn.Endpoint) (int, error) {
		n, addr, err := socket.ReadFromUDPAddrPort(packets[0])
		if err != nil {
			return 0, err
		}
		sizes[0] = n
		endpoints[0] = &conn.StdNetEndpoint{AddrPort: addr}
		return 1, nil
	}
	return []conn.ReceiveFunc{receive}, socket.LocalAddr().(*net.UDPAddr).AddrPort().Port(), nil
}
func (b *scopedAWGBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.socket == nil {
		return nil
	}
	err := b.socket.Close()
	b.socket = nil
	return err
}
func (b *scopedAWGBind) SetMark(uint32) error { return nil }
func (b *scopedAWGBind) BatchSize() int       { return 1 }
func (b *scopedAWGBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	return (*conn.StdNetBind)(nil).ParseEndpoint(s)
}
func (b *scopedAWGBind) Send(packets [][]byte, ep conn.Endpoint) error {
	endpoint, ok := ep.(*conn.StdNetEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	b.mu.Lock()
	socket := b.socket
	b.mu.Unlock()
	if socket == nil {
		return net.ErrClosed
	}
	for _, packet := range packets {
		if _, err := socket.WriteToUDPAddrPort(packet, endpoint.AddrPort); err != nil {
			return err
		}
	}
	return nil
}
