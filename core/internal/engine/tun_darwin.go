package engine

import (
	"encoding/binary"
	"io"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.org/x/sys/unix"
)

const utunHeaderSize = 4

// openPacketUTun creates a dynamically named utun with the requested MTU.
// The caller owns the returned device and must close it.
func openPacketUTun(mtu int) (tun.Device, error) {
	dev, err := tun.CreateTUN("utun", mtu)
	if err != nil {
		return nil, err
	}
	return &packetUTun{Device: dev}, nil
}

// packetUTun gives the pinned Darwin driver its required four bytes of
// headroom. The driver writes/reads the prefix; callers only see IP packets.
type packetUTun struct{ tun.Device }

func (t *packetUTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if len(bufs) == 0 || len(sizes) == 0 || offset < 0 || offset >= len(bufs[0]) {
		return 0, io.ErrShortBuffer
	}
	// ponytail: one scratch allocation per packet to preserve caller headroom;
	// reuse separate read/write scratch if allocation profiles justify it.
	capacity := len(bufs[0]) - offset
	// A spare byte distinguishes an exact fit from a truncated datagram.
	frame := make([]byte, utunHeaderSize+capacity+1)
	var lengths [1]int
	n, err := t.Device.Read([][]byte{frame}, lengths[:], utunHeaderSize)
	if err != nil {
		return 0, err
	}
	if n != 1 || lengths[0] <= 0 {
		return 0, unix.EINVAL
	}
	if lengths[0] > capacity {
		return 0, io.ErrShortBuffer
	}
	packet := frame[utunHeaderSize : utunHeaderSize+lengths[0]]
	family := utunFamily(packet)
	if family == 0 || binary.BigEndian.Uint32(frame) != family {
		return 0, unix.EAFNOSUPPORT
	}
	sizes[0] = copy(bufs[0][offset:], packet)
	return 1, nil
}

func (t *packetUTun) Write(bufs [][]byte, offset int) (int, error) {
	for i, buf := range bufs {
		if offset < 0 || offset >= len(buf) {
			return i, io.ErrShortBuffer
		}
		packet := buf[offset:]
		if utunFamily(packet) == 0 {
			return i, unix.EAFNOSUPPORT
		}
		frame := make([]byte, utunHeaderSize+len(packet))
		copy(frame[utunHeaderSize:], packet)
		n, err := t.Device.Write([][]byte{frame}, utunHeaderSize)
		if err != nil {
			return i + n, err
		}
		if n != 1 {
			return i, io.ErrShortWrite
		}
	}
	return len(bufs), nil
}

func utunFamily(packet []byte) uint32 {
	switch packet[0] >> 4 {
	case 4:
		if len(packet) >= 20 {
			return unix.AF_INET
		}
	case 6:
		if len(packet) >= 40 {
			return unix.AF_INET6
		}
	}
	return 0
}
