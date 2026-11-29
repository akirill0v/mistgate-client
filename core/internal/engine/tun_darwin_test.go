package engine

import (
	"bytes"
	"encoding/binary"
	"slices"
	"testing"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.org/x/sys/unix"
)

// Model the pinned driver's framing contract without creating a utun device.
type framedTun struct {
	tun.Device
	frame []byte
}

func (f *framedTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	sizes[0] = copy(bufs[0][offset-4:], f.frame) - 4
	return 1, nil
}

func (f *framedTun) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		family := uint32(unix.AF_INET)
		if b[offset]>>4 == 6 {
			family = unix.AF_INET6
		}
		binary.BigEndian.PutUint32(b[offset-4:offset], family)
		f.frame = slices.Clone(b[offset-4:])
	}
	return len(bufs), nil
}

func TestUTunPacketBoundary(t *testing.T) {
	for _, tc := range []struct {
		version byte
		size    int
		family  uint32
	}{{0x45, 20, unix.AF_INET}, {0x60, 40, unix.AF_INET6}} {
		for _, offset := range []int{0, 2, 4, 16} {
			raw := &framedTun{}
			dev := &packetUTun{Device: raw}
			input := bytes.Repeat([]byte{0xab}, offset+tc.size)
			input[offset] = tc.version
			want := slices.Clone(input)
			if n, err := dev.Write([][]byte{input}, offset); n != 1 || err != nil {
				t.Fatalf("Write = %d, %v", n, err)
			}
			if !bytes.Equal(input, want) || binary.BigEndian.Uint32(raw.frame) != tc.family || !bytes.Equal(raw.frame[4:], want[offset:]) {
				t.Fatalf("bad framing: %x, input %x", raw.frame, input)
			}
			got := bytes.Repeat([]byte{0xab}, len(want))
			var sizes [1]int
			if n, err := dev.Read([][]byte{got}, sizes[:], offset); n != 1 || err != nil || sizes[0] != tc.size || !bytes.Equal(got, want) {
				t.Fatalf("Read = %d, %v, size %d, bytes %x", n, err, sizes[0], got)
			}
		}
	}
	raw := &framedTun{}
	dev := &packetUTun{Device: raw}
	for _, invalid := range [][]byte{nil, {0x10}, {0x45}, {0x60}} {
		if n, err := dev.Write([][]byte{invalid}, 0); n != 0 || err == nil || raw.frame != nil {
			t.Fatalf("invalid Write = %d, %v; frame %x", n, err, raw.frame)
		}
	}
	raw.frame = append([]byte{0, 0, 0, unix.AF_INET, 0x45}, make([]byte, 20)...)
	if n, err := dev.Read([][]byte{make([]byte, 20)}, make([]int, 1), 0); n != 0 || err == nil {
		t.Fatalf("truncated Read = %d, %v", n, err)
	}
	for _, frame := range [][]byte{{0, 0}, {0, 0, 0, unix.AF_INET}, append([]byte{0, 0, 0, 99, 0x45}, make([]byte, 19)...), append([]byte{0, 0, 0, unix.AF_INET, 0x60}, make([]byte, 39)...)} {
		raw.frame = frame
		if n, err := dev.Read([][]byte{make([]byte, 40)}, make([]int, 1), 0); n != 0 || err == nil {
			t.Fatalf("invalid Read %x = %d, %v", frame, n, err)
		}
	}
}
