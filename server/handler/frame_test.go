package handler

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"testing/iotest"
	"time"

	"github.com/songgao/packets/ethernet"
)

func TestCSTPFrameBoundaries(t *testing.T) {
	first := []byte("STF\x01\x00\x03\x00\x00abc")
	second := []byte("STF\x01\x00\x00\x07\x00")
	stream := append(first, second...)
	for _, reader := range []io.Reader{bytes.NewReader(stream), iotest.OneByteReader(bytes.NewReader(stream))} {
		buf := make([]byte, BufferSize)
		for _, want := range [][]byte{first, second} {
			n, err := readCSTPFrame(reader, buf)
			if err != nil || !bytes.Equal(buf[:n], want) {
				t.Fatalf("frame %x: %v", buf[:n], err)
			}
		}
	}
	for _, bad := range [][]byte{first[:7], first[:9], []byte("STF\x01\xff\xff\x00\x00")} {
		if _, err := readCSTPFrame(bytes.NewReader(bad), make([]byte, BufferSize)); err == nil {
			t.Fatal("accepted malformed frame")
		}
	}
}

func TestTunnelSource(t *testing.T) {
	packet := make([]byte, 20)
	packet[0], packet[3] = 0x45, 20
	ip := net.IPv4(10, 0, 0, 1)
	copy(packet[12:], ip.To4())
	if !validTunnelSource(packet, ip) || validTunnelSource(packet, net.IPv4(10, 0, 0, 2)) || validTunnelSource(packet[:19], ip) {
		t.Fatal("unexpected source check")
	}
	packet[0] = 0x46
	if validTunnelSource(packet, ip) {
		t.Fatal("truncated header accepted")
	}
}

func TestCSTPMixedStream(t *testing.T) {
	var stream bytes.Buffer
	offsets := []int{0}
	for i := 0; i < 10000; i++ {
		n := (i * 37) % (BufferSize - len(plHeader) + 1)
		h := bytes.Clone(plHeader)
		binary.BigEndian.PutUint16(h[4:], uint16(n))
		stream.Write(h)
		stream.Write(bytes.Repeat([]byte{byte(i)}, n))
		offsets = append(offsets, stream.Len())
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	a.SetDeadline(time.Now().Add(6 * time.Second))
	go func() {
		defer b.Close()
		s := stream.Bytes()
		for i := 0; len(s) > 0; i++ {
			n := min(1+(i*149)%8192, len(s))
			if _, err := b.Write(s[:n]); err != nil {
				return
			}
			s = s[n:]
		}
	}()
	r := bufio.NewReader(a)
	buf := make([]byte, BufferSize)
	for i := 0; i < 10000; i++ {
		n, err := readCSTPFrame(r, buf)
		if err != nil || !bytes.Equal(buf[:n], stream.Bytes()[offsets[i]:offsets[i+1]]) {
			t.Fatalf("frame %d mismatch: %v", i, err)
		}
	}
	if _, err := readCSTPFrame(r, buf); err != io.EOF {
		t.Fatal(err)
	}
}

func TestEthernetHeaderLength(t *testing.T) {
	for _, tc := range []struct {
		tag  uint16
		size int
	}{{0x0800, 14}, {0x8100, 18}, {0x88a8, 22}} {
		frame := make(ethernet.Frame, tc.size)
		binary.BigEndian.PutUint16(frame[12:], tc.tag)
		for n := 0; n <= tc.size; n++ {
			if hasEthernetHeader(frame[:n]) != (n == tc.size) {
				t.Fatalf("tag %x length %d", tc.tag, n)
			}
		}
	}
}
