package handler

import (
	"bytes"
	"io"
	"net"
	"testing"
	"testing/iotest"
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
