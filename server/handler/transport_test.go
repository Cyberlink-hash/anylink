package handler

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/bjdgyc/anylink/base"
	"github.com/bjdgyc/anylink/dbdata"
	"github.com/bjdgyc/anylink/pkg/utils"
	"github.com/bjdgyc/anylink/sessdata"
)

func TestTunnelTrafficAndResume(t *testing.T) {
	base.Test()
	cfg := base.Cfg
	old := *cfg
	defer func() { *cfg = old }()
	cfg.DbType = "sqlite3"
	cfg.DbSource = filepath.Join(t.TempDir(), "db")
	cfg.MaxClient = 100
	cfg.MaxUserClient = 3
	cfg.IpLease = 5
	cfg.IdleTimeout = 60
	cfg.NoCompressLimit = 100
	dbdata.Start()
	defer func() {
		done := make(chan struct{})
		dbdata.UserActLogIns.Pool.JobQueue <- func() { close(done) }
		<-done
		_ = dbdata.Stop()
	}()
	// A fixed lease avoids starting the server's background session jobs.
	lease := dbdata.IpMap{IpAddr: "192.168.3.100", MacAddr: "00:15:5d:50:14:43", UniqueMac: true, Keep: true}
	if err := dbdata.Add(&lease); err != nil {
		t.Fatal(err)
	}
	pool := *sessdata.IpPool
	defer func() { *sessdata.IpPool = pool }()
	sessdata.IpPool.IpLongMin = utils.Ip2long(net.ParseIP(lease.IpAddr))
	sessdata.IpPool.IpLongMax = sessdata.IpPool.IpLongMin
	g := dbdata.Group{
		Name: "framing", Status: 1, NoGlobalDns: true,
		SplitDns:     []dbdata.ValData{{Val: "corp.example"}},
		ClientDns:    []dbdata.ValData{{Val: "10.0.0.53"}, {Val: "192.0.2.53"}},
		RouteInclude: []dbdata.ValData{{Val: "10.0.0.0/8"}},
	}
	if err := dbdata.SetGroup(&g); err != nil {
		t.Fatal(err)
	}
	u := dbdata.User{Username: "review-test", Groups: []string{g.Name}, Status: 1}
	if err := dbdata.Add(&u); err != nil {
		t.Fatal(err)
	}
	s := sessdata.NewSession("")
	defer sessdata.CloseSess(s.Token)
	s.Username = u.Username
	s.UserId = u.Id
	s.Group = g.Name
	s.MacAddr = lease.MacAddr
	s.UniqueMac = true

	for _, mode := range []string{"CSTP", "DTLS", "CSTP-resume"} {
		t.Run(mode, func(t *testing.T) {
			if sessdata.Token2Sess(s.Token) != s || s.CheckDeviceAccess() != nil {
				t.Fatal("lost session")
			}
			c := s.NewConn()
			if c == nil {
				t.Fatal("cannot resume")
			}
			defer c.Close()
			c.CstpDpd = 20
			if c.IpAddr.String() != lease.IpAddr {
				t.Fatalf("lost lease: %v", c.IpAddr)
			}
			if err := SetUserPolicy(u.Username, c.Group); err != nil || !c.Group.NoGlobalDns || len(c.Group.SplitDns) != 1 || c.Group.SplitDns[0].Val != "corp.example" {
				t.Fatal("dns", err)
			}
			c.Group.NetworkPolicyIDs = []int{1}
			c.NetworkPolicies = map[int]bool{1: true}
			rules := []dbdata.GroupLinkAcl{
				{Protocol: dbdata.TCP, Val: "10.0.0.2", Action: dbdata.Allow, Port: "443"},
				{Protocol: dbdata.ALL, Val: "0.0.0.0/0", Action: dbdata.Deny, Port: "0"},
			}
			if err := dbdata.ValidateNetworkRules(rules); err != nil {
				t.Fatal(err)
			}
			c.NetworkPolicyRules = map[int][]dbdata.GroupLinkAcl{1: rules}

			if mode == "DTLS" {
				// Rebuild UDP on the same primary connection before falling back to TCP.
				testTunnelTraffic(t, c, true)
				testTunnelTraffic(t, c, true)
			}
			testTunnelTraffic(t, c, false)
			if sessdata.Token2Sess(s.Token) != s {
				t.Fatal("unexpected session eviction")
			}
		})
	}
}

func testTunnelTraffic(t *testing.T, c *sessdata.ConnSession, dt bool) {
	a, b := net.Pipe()
	b.SetDeadline(time.Now().Add(4 * time.Second))
	done := make(chan struct{})
	cmp := sessdata.LzsgoCmp{}
	c.CstpPickCmp = cmp
	c.DtlsPickCmp = cmp
	go func() {
		defer close(done)
		if dt {
			LinkDtls(a, c)
		} else {
			LinkCstp(a, bufio.NewReadWriter(bufio.NewReader(a), bufio.NewWriter(a)), c)
		}
	}()
	defer func() {
		_ = b.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("transport did not exit")
		}
	}()
	frame := func(k byte, p []byte) []byte {
		if dt {
			return append([]byte{k}, p...)
		}
		h := bytes.Clone(plHeader)
		binary.BigEndian.PutUint16(h[4:], uint16(len(p)))
		h[6] = k
		return append(h, p...)
	}
	packet := func(dst string, port int, proto byte) []byte {
		p := make([]byte, 1460)
		p[0] = 0x45
		p[9] = proto
		binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
		copy(p[12:], c.IpAddr.To4())
		copy(p[16:], net.ParseIP(dst).To4())
		binary.BigEndian.PutUint16(p[22:], uint16(port))
		return p
	}
	write := func(p []byte) {
		t.Helper()
		if _, err := b.Write(p); err != nil {
			t.Fatal(err)
		}
	}
	// The DPD reply confirms the reader processed every preceding frame.
	syncDPD := func() {
		t.Helper()
		write(frame(3, nil))
		want := frame(4, nil)
		got := make([]byte, len(want))
		if _, err := io.ReadFull(b, got); err != nil || !bytes.Equal(want, got) {
			t.Fatal("DPD", err)
		}
	}

	dns := packet("10.0.0.53", 53, 17)
	tcp := packet("10.0.0.53", 53, 6)
	allow := packet("10.0.0.2", 443, 6)
	compressed := make([]byte, BufferSize)
	n, err := cmp.Compress(allow, compressed)
	if err != nil {
		t.Fatal(err)
	}
	batch := [][]byte{frame(0, dns), frame(7, nil), frame(0, tcp), frame(8, compressed[:n])}
	if dt {
		for _, p := range batch {
			write(p)
		}
	} else {
		stream := bytes.Join(batch, nil)
		write(stream[:3])
		write(stream[3:11])
		write(stream[11:])
	}
	syncDPD()
	for _, p := range [][]byte{dns, tcp, allow} {
		select {
		case got := <-c.PayloadIn:
			if !bytes.Equal(p, got.Data) {
				t.Fatal("packet mismatch")
			}
			putPayload(got)
		default:
			t.Fatal("missing packet")
		}
	}
	// Verify both outbound encodings after the control frames have been recycled.
	small := bytes.Clone(dns[:40])
	binary.BigEndian.PutUint16(small[2:], uint16(len(small)))
	for _, reply := range []struct{ data, want []byte }{
		{small, frame(0, small)},
		{allow, frame(8, compressed[:n])},
	} {
		pl := getPayload()
		pl.Data = append(pl.Data[:0], reply.data...)
		if payloadOut(c, pl) {
			t.Fatal("closed before reply")
		}
		got := make([]byte, len(reply.want))
		if _, err := io.ReadFull(b, got); err != nil || !bytes.Equal(got, reply.want) {
			t.Fatalf("unexpected outbound frame: %v", err)
		}
	}
	c.LastDataTime.Store(1)
	bad := bytes.Clone(dns)
	bad[15]++
	frag := bytes.Clone(dns)
	frag[6] = 32
	for _, p := range [][]byte{packet("192.0.2.53", 53, 17), packet("10.0.0.2", 22, 6), frag, bad, dns[:19]} {
		write(frame(0, p))
	}
	syncDPD()
	if len(c.PayloadIn) != 0 {
		t.Fatal("unwanted delivery")
	}
	if c.LastDataTime.Load() != 1 {
		t.Fatal("rejected traffic refreshed the idle timer")
	}
	write(frame(0, dns))
	syncDPD()
	if len(c.PayloadIn) != 1 || c.LastDataTime.Load() <= 1 {
		t.Fatal("valid DNS did not refresh the idle timer")
	}
	putPayload(<-c.PayloadIn)

	// Truncate the final CSTP frame to simulate a network outage.
	if !dt {
		write(frame(0, dns)[:15])
	}
	b.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("read loop stuck")
	}
	if dt && (!c.IsCurrent() || c.GetDtlsSession() != nil) {
		t.Fatal("DTLS close broke primary")
	}
}

func TestDTLSQueueReplacement(t *testing.T) {
	// Run with an active CSTP queue so a stale DTLS send can fall back.
	c := &sessdata.ConnSession{CloseChan: make(chan struct{}), PayloadOutCstp: make(chan *sessdata.Payload, 1)}
	old := &sessdata.DtlsSession{CloseChan: make(chan struct{}), PayloadOut: make(chan *sessdata.Payload, 1)}
	if !old.Send(getPayload()) {
		t.Fatal("initial send")
	}
	pl := getPayload()
	result := make(chan bool)
	go func() { result <- sendTunnelData(c, old, pl) }()
	old.Close()
	select {
	case closed := <-result:
		if closed || len(old.PayloadOut) != 0 || len(c.PayloadOutCstp) != 1 {
			t.Fatal("lost fallback packet")
		}
		got := <-c.PayloadOutCstp
		if got != pl {
			t.Fatal("wrong packet delivered")
		}
		putPayload(got)
	case <-time.After(3 * time.Second):
		t.Fatal("fallback blocked")
	}
}

func TestNegotiatedMTU(t *testing.T) {
	old := base.Cfg.Mtu
	defer func() { base.Cfg.Mtu = old }()
	for _, tc := range []struct {
		server int
		client string
		want   int
	}{
		{1460, "1500", 1460}, {1500, "1400", 1400}, {1500, "", 1500},
		{9000, "9000", BufferSize - len(plHeader)}, {9000, "1400", 1400}, {0, "", 1460},
	} {
		base.Cfg.Mtu = tc.server
		var c sessdata.ConnSession
		c.SetMtu(tc.client)
		if c.Mtu != tc.want {
			t.Errorf("server %d client %q: got %d, want %d", tc.server, tc.client, c.Mtu, tc.want)
		}
	}
}
