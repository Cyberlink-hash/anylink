package sessdata

import (
	"sync"
	"testing"
	"time"

	"github.com/bjdgyc/anylink/base"
	"github.com/bjdgyc/anylink/dbdata"
)

func TestConcurrentSessionClose(t *testing.T) {
	old, oldPool := *base.Cfg, *IpPool
	defer func() { *base.Cfg, *IpPool = old, oldPool }()
	preData(t.TempDir())
	defer func() {
		done := make(chan struct{})
		dbdata.UserActLogIns.Pool.JobQueue <- func() { close(done) }
		<-done
		_ = dbdata.Stop()
	}()

	newSession := func() *Session {
		s := NewPendingSession("")
		s.Username, s.Group, s.MacAddr = "close-test", "group1", "00:15:5d:50:14:43"
		s.Register()
		return s
	}
	for i := 0; i < 25; i++ {
		s := newSession()
		c := s.NewConn()
		if c == nil {
			t.Fatal("connection creation failed")
		}
		ds := c.NewDtlsConn()
		if ds == nil {
			t.Fatal("DTLS creation failed")
		}
		done := make(chan struct{})
		go func() {
			c.Close()
			close(done)
		}()
		// Network teardown has started; admin/device revocation must not race it.
		<-c.CloseChan
		CloseSess(s.Token, dbdata.UserLogoutAdmin)
		<-done
		if Token2Sess(s.Token) != nil || Dtls2Sess(s.DtlsSid) != nil || c.IsCurrent() || c.GetDtlsSession() != nil {
			t.Fatal("closed session still visible")
		}
	}

	s := newSession()
	defer CloseSess(s.Token)
	first := s.NewConn()
	if first == nil {
		t.Fatal("initial connection")
	}
	go first.Close()
	second := s.NewConn()
	if second == nil {
		t.Fatal("resume failed")
	}
	first.Logout(dbdata.UserLogoutClient)
	CloseSess(s.Token, dbdata.UserLogoutTimeout)
	if !second.IsCurrent() || first.NewDtlsConn() != nil {
		t.Fatal("stale cleanup affected replacement tunnel")
	}

	// Revoke while a new tunnel is acquiring its lease, before publication.
	ready, resume := make(chan struct{}), make(chan struct{})
	result := make(chan *ConnSession)
	go func() {
		result <- s.NewConnWithSetup(func(*ConnSession) { close(ready); <-resume })
	}()
	select {
	case <-ready:
	case <-result:
		t.Fatal("connection setup failed before revocation")
	case <-time.After(3 * time.Second):
		t.Fatal("connection setup blocked")
	}
	CloseSess(s.Token, dbdata.UserLogoutDevice)
	close(resume)
	if <-result != nil || Token2Sess(s.Token) != nil {
		t.Fatal("revoked session was republished")
	}
}

func TestQueueShutdown(t *testing.T) {
	cs := &ConnSession{CloseChan: make(chan struct{}), PayloadIn: make(chan *Payload, 4), PayloadOutCstp: make(chan *Payload, 4)}
	ds := &DtlsSession{CloseChan: make(chan struct{}), PayloadOut: make(chan *Payload, 4), isActive: 1}
	var senders sync.WaitGroup
	for _, send := range []func(*Payload) bool{cs.SendInbound, cs.SendCSTP, ds.Send} {
		for i := 0; i < 4; i++ {
			if !send(GetPayload()) {
				t.Fatal("queue closed early")
			}
		}
		for i := 0; i < 8; i++ {
			senders.Add(1)
			go func() {
				defer senders.Done()
				pl := GetPayload()
				if send(pl) {
					t.Error("packet accepted during shutdown")
					return
				}
				PutPayload(pl)
			}()
		}
	}
	done := make(chan struct{})
	go func() {
		ds.Close()
		cs.gate.stop(cs.CloseChan, cs.PayloadIn, cs.PayloadOutCstp)
		senders.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("queue shutdown blocked")
	}
	for _, send := range []func(*Payload) bool{cs.SendInbound, cs.SendCSTP, ds.Send} {
		for i := 0; i < 64; i++ {
			pl := GetPayload()
			if send(pl) {
				t.Fatal("closed queue accepted payload")
			}
			PutPayload(pl)
		}
	}
	if len(ds.PayloadOut)+len(cs.PayloadIn)+len(cs.PayloadOutCstp) != 0 {
		t.Fatal("undrained queue")
	}
}

// Track outstanding buffers by identity while concurrent producers transfer
// ownership to the writer. A queued buffer must never be borrowed again.
func TestConcurrentPayloadOwnership(t *testing.T) {
	ds := &DtlsSession{CloseChan: make(chan struct{}), PayloadOut: make(chan *Payload, 8), isActive: 1}
	defer ds.Close()
	var borrowed sync.Map
	var senders sync.WaitGroup
	const workers, packets = 8, 128
	for i := 0; i < workers; i++ {
		senders.Add(1)
		go func() {
			defer senders.Done()
			for j := 0; j < packets; j++ {
				pl := GetPayload()
				if _, exists := borrowed.LoadOrStore(pl, true); exists {
					t.Error("double borrow")
					return
				}
				if pl.PType != 0 || pl.LType != LTypeIPData || len(pl.Data) != FrameBufferSize {
					t.Error("dirty payload")
				}
				pl.PType = 4
				pl.Data = pl.Data[:1]
				if !ds.Send(pl) {
					t.Error("unexpected shutdown")
					return
				}
			}
		}()
	}
	done := make(chan struct{})
	go func() { senders.Wait(); close(done) }()
	count := 0
	for {
		select {
		case pl := <-ds.PayloadOut:
			if _, ok := borrowed.LoadAndDelete(pl); !ok || pl.PType != 4 || len(pl.Data) != 1 {
				t.Fatal("duplicate or premature return")
			}
			PutPayload(pl)
			count++
		case <-done:
			if len(ds.PayloadOut) == 0 {
				if count != workers*packets {
					t.Fatalf("received %d packets", count)
				}
				return
			}
		}
	}
}
