package sessdata

import "sync"

// The transport and the session shutdown path share the same pool.
var payloadPool = sync.Pool{New: func() any {
	return &Payload{LType: LTypeIPData, Data: make([]byte, FrameBufferSize)}
}}

func GetPayload() *Payload { return payloadPool.Get().(*Payload) }

func PutPayload(pl *Payload) {
	if cap(pl.Data) != FrameBufferSize {
		return
	}
	pl.LType, pl.PType = LTypeIPData, 0
	pl.Data = pl.Data[:FrameBufferSize]
	payloadPool.Put(pl)
}

// A successful send transfers ownership. On failure the caller still owns pl.
type payloadGate struct{ sync.RWMutex }

func (g *payloadGate) send(done <-chan struct{}, q chan *Payload, pl *Payload) bool {
	g.RLock()
	defer g.RUnlock()
	select {
	case <-done:
		return false
	default:
	}
	select {
	case <-done:
		return false
	case q <- pl:
		return true
	}
}

// Signal before locking so even senders blocked on a full queue can finish.
// Only recycle packets still queued, never ones already taken by a writer.
func (g *payloadGate) stop(done chan struct{}, queues ...chan *Payload) {
	close(done)
	g.Lock()
	defer g.Unlock()
	for _, q := range queues {
	drain:
		for {
			select {
			case pl := <-q:
				PutPayload(pl)
			default:
				break drain
			}
		}
	}
}

func (cs *ConnSession) SendInbound(pl *Payload) bool {
	return cs.gate.send(cs.CloseChan, cs.PayloadIn, pl)
}

func (cs *ConnSession) SendCSTP(pl *Payload) bool {
	return cs.gate.send(cs.CloseChan, cs.PayloadOutCstp, pl)
}

func (ds *DtlsSession) Send(pl *Payload) bool {
	return ds.gate.send(ds.CloseChan, ds.PayloadOut, pl)
}
