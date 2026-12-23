package passive

import (
	"context"
	"crypto/subtle"
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

// Listener receives HEP3 over UDP and hands each message to the tracker.
type Listener struct {
	Addr string
	// Peers may send. Empty is allowed on loopback only.
	Peers []netip.Prefix
	// Key is the HEP authentication key. Empty takes any.
	Key     string
	Tracker *Tracker

	packets, refused, bad atomic.Int64
}

// Serve reads until ctx ends.
func (l *Listener) Serve(ctx context.Context) error {
	addr, err := net.ResolveUDPAddr("udp", l.Addr)
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	// A burst waits here. The sender never does.
	_ = conn.SetReadBuffer(16 << 20)
	go func() {
		<-ctx.Done()
		conn.Close()
	}()
	go func() {
		tick := time.NewTicker(30 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-tick.C:
				l.Tracker.Sweep(now)
			}
		}
	}()
	// One reader keeps the messages of a call in order.
	buf := make([]byte, 65535)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if ctx.Err() != nil {
			return nil
		}
		if err == nil {
			l.handle(buf[:n], from.Addr().Unmap())
		}
	}
}

func (l *Listener) handle(b []byte, from netip.Addr) {
	l.packets.Add(1)
	if len(l.Peers) > 0 && !contains(l.Peers, from) {
		l.refused.Add(1)
		return
	}
	p, err := DecodeHEP(b)
	if err != nil {
		l.bad.Add(1)
		return
	}
	if l.Key != "" && subtle.ConstantTimeCompare(p.Key, []byte(l.Key)) != 1 {
		l.refused.Add(1)
		return
	}
	p.At = time.Now()
	l.Tracker.Handle(p)
}

func contains(ps []netip.Prefix, a netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Stats is what the listener saw.
func (l *Listener) Stats() map[string]int64 {
	return map[string]int64{
		"packets": l.packets.Load(), "refused": l.refused.Load(), "not_sip": l.bad.Load(),
		"open_calls": int64(l.Tracker.Open()), "dropped_calls": l.Tracker.Dropped(),
	}
}
