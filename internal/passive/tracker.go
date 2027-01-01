package passive

import (
	"hash/maphash"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/callerapi/falcon/internal/risk"
	"github.com/callerapi/falcon/internal/score"
)

const (
	trackShards = 64
	// maxOpen bounds the calls in progress that are kept, per shard.
	maxOpen = 20000
	// An attempt with no final answer after ringMax, or a call with no BYE
	// after talkMax, is closed as it stands. After quietMax an attempt is
	// closed when the caller had to send the INVITE again or gave up.
	ringMax  = 5 * time.Minute
	quietMax = 32 * time.Second
	talkMax  = 4 * time.Hour
)

// open is a call in progress, seen from the customer's side of the switch.
type open struct {
	mu       sync.Mutex
	call     risk.Call
	peer     netip.Addr
	answered time.Time
	limit    time.Time // Sweep closes the call after this
	seq      uint32    // the CSeq number of the last INVITE
	rang     bool      // that INVITE got a 18x
	done     bool
}

type trackShard struct {
	mu   sync.Mutex
	byID map[uint64]*open
	// byPair finds the customer's call for a leg toward a vendor. The
	// switch gives that leg a new Call-ID, so the two numbers join them. Two
	// customers can have the same pair up at once. A refusal is about the
	// numbers, so it counts for both.
	byPair map[uint64][2]*open
}

// Tracker turns SIP messages into finished calls.
type Tracker struct {
	// Switch is the addresses of the switch itself. A message to it opens a
	// call. A message from it to someone else is a leg toward a vendor.
	Switch []netip.Prefix
	// Emit receives each finished call.
	Emit func(risk.Call)
	// Listed and Trap look a number up. Either may be nil.
	Listed func(number string) bool
	Trap   func(number string) bool

	seed    maphash.Seed
	shard   [trackShards]trackShard
	dropped atomic.Int64
}

// NewTracker returns a tracker for one switch or a cluster of them.
func NewTracker(sw []netip.Prefix, emit func(risk.Call)) *Tracker {
	t := &Tracker{Switch: sw, Emit: emit, seed: maphash.MakeSeed()}
	for i := range t.shard {
		t.shard[i].byID, t.shard[i].byPair = map[uint64]*open{}, map[uint64][2]*open{}
	}
	return t
}

// Handle reads one copied message.
func (t *Tracker) Handle(p Packet) {
	m, ok := parse(p.SIP)
	if !ok {
		return
	}
	if p.At.IsZero() {
		p.At = time.Now()
	}
	fromSwitch, toSwitch := contains(t.Switch, p.Src), contains(t.Switch, p.Dst)
	if fromSwitch == toSwitch {
		return // between two nodes of the switch, or not ours
	}
	id := maphash.Bytes(t.seed, m.callID)
	if m.method == "INVITE" && !m.toTag {
		if toSwitch {
			t.begin(id, p, m)
		}
		return
	}
	o := t.find(id)
	peer := p.Src
	if fromSwitch {
		peer = p.Dst
	}
	if o == nil || o.peer != peer {
		// A leg toward a vendor. Only a refusal says anything new.
		if toSwitch && m.status >= 400 && string(m.cseq) == "INVITE" {
			legs := [2]*open{o}
			if o == nil {
				legs = t.findPair(m)
			}
			for _, o := range legs {
				t.vendorAnswer(o, m)
			}
		}
		return
	}
	invite := string(m.cseq) == "INVITE"
	switch {
	case m.method == "BYE", m.status >= 200 && string(m.cseq) == "BYE":
		// The answer to a BYE counts too, in case the copy of the BYE is lost.
		t.finish(id, o, p.At)
	case m.method == "CANCEL", invite && (m.status == 401 || m.status == 407 || m.status == 422):
		// After 401, 407, and 422 the phone sends the INVITE again with the
		// same Call-ID, and a scanner does not. After a CANCEL comes 487, or
		// the 200 that was already on its way. A late copy of the 401 has the
		// number of the first INVITE, and by then the phone can be ringing.
		// Some senders keep the number, so a 18x shows it too.
		o.mu.Lock()
		if o.answered.IsZero() && o.seq == m.seq && (m.method == "CANCEL" || !o.rang) {
			o.limit = p.At.Add(quietMax)
		}
		o.mu.Unlock()
	case invite && m.status > 100 && m.status < 200:
		o.mu.Lock()
		if o.answered.IsZero() && o.seq == m.seq && !o.rang {
			o.rang, o.limit = true, p.At.Add(ringMax)
		}
		o.mu.Unlock()
	case invite && m.status >= 200 && m.status < 300:
		o.mu.Lock()
		if o.answered.IsZero() {
			o.answered, o.limit = p.At, p.At.Add(talkMax)
		}
		o.mu.Unlock()
	case invite && m.status >= 300:
		// Once the call is answered, a refusal is the answer to a re-INVITE,
		// such as a fax offer or a hold, and the call goes on.
		o.mu.Lock()
		ringing := o.answered.IsZero()
		if ringing {
			note(&o.call, m)
		}
		o.mu.Unlock()
		if ringing {
			t.finish(id, o, p.At)
		}
	}
}

// note marks what a refusal says about the call.
func note(c *risk.Call, m message) { c.Refused(m.status, string(m.reason)+string(m.headers)) }

func (t *Tracker) begin(id uint64, p Packet, m message) {
	s := &t.shard[id%trackShards]
	s.mu.Lock()
	if o := s.byID[id]; o != nil {
		s.mu.Unlock()
		// A retransmission, or the same INVITE again with credentials. A copy
		// of the first one can come in after the second and says nothing.
		o.mu.Lock()
		if o.answered.IsZero() && m.seq >= o.seq {
			o.rang = o.rang && m.seq == o.seq
			o.seq, o.limit = m.seq, p.At.Add(ringMax)
		}
		o.mu.Unlock()
		return
	}
	if len(s.byID) >= maxOpen {
		s.mu.Unlock()
		t.dropped.Add(1)
		return
	}
	// The customer is the address the call came from. A header would be the
	// customer's own word: this is its INVITE, before the switch touched it.
	c := risk.Call{Customer: p.Src.String(), From: string(m.from), To: string(m.to), Origin: m.origid, At: p.At}
	c.Listed = t.Listed != nil && t.Listed(c.From)
	c.Trap = t.Trap != nil && t.Trap(c.To)
	o := &open{peer: p.Src, call: c, seq: m.seq, limit: p.At.Add(ringMax)}
	s.byID[id] = o
	s.mu.Unlock()
	pair := t.pair(m)
	ps := &t.shard[pair%trackShards]
	ps.mu.Lock()
	ps.byPair[pair] = [2]*open{o, ps.byPair[pair][0]}
	ps.mu.Unlock()
}

func (t *Tracker) vendorAnswer(o *open, m message) {
	if o == nil {
		return
	}
	o.mu.Lock()
	if !o.done {
		note(&o.call, m)
	}
	o.mu.Unlock()
}

func (t *Tracker) find(id uint64) *open {
	s := &t.shard[id%trackShards]
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.byID[id]
}

func (t *Tracker) findPair(m message) [2]*open {
	pair := t.pair(m)
	s := &t.shard[pair%trackShards]
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.byPair[pair]
}

// pair hashes the last ten digits of both numbers, so a tech prefix, a missing
// country code, or dashes on the vendor leg do not matter.
func (t *Tracker) pair(m message) uint64 {
	var from, to [10]byte
	return 31*maphash.Bytes(t.seed, last10(&from, m.from)) + maphash.Bytes(t.seed, last10(&to, m.to))
}

// last10 returns a user part with fewer than seven digits as it is, because it
// is a name or an extension. All hidden callers are the same, because the switch
// can write that word in another way.
func last10(out *[10]byte, user []byte) []byte {
	j := len(out)
	for i := len(user) - 1; i >= 0 && j > 0; i-- {
		if c := user[i]; c >= '0' && c <= '9' {
			j--
			out[j] = c
		}
	}
	if j <= 3 {
		return out[j:]
	}
	if score.IsAnonymous(string(user)) {
		return nil
	}
	return user
}

func (t *Tracker) finish(id uint64, o *open, at time.Time) {
	o.mu.Lock()
	if o.done {
		o.mu.Unlock()
		return
	}
	o.done = true
	c := o.call
	if !o.answered.IsZero() {
		c.Answered = true
		c.Seconds = int(at.Sub(o.answered).Seconds() + 0.5)
		c.Unassigned, c.Blocked = false, false // another vendor took it
	}
	o.mu.Unlock()
	t.forget(id, o, c)
	// The score window runs on the time a call ended, so a long call counts
	// when it is known.
	c.Start, c.At = c.At, at
	t.Emit(c)
}

func (t *Tracker) forget(id uint64, o *open, c risk.Call) {
	s := &t.shard[id%trackShards]
	s.mu.Lock()
	delete(s.byID, id)
	s.mu.Unlock()
	pair := t.pair(message{from: []byte(c.From), to: []byte(c.To)})
	s = &t.shard[pair%trackShards]
	s.mu.Lock()
	two := s.byPair[pair]
	if two[1] == o {
		two[1] = nil
	}
	if two[0] == o {
		two[0], two[1] = two[1], nil
	}
	if s.byPair[pair] = two; two[0] == nil {
		delete(s.byPair, pair)
	}
	s.mu.Unlock()
}

// Sweep closes calls whose end was never seen.
func (t *Tracker) Sweep(now time.Time) {
	for i := range t.shard {
		s := &t.shard[i]
		stale := map[uint64]*open{}
		s.mu.Lock()
		for id, o := range s.byID {
			o.mu.Lock()
			if now.After(o.limit) {
				stale[id] = o
			}
			o.mu.Unlock()
		}
		s.mu.Unlock()
		for id, o := range stale {
			t.finish(id, o, now)
		}
	}
}

// Open is the number of calls in progress, and Dropped the calls that were
// not followed because the table was full.
func (t *Tracker) Open() int {
	n := 0
	for i := range t.shard {
		t.shard[i].mu.Lock()
		n += len(t.shard[i].byID)
		t.shard[i].mu.Unlock()
	}
	return n
}

func (t *Tracker) Dropped() int64 { return t.dropped.Load() }
