package passive

import (
	"bytes"
	"fmt"
	"hash/maphash"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/callerapi/falcon/internal/risk"
)

const (
	trackShards = 64
	// maxOpen bounds the calls in progress that are kept, per shard.
	maxOpen = 20000
	// An attempt with no final answer after ringMax, or a call with no BYE
	// after talkMax, is closed as it stands.
	ringMax = 5 * time.Minute
	talkMax = 4 * time.Hour
)

// open is a call in progress, seen from the customer's side of the switch.
type open struct {
	mu       sync.Mutex
	call     risk.Call
	peer     netip.Addr
	answered time.Time
	done     bool
}

type trackShard struct {
	mu   sync.Mutex
	byID map[uint64]*open
	// byPair finds the customer's call for a leg toward a vendor. The
	// switch gives that leg a new Call-ID, so the two numbers join them.
	byPair map[uint64]*open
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
		t.shard[i].byID, t.shard[i].byPair = map[uint64]*open{}, map[uint64]*open{}
	}
	return t
}

func (t *Tracker) isSwitch(a netip.Addr) bool {
	for _, p := range t.Switch {
		if p.Contains(a) {
			return true
		}
	}
	return false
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
	fromSwitch, toSwitch := t.isSwitch(p.Src), t.isSwitch(p.Dst)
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
		if toSwitch && m.status >= 400 {
			if o == nil {
				o = t.findPair(m)
			}
			t.vendorAnswer(o, m)
		}
		return
	}
	switch {
	case m.method == "BYE", m.method == "CANCEL", m.status >= 200 && string(m.cseq) == "BYE":
		// The answer to a BYE counts too, in case the copy of the BYE is lost.
		t.finish(id, o, p.At)
	case m.status >= 200 && m.status < 300 && string(m.cseq) == "INVITE":
		o.mu.Lock()
		if o.answered.IsZero() {
			o.answered = p.At
		}
		o.mu.Unlock()
	case m.status >= 300 && m.status != 401 && m.status != 407 && m.status != 422 && string(m.cseq) == "INVITE":
		// After 401, 407, and 422 the phone sends the INVITE again with the
		// same Call-ID. Once the call is answered, a refusal is the answer to
		// a re-INVITE, such as a fax offer or a hold, and the call goes on.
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
func note(c *risk.Call, m message) {
	switch m.status {
	case 404, 410, 484, 604:
		c.Unassigned = true
	case 607, 608:
		c.Blocked = true
	case 603:
		// A plain 603 is a person who declined. US networks must send this
		// phrase or a Reason header when their analytics blocked the call
		// (ATIS-1000099, 47 CFR 64.1200(k)(9)).
		if bytes.EqualFold(m.reason, []byte("Network Blocked")) {
			c.Blocked = true
		}
	}
	c.Blocked = c.Blocked || m.analytics
}

func (t *Tracker) begin(id uint64, p Packet, m message) {
	s := &t.shard[id%trackShards]
	s.mu.Lock()
	if s.byID[id] != nil {
		s.mu.Unlock()
		return // a retransmission, or the same INVITE again with credentials
	}
	if len(s.byID) >= maxOpen {
		s.mu.Unlock()
		t.dropped.Add(1)
		return
	}
	// The customer is the address the call came from. A header would be the
	// customer's own word: this is its INVITE, before the switch touched it.
	c := risk.Call{Customer: p.Src.String(), From: string(m.from), To: string(m.to), At: p.At}
	if m.identity != nil {
		c.Origin = origid(m.identity)
	}
	c.Listed = t.Listed != nil && t.Listed(c.From)
	c.Trap = t.Trap != nil && t.Trap(c.To)
	o := &open{peer: p.Src, call: c}
	s.byID[id] = o
	s.mu.Unlock()
	pair := t.pair(m)
	ps := &t.shard[pair%trackShards]
	ps.mu.Lock()
	ps.byPair[pair] = o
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

func (t *Tracker) findPair(m message) *open {
	pair := t.pair(m)
	s := &t.shard[pair%trackShards]
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.byPair[pair]
}

// pair hashes the last ten digits of both numbers, so a tech prefix or a
// missing country code on the vendor leg does not matter.
func (t *Tracker) pair(m message) uint64 {
	var b [21]byte
	copy(b[:10], last10(m.from))
	copy(b[11:], last10(m.to))
	return maphash.Bytes(t.seed, b[:])
}

func last10(b []byte) []byte {
	if len(b) > 10 {
		return b[len(b)-10:]
	}
	return b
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
	if s.byPair[pair] == o {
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
			limit := o.call.At.Add(ringMax)
			if !o.answered.IsZero() {
				limit = o.answered.Add(talkMax)
			}
			if now.After(limit) {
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

// ParseSwitch reads a comma separated list of addresses and networks. A list
// with no address in it is an error, because no peers means anyone may send.
func ParseSwitch(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		if a, err := netip.ParseAddr(f); err == nil {
			out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(f)
		if err != nil {
			return nil, err
		}
		out = append(out, p.Masked())
	}
	if len(out) == 0 && s != "" {
		return nil, fmt.Errorf("no address in %q", s)
	}
	return out, nil
}
