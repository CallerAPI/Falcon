package risk

import (
	"cmp"
	"hash/maphash"
	"math"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const (
	slots     = 6
	slotWidth = 10 * time.Minute
	// Window is how far back a live score looks.
	Window     = slots * slotWidth
	recentSize = 1024
	trailSize  = 1024
	oftenSize  = 256
	// seldom is the most calls to one number in an hour that do not repeat.
	// With MinCalls it draws the line at 50 numbers: fewer are the lines of a
	// receiver, more are the people a dialer calls.
	seldom     = 4
	topCallers = 32
	shards     = 64
	perShard   = 80
	// MaxParties bounds memory. When it is reached the quietest party makes
	// room, so a flood of made-up source addresses, or a signer with a new
	// origid for every call, can not keep a real customer out.
	MaxParties = shards * perShard
)

// Caller is one caller ID a customer used a lot.
type Caller struct {
	Number   string `json:"number"`
	Calls    int64  `json:"calls"`
	Answered int64  `json:"answered"`
	Short    int64  `json:"short"`
	Blocked  int64  `json:"blocked"`
	Listed   bool   `json:"listed"`
	// extra is how much of the running count may belong to numbers this
	// one replaced. Calls in a result has it taken off.
	extra int64
}

type party struct {
	mu       sync.Mutex
	customer string
	origin   string
	slot     [slots]*period
	epoch    [slots]int64
	recent   [recentSize]uint64
	near     *[2]trail
	often    repeats
	seen     int64
	last     time.Time
	calls    atomic.Int64 // in the window, as of the last Sweep, and since then
	// known is set once the party has enough calls for a score of its own.
	// rest and walk are how long its two groups of calls have been bad.
	known      bool
	rest, walk steady
}

// add counts a call. It says whether the calling number is one to report, and
// whether this party has a score of its own to say that from.
func (p *party) add(c Call, from, to uint64) (report, known bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls.Add(1)
	e := c.At.Unix() / int64(slotWidth/time.Second)
	i := int(e % slots)
	if p.epoch[i] != e || p.slot[i] == nil {
		if p.slot[i] != nil && p.epoch[i] > e {
			return false, p.known // older than the window
		}
		p.slot[i], p.epoch[i] = &period{}, e
	}
	neighbor := isNeighbor(from, to)
	next, walk := p.dialing(to, c)
	few := p.often.few(neighbor, next, to, int32(c.At.Unix()))
	p.slot[i].add(c, from, to, neighbor, next, walk, few)
	if c.At.After(p.last) {
		p.last = c.At
	}
	group := &p.rest
	if next {
		group = &p.walk
	}
	if next || !neighbor && !c.Listed {
		group.call(c.At)
	}
	return group.bad && !c.Listed && few[partSequential] == next, p.known
}

// line is a called number with the times of its last calls that did not repeat,
// the latest first. Only the time between two calls counts, so 32 bits do.
type line struct {
	to uint64
	at [seldom]int32
}

// repeats reports whether a call at this time is one more in an hour than a
// dialer makes to one person.
func (l *line) repeats(at int32) bool {
	oldest := l.at[seldom-1]
	return oldest != 0 && at-oldest < int32(Window/time.Second)
}

// often holds the numbers called last, the latest first.
type often []line

// repeats notes a call to a number and reports whether it repeats. When the
// table is full, the number that was not called for the longest time makes room.
// One that repeats stays, or a few calls to other numbers would start its count
// again, and a receiver with many lines would look like many people.
func (o *often) repeats(to uint64, at int32) bool {
	i := slices.IndexFunc(*o, func(l line) bool { return l.to == to })
	if i < 0 {
		if len(*o) < oftenSize {
			*o = append(*o, line{})
		}
		for i = len(*o) - 1; (*o)[i].repeats(at); i-- {
			if i == 0 {
				return false
			}
		}
		(*o)[i] = line{to: to}
	}
	l := (*o)[i]
	again := l.repeats(at)
	if !again {
		copy(l.at[1:], l.at[:])
		l.at[0] = at
	}
	copy((*o)[1:], (*o)[:i])
	(*o)[0] = l
	return again
}

// repeats has one table for each of the two parts that are picked by the called
// number, so that the many local calls of people do not fill the other one.
type repeats [2]often

// few says in which of the two parts a call is and does not repeat.
func (r *repeats) few(neighbor, next bool, to uint64, at int32) [2]bool {
	return [2]bool{
		partNeighbor:   neighbor && !r[partNeighbor].repeats(to, at),
		partSequential: next && !r[partSequential].repeats(to, at),
	}
}

// trail is when the last keys were called. A key is a number, or a group of
// eight numbers in a row. A time is in milliseconds, and the lowest bits hold
// the order in which the calls came in.
type trail struct {
	key [trailSize]uint64
	at  [trailSize]int64
}

const (
	never     = math.MaxInt64
	orderBits = 20
	orderMask = 1<<orderBits - 1
)

// age is the time between now and the last call to k, before or after it. Many
// records have the time of their minute or of their batch, so of two calls at
// the same time the one that came in last is the closer one.
func (t *trail) age(k uint64, now int64) int64 {
	if t.key[k%trailSize] != k {
		return never
	}
	at := t.at[k%trailSize]
	ms := now>>orderBits - at>>orderBits
	return max(ms, -ms)<<orderBits | (now-at)&orderMask
}

// walk reports whether the calls came to k through the keys on one side of
// it. It compares each key with the one seven further away. In the first seven
// pairs that were both called, the closer key must be the one called closer to
// now. Calls in no order pass one time in 64, because every pair is the toss
// of a coin. That holds for a block of any size at any rate, where a limit in
// minutes or in calls does not. A busy line is called again before its
// neighbours are, a walk passes them first, so own is the age of the last call
// to the same number.
func (t *trail) walk(k uint64, now, own int64) bool {
	side := func(step uint64) bool {
		pairs := 0
		for i := uint64(1); i <= 16 && pairs < 7; i++ {
			a, b := t.age(k+step*i, now), t.age(k+step*(i+7), now)
			if a == never || b == never {
				continue
			}
			if a > b || a > own {
				return false
			}
			pairs++
		}
		return pairs == 7
	}
	return side(1) || side(^uint64(0))
}

// put notes a call to k. A posted call that failed has no ringing time, so it
// seems to start later than it did. An answered call that comes in after it does
// not take the time of the group back by those few seconds.
func (t *trail) put(k uint64, now int64) {
	i := k % trailSize
	if back := (t.at[i] - now) >> orderBits; t.key[i] != k || back <= 0 || back > 60_000 {
		t.key[i], t.at[i] = k, now
	}
}

// dialing reports whether a neighbour of this number is among the last calls,
// and whether the call goes on with a walk through a range. A dialer on many
// lines ends its calls in another order than it made them, and then the walk
// shows in the groups of eight.
func (p *party) dialing(to uint64, c Call) (next, walk bool) {
	if to == 0 {
		return false, false
	}
	next = p.recent[(to-1)%recentSize] == to-1 || p.recent[(to+1)%recentSize] == to+1
	p.recent[to%recentSize] = to
	p.seen++
	if !next {
		return false, false
	}
	if p.near == nil {
		p.near = new([2]trail)
	}
	now := p.seen & orderMask // records with no time are in the order of the file
	if !c.Start.IsZero() {
		now |= c.Start.UnixMilli() << orderBits
	} else if !c.At.IsZero() {
		now |= c.At.UnixMilli() << orderBits
	}
	number, group := &p.near[0], &p.near[1]
	own := number.age(to, now)
	number.put(to, now)
	group.put(to/8, now)
	// A group is called more often than one of its numbers, so the last call to
	// the number must be that much further away. Without this, lines that get
	// busier toward the middle of a block look like a walk.
	return true, number.walk(to, now, own) || group.walk(to/8, now, own/4)
}

// Result is one customer, or one origid inside a customer, with its score.
type Result struct {
	Customer string `json:"customer"`
	Origin   string `json:"origin,omitempty"`
	Score
	Calls       int64     `json:"calls"`
	Answered    int64     `json:"answered"`
	TalkSeconds int64     `json:"talk_seconds"`
	CallerIDs   int64     `json:"caller_ids"`
	Called      int64     `json:"called_numbers"`
	Callers     []Caller  `json:"top_callers,omitempty"`
	LastCall    time.Time `json:"last_call"`
	// rest and walk say which of the calls are bad on their own (see blame).
	rest, walk Level
}

// oldestSlot is the first ten minute slot that a score made at now counts.
func oldestSlot(now time.Time) int64 {
	return now.Add(-Window).Unix()/int64(slotWidth/time.Second) + 1
}

// InWindow reports whether a call that ended at the given time counts in a
// score made at now. The window moves in steps of ten minutes, so it reaches
// back 50 to 60 minutes.
func InWindow(ended, now time.Time) bool {
	return ended.Unix()/int64(slotWidth/time.Second) >= oldestSlot(now)
}

func (p *party) result(now time.Time) Result {
	p.mu.Lock()
	defer p.mu.Unlock()
	oldest := oldestSlot(now)
	var a period
	for i, s := range p.slot {
		if s != nil && p.epoch[i] >= oldest {
			a.merge(s)
		}
	}
	return p.describe(&a, now)
}

func (p *party) describe(all *period, now time.Time) Result {
	a := &all.all
	r := Result{
		Customer: p.customer, Origin: p.origin, Score: all.rate(now), Calls: a.Calls, Answered: a.Answered,
		TalkSeconds: a.TalkSeconds, CallerIDs: a.Callers(), Called: a.Callees(), LastCall: p.last,
	}
	r.rest, r.walk = all.blame()
	for _, v := range all.callers {
		if v.Calls -= v.extra; v.Calls > 1 {
			v.Number = cmp.Or(v.Number, "unknown")
			r.Callers = append(r.Callers, v)
		}
	}
	sort.Slice(r.Callers, func(i, j int) bool {
		x, y := r.Callers[i], r.Callers[j]
		if x.Calls != y.Calls {
			return x.Calls > y.Calls
		}
		return x.Number < y.Number
	})
	if len(r.Callers) > 10 {
		r.Callers = r.Callers[:10]
	}
	return r
}

func worse(a, b Result) bool {
	if a.Value != b.Value {
		return a.Value > b.Value
	}
	if a.Calls != b.Calls {
		return a.Calls > b.Calls
	}
	return a.Customer+a.Origin < b.Customer+b.Origin
}

// Engine holds the last hour of every customer.
type Engine struct {
	seed  maphash.Seed
	shard [shards]struct {
		mu sync.RWMutex
		m  map[[2]string]*party
	}
	calls   atomic.Int64
	evicted atomic.Int64
	// Numbers is set on an install that shares telemetry. Nil counts none.
	Numbers *Numbers
}

// New returns an empty engine.
func New() *Engine {
	e := &Engine{seed: maphash.MakeSeed()}
	for i := range e.shard {
		e.shard[i].m = map[[2]string]*party{}
	}
	return e
}

// Add counts one finished call. It is safe from many goroutines.
func (e *Engine) Add(c Call) {
	if c.Customer == "" {
		return
	}
	if c.At.IsZero() {
		c.At = time.Now()
	}
	if c.Start.IsZero() {
		// Calls end in another order than they were made. The answer is the
		// closest thing to the start that a posted call has.
		c.Start = c.At.Add(-time.Duration(c.Seconds) * time.Second)
	}
	if c.At.Unix() < 0 {
		return
	}
	e.calls.Add(1)
	from, to := digits(c.From), digits(c.To)
	report, _ := e.party(c.Customer, "", c.At).add(c, from, to)
	if c.Origin != "" {
		if p := e.party(c.Customer, c.Origin, c.At); p != nil {
			// One bad origid does not make the numbers of the others bad.
			if own, known := p.add(c, from, to); known {
				report = own
			}
		}
	}
	if report && e.Numbers != nil {
		e.Numbers.add(c)
	}
}

func (e *Engine) party(customer, origin string, at time.Time) *party {
	k := [2]string{customer, origin}
	s := &e.shard[(maphash.String(e.seed, customer)^maphash.String(e.seed, origin))%shards]
	s.mu.RLock()
	p := s.m[k]
	s.mu.RUnlock()
	if p != nil {
		return p
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if p = s.m[k]; p != nil {
		return p
	}
	if len(s.m) >= perShard {
		// An origid is the caller's own word, and a customer can send as many
		// as it likes. So origids make room first, and one never pushes out a
		// customer: its calls then count for its customer only.
		var quiet [2]string
		least, part := int64(math.MaxInt64), false
		for k, p := range s.m {
			if n, sub := p.calls.Load(), k[1] != ""; sub && !part || sub == part && n < least {
				quiet, least, part = k, n, sub
			}
		}
		if origin != "" && !part {
			return nil
		}
		delete(s.m, quiet)
		e.evicted.Add(1)
	}
	p = &party{customer: customer, origin: origin, last: at} // Sweep leaves it alone
	s.m[k] = p
	return p
}

// Results scores every party with calls in the last hour, worst first.
func (e *Engine) Results(now time.Time) []Result {
	var ps []*party
	for i := range e.shard {
		s := &e.shard[i]
		s.mu.RLock()
		for _, p := range s.m {
			ps = append(ps, p)
		}
		s.mu.RUnlock()
	}
	out := make([]Result, 0, len(ps))
	for _, p := range ps {
		if r := p.result(now); r.Calls > 0 {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return worse(out[i], out[j]) })
	return out
}

// Sweep drops parties with no call in the window, and counts again what the
// others have in it: a party that was busy yesterday is not busy now.
func (e *Engine) Sweep(now time.Time) {
	oldest := oldestSlot(now)
	for i := range e.shard {
		s := &e.shard[i]
		s.mu.Lock()
		for k, p := range s.m {
			p.mu.Lock()
			idle, calls := now.Sub(p.last) > Window, int64(0)
			for i, x := range p.slot {
				if x != nil && p.epoch[i] >= oldest {
					calls += x.all.Calls
				}
			}
			p.calls.Store(calls)
			p.mu.Unlock()
			if idle {
				delete(s.m, k)
			}
		}
		s.mu.Unlock()
	}
}

// Stats is the engine's own state.
func (e *Engine) Stats() map[string]int64 {
	n := 0
	for i := range e.shard {
		e.shard[i].mu.RLock()
		n += len(e.shard[i].m)
		e.shard[i].mu.RUnlock()
	}
	return map[string]int64{"calls": e.calls.Load(), "parties": int64(n), "evicted_parties": e.evicted.Load()}
}
