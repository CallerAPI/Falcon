// Package risk scores the operator's own customers from calls the switch has
// already placed. It reads copies, never the call itself, so it adds nothing
// to post dial delay. Everything is in memory.
package risk

import (
	"math"
	"math/bits"
	"strconv"
	"time"
)

// Call is one finished call attempt.
type Call struct {
	// Customer is the account or trunk that sent the call.
	Customer string
	// Origin is the STIR/SHAKEN origid on the call. It separates the
	// customers of a customer that is itself a carrier. Empty is unknown.
	Origin   string
	From, To string
	// At places the call in the window: the end of a live call. Start is when
	// it was made, if that is known too.
	At, Start time.Time
	Answered  bool
	Seconds   int
	// Unassigned: the far end said the called number does not exist.
	Unassigned bool
	// Blocked: a network further down refused the call on analytics
	// (SIP 607, 608, or 603 with the reason Network Blocked).
	Blocked bool
	// Listed: the caller ID is on the spam list this install loaded.
	Listed bool
	// Trap: the called number is one the operator listed as unassigned.
	Trap bool
}

const (
	// ShortSeconds is the industry line for a short duration call.
	ShortSeconds = 6
	// TalkSeconds is long enough to be a conversation.
	TalkSeconds = 45
	durBins     = 128
)

// Agg is the counters of one party over one period. Two of them merge, so a
// sliding hour is a few of these and a whole file is one.
type Agg struct {
	Calls, Answered, Failed     int64
	Short, Long, TalkSeconds    int64
	Unassigned, Blocked, Listed int64
	Traps, Sequential           int64
	NANP, InvalidCaller         int64
	// Neighbor calls show a caller ID from the exchange they call.
	// NeighborTalk is how many of those became a conversation.
	Neighbor, NeighborTalk int64

	dur              [durBins]uint32
	callers, callees hll
}

func (a *Agg) add(c Call, from, to uint64, sequential, neighbor bool) {
	a.Calls++
	if c.Answered {
		a.Answered++
		a.TalkSeconds += int64(c.Seconds)
		if c.Seconds <= ShortSeconds {
			a.Short++
		} else {
			a.Long++
			a.dur[min(c.Seconds, durBins-1)]++
		}
	} else {
		a.Failed++
	}
	if c.Unassigned {
		a.Unassigned++
	}
	if c.Blocked {
		a.Blocked++
	}
	if c.Listed {
		a.Listed++
	}
	if c.Trap {
		a.Traps++
	}
	if sequential {
		a.Sequential++
	}
	a.callers.add(from)
	a.callees.add(to)
	if _, ok := nanp(to); ok {
		a.NANP++
		if fn, ok := nanp(from); ok && !validNANP(fn) {
			a.InvalidCaller++
		}
	}
	if neighbor {
		a.Neighbor++
		if c.Answered && c.Seconds >= TalkSeconds {
			a.NeighborTalk++
		}
	}
}

// isNeighbor reports a caller ID from the exchange of the called number.
func isNeighbor(from, to uint64) bool {
	fn, ok := nanp(from)
	tn, ok2 := nanp(to)
	return ok && ok2 && fn/10000 == tn/10000 && validNANP(fn)
}

// Merge adds b into a.
func (a *Agg) Merge(b *Agg) {
	a.Calls += b.Calls
	a.Answered += b.Answered
	a.Failed += b.Failed
	a.Short += b.Short
	a.Long += b.Long
	a.TalkSeconds += b.TalkSeconds
	a.Unassigned += b.Unassigned
	a.Blocked += b.Blocked
	a.Listed += b.Listed
	a.Traps += b.Traps
	a.Sequential += b.Sequential
	a.NANP += b.NANP
	a.Neighbor += b.Neighbor
	a.NeighborTalk += b.NeighborTalk
	a.InvalidCaller += b.InvalidCaller
	for i := range a.dur {
		a.dur[i] += b.dur[i]
	}
	a.callers.merge(&b.callers)
	a.callees.merge(&b.callees)
}

// Callers and Callees are estimates, about 3 percent off.
func (a *Agg) Callers() int64 { return min(a.callers.count(), a.Calls) }
func (a *Agg) Callees() int64 { return min(a.callees.count(), a.Calls) }

// sameLength is the share of calls past the short line that pile up on one
// length, above what the lengths around it hold. People do not do that. A
// recording does, and it shows inside a customer's normal calls too.
func (a *Agg) sameLength() (share float64, seconds int) {
	const w = 3 // seconds in the pile
	sum := func(from, to int) (n float64) {
		for i := from; i < to; i++ {
			n += float64(a.dur[i])
		}
		return n
	}
	best := 0.0
	// The last bin holds every longer call, so it is not a length.
	for i := ShortSeconds + 1; i+w < durBins-1; i++ {
		lo, hi := max(i-2*w, ShortSeconds+1), min(i+3*w, durBins-1)
		around := (sum(lo, i) + sum(i+w, hi)) / float64(hi-lo-w) * w
		if n := sum(i, i+w) - around; n > best {
			best, seconds = n, i+1
		}
	}
	if best < 50 {
		return 0, 0
	}
	return best / float64(a.Long), seconds
}

// digits packs a phone number into an integer. Ten digits with no plus are
// read as North American, the way US switches write them. Anything that is
// not a number is 0.
func digits(s string) uint64 {
	var n uint64
	count, plus := 0, false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c >= '0' && c <= '9':
			n = n*10 + uint64(c-'0')
			count++
		case c == '+':
			plus = true
		case c == '-' || c == ' ' || c == '(' || c == ')' || c == '.':
		default:
			return 0
		}
	}
	if count < 7 || count > 18 {
		return 0
	}
	if count == 10 && !plus {
		n += 1_000_000_0000
	}
	return n
}

// E164 writes a number the way the lists hold it, with the plus and the
// country code. Text that is not a number comes back as it is.
func E164(s string) string {
	if n := digits(s); n != 0 {
		return "+" + strconv.FormatUint(n, 10)
	}
	return s
}

// nanp returns the ten national digits of a North American number.
func nanp(n uint64) (uint64, bool) {
	if n >= 1_000_000_0000 && n < 2_000_000_0000 {
		return n - 1_000_000_0000, true
	}
	return 0, false
}

// validNANP checks the shape only: no area code or exchange starts with 0
// or 1, none is an N11 code, and no area code has 9 in the middle.
func validNANP(n uint64) bool {
	npa, nxx := n/1_000_0000, n/10000%1000
	return npa >= 200 && npa%100 != 11 && npa/10%10 != 9 && nxx >= 200 && nxx%100 != 11
}

// hll is a HyperLogLog with 1024 registers.
type hll [1024]uint8

func mix(x uint64) uint64 {
	x += 0x9e3779b97f4a7c15
	x = (x ^ x>>30) * 0xbf58476d1ce4e5b9
	x = (x ^ x>>27) * 0x94d049bb133111eb
	return x ^ x>>31
}

func (h *hll) add(v uint64) {
	x := mix(v)
	if r := uint8(bits.LeadingZeros64(x<<10|1<<9)) + 1; r > h[x>>54] {
		h[x>>54] = r
	}
}

func (h *hll) merge(o *hll) {
	for i, v := range o {
		if v > h[i] {
			h[i] = v
		}
	}
}

func (h *hll) count() int64 {
	const m = 1024.0
	sum, zero := 0.0, 0
	for _, v := range h {
		sum += math.Ldexp(1, -int(v))
		if v == 0 {
			zero++
		}
	}
	e := 0.7213 / (1 + 1.079/m) * m * m / sum
	if e <= 2.5*m && zero > 0 {
		e = m * math.Log(m/float64(zero))
	}
	return int64(e + 0.5)
}
