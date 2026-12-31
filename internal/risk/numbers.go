package risk

import (
	"math"
	"math/bits"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Numbers counts the calling numbers of customers that are at review or act,
// per hour, so an install that shares telemetry can report the bad ones. It
// holds nothing about any other customer and no called number.
//
// Four kinds of number are never counted. A caller ID that equals the called
// number or stands beside it is made up for that call, and it belongs to a
// stranger. A number that is on the spam list or a deny rule already would
// only confirm itself. A number with no country names nobody, or somebody in
// another country. And a caller that a carrier brought is nobody's customer.
type Numbers struct {
	// Inbound reports a call that came in for one of the operator's customers.
	// Nil knows of none.
	Inbound func(from, to string) bool

	mu   sync.Mutex
	hour map[int64]map[uint64]*tally
}

const (
	// maxNumbers bounds one hour. More numbers than this are not counted.
	maxNumbers = 20000
	// keepHours is how many hours of a number count together, and how long an
	// hour waits for a telemetry post that fails.
	keepHours = 6
	// manyCalled is how many others a number calls in an hour before it can go out.
	manyCalled = 25
)

var separators = strings.NewReplacer("-", "", " ", "", "(", "", ")", "", ".", "")

// full reads a calling number that says which country it is from: one with a
// plus or 00. 0 is any other. Ten digits can be a number in North America, in
// Mexico, or in India, and eleven that start with 1 can be a mobile in China.
func full(s string) uint64 {
	s = separators.Replace(s)
	intl, ok := strings.CutPrefix(s, "+")
	if !ok {
		intl, ok = strings.CutPrefix(s, "00")
	}
	n, err := strconv.ParseUint(intl, 10, 64)
	if !ok || err != nil || intl[0] == '0' || n < 1e6 || n >= 1e15 {
		return 0
	}
	if tn, us := nanp(n); us && !validNANP(tn) || !us && intl[0] == '1' {
		return 0
	}
	return n
}

// tail is the last ten digits of a number, so a tech prefix or a missing
// country code in front does not matter, and how many digits those are.
func tail(s string) (x uint64, n int) {
	for i := range len(s) {
		if s[i] >= '0' && s[i] <= '9' {
			x, n = (x*10+uint64(s[i]-'0'))%1e10, min(n+1, 10)
		}
	}
	return x, n
}

// beside reports a caller ID that equals the called number or shares all but
// its last four digits. It compares the digits that both have, up to eight. A
// called number with no digits is beside every caller ID, because nobody can
// tell.
func beside(from, to string) bool {
	a, n := tail(from)
	b, m := tail(to)
	if n = min(n, m, 8); n > 4 {
		a, b, n = a/1e4, b/1e4, n-4
	}
	for ; n > 0; n-- {
		if a%10 != b%10 {
			return false
		}
		a, b = a/10, b/10
	}
	return true
}

type tally struct {
	calls, answered, talk int
	first, last           int64
	seen                  [8]uint64
	told                  bool // Hour has returned it
}

// NumberCount is one calling number over one hour.
type NumberCount struct {
	Number                               string
	Calls, Answered, TalkSeconds, Called int
	First, Last                          time.Time
}

func (n *Numbers) add(c Call) {
	from := full(c.From)
	if from == 0 || beside(c.From, c.To) || n.Inbound != nil && n.Inbound(c.From, c.To) {
		return
	}
	h, at := c.At.Unix()/3600, c.At.Unix()
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.hour == nil {
		n.hour = map[int64]map[uint64]*tally{}
	}
	m := n.hour[h]
	if m == nil {
		m = map[uint64]*tally{}
		n.hour[h] = m
		for old := range n.hour {
			// The hours before one that waits still count with it.
			if old <= h-2*keepHours {
				delete(n.hour, old)
			}
		}
	}
	t := m[from]
	if t == nil {
		if len(m) >= maxNumbers {
			return
		}
		t = &tally{first: at, last: at}
		m[from] = t
	}
	t.calls++
	if c.Answered {
		t.answered++
		t.talk += c.Seconds
	}
	t.first, t.last = min(t.first, at), max(t.last, at)
	to, _ := tail(c.To)
	x := mix(to) % 512
	t.seen[x/64] |= 1 << (x % 64)
}

// called estimates the different numbers called from the empty places of a
// small table (linear counting). It is about right up to a thousand.
func (t *tally) called() int {
	empty := 512
	for _, w := range t.seen {
		empty -= bits.OnesCount64(w)
	}
	return min(int(512*math.Log(512/float64(max(empty, 1)))+0.5), t.calls)
}

// Hour returns the counts of the hour that starts at the given time, for the
// numbers whose own calls are bad: many called, at most half answered, and
// talks of 30 seconds or less on average. CallerAPI files a number by the same
// line, so a good number of a bad customer has no reason to leave. The kept
// hours before count too, or one bad hour of a good number would send it. A
// number that went out goes out in its later hours too, because good ones
// speak for it.
func (n *Numbers) Hour(start time.Time) []NumberCount {
	if n == nil {
		return nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	h := start.Unix() / 3600
	for latest := range n.hour {
		if latest > h+keepHours {
			return nil // it waited too long, and hours before it are gone
		}
	}
	var out []NumberCount
	for number, t := range n.hour[h] {
		calls, answered, talk, most := 0, 0, 0, 0
		for old := h - keepHours + 1; old <= h; old++ {
			if x := n.hour[old][number]; x != nil {
				calls, answered, talk, most = calls+x.calls, answered+x.answered, talk+x.talk, max(most, x.called())
				t.told = t.told || x.told
			}
		}
		if t.told = t.told || most >= manyCalled && answered*2 <= calls && talk <= 30*answered; !t.told {
			continue
		}
		out = append(out, NumberCount{
			Number: "+" + strconv.FormatUint(number, 10), Calls: t.calls, Answered: t.answered, TalkSeconds: t.talk, Called: t.called(),
			First: time.Unix(t.first, 0).UTC(), Last: time.Unix(t.last, 0).UTC(),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Number < out[j].Number })
	return out
}

// steadyMinutes is how many minutes with a call a review needs, because a good
// customer can touch review for a few minutes. Act counts at once.
const steadyMinutes = 5

// steady notes the minutes with a call since a group of calls is bad, one bit
// each. A minute with no call says nothing new. The time is that of the calls,
// in any order, so a switch that posts them in batches does not wait longer.
type steady struct {
	minutes uint64
	bad     bool
}

func (s *steady) call(at time.Time) { s.minutes |= 1 << (at.Unix() / 60 % 64) }

func (s *steady) mark(l Level) {
	switch l {
	case LevelAct:
		s.minutes = math.MaxUint64
	case LevelReview:
	default:
		s.minutes = 0
	}
	s.bad = bits.OnesCount64(s.minutes) >= steadyMinutes
}

// Mark remembers which customers are at review or act now, and for which of
// their calls. Their next calls are counted in Numbers. Call it once a minute.
func (e *Engine) Mark(results []Result) {
	if e.Numbers == nil {
		return
	}
	now := make(map[[2]string]*Result, len(results))
	for i, r := range results {
		now[[2]string{r.Customer, r.Origin}] = &results[i]
	}
	for i := range e.shard {
		s := &e.shard[i]
		s.mu.RLock()
		for k, p := range s.m {
			r := now[k]
			if r == nil {
				r = &Result{}
			}
			rest, walk := r.rest, r.walk
			if r.Level != LevelAct && r.Level != LevelReview {
				rest, walk = LevelOK, LevelOK
			}
			p.mu.Lock()
			p.known = r.Calls >= MinCalls
			p.rest.mark(rest)
			p.walk.mark(walk)
			p.mu.Unlock()
		}
		s.mu.RUnlock()
	}
}
