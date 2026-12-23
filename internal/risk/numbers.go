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
// per hour, so an install that shares telemetry can report them. It holds
// nothing about any other customer and no called number.
//
// Three kinds of number are never counted. A caller ID that equals the called
// number or stands beside it is made up for that call, and it belongs to a
// stranger. A number that is on the spam list or a deny rule already would
// only confirm itself. And a number with no country names nobody, or somebody
// in another country.
type Numbers struct {
	mu   sync.Mutex
	hour map[int64]map[uint64]*tally
}

const (
	// maxNumbers bounds one hour. More numbers than this are not counted.
	maxNumbers = 20000
	// keepHours is how long counts wait for a telemetry post that fails.
	keepHours = 6
)

// full reads a calling number that says which country it is from: one with a
// plus or 00, or a North American one with ten digits or eleven. 0 is any other.
func full(s string) uint64 {
	n := digits(s)
	intl, ok := strings.CutPrefix(s, "+")
	if !ok {
		intl, ok = strings.CutPrefix(s, "00")
	}
	if intl == "" || intl[0] == '0' || n >= 1e15 {
		return 0
	}
	if tn, us := nanp(n); us && !validNANP(tn) || !us && (!ok || intl[0] == '1') {
		return 0
	}
	return n
}

// exchange is digits five to eight from the end, so a tech prefix or a missing
// country code in front does not matter.
func exchange(s string) (x int) {
	for i := range len(s) {
		if s[i] >= '0' && s[i] <= '9' {
			x = (x*10 + int(s[i]-'0')) % 100_000_000
		}
	}
	return x / 10_000
}

type tally struct {
	calls, answered, talk int
	first, last           int64
	seen                  [8]uint64
}

// NumberCount is one calling number over one hour.
type NumberCount struct {
	Number                               string
	Calls, Answered, TalkSeconds, Called int
	First, Last                          time.Time
}

func (n *Numbers) add(c Call, to uint64) {
	from := full(c.From)
	if from == 0 || exchange(c.From) == exchange(c.To) {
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
			if old <= h-keepHours {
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

// Hour returns the counts of the hour that starts at the given time.
func (n *Numbers) Hour(start time.Time) []NumberCount {
	if n == nil {
		return nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	m := n.hour[start.Unix()/3600]
	out := make([]NumberCount, 0, len(m))
	for number, t := range m {
		out = append(out, NumberCount{
			Number: "+" + strconv.FormatUint(number, 10), Calls: t.calls, Answered: t.answered, TalkSeconds: t.talk, Called: t.called(),
			First: time.Unix(t.first, 0).UTC(), Last: time.Unix(t.last, 0).UTC(),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Number < out[j].Number })
	return out
}

// steadyMarks is how many marks in a row a review needs. After a cold start
// the first minutes hold mostly short calls, and a good customer can touch
// review for four of them. Act counts at once.
const steadyMarks = 5

// steady counts the minutes in a row that a group of calls is bad.
type steady int

func (s *steady) mark(l Level) {
	switch l {
	case LevelAct:
		*s = steadyMarks
	case LevelReview:
		*s++
	default:
		*s = 0
	}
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
