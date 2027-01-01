package risk

import (
	"cmp"
	"math"
	"time"
)

// A big customer hides a small campaign: a thousand bad calls change nothing
// in the average of fifty thousand. So the calls that share a warning sign
// are also counted on their own, and the customer gets the score of its
// worst part. Good calls next to them can not pull that score down.
const (
	partNeighbor = iota
	partSequential
	partListed
	parts
)

var partNames = [parts]string{"neighbor_calls", "sequential_calls", "listed_calls"}

// period is one party over one stretch of time.
type period struct {
	all Agg
	// The last two are the first two without the calls that repeat.
	part    [parts + 2]*Agg
	rest    Agg // the calls that are in no part
	callers map[string]Caller
}

// next is a call to the number beside one just called. All of those are one
// part, also the ones that are not a walk, so the share of the walk inside the
// part tells a dialer from calls that reach a block of numbers in no order.
func (p *period) add(c Call, from, to uint64, neighbor, next, walk bool, few [2]bool) {
	p.all.add(c, from, to, walk, neighbor)
	p.count(c)
	for i, in := range [parts + 2]bool{neighbor, next, c.Listed, few[0], few[1]} {
		if !in {
			continue
		}
		if p.part[i] == nil {
			p.part[i] = &Agg{}
		}
		p.part[i].add(c, from, to, walk, neighbor)
	}
	if !neighbor && !next && !c.Listed {
		p.rest.add(c, from, to, walk, neighbor)
	}
}

// blame rates the calls whose numbers can be reported: those with no warning
// sign, and those in a range. Each group stands on its own, so the numbers of
// good calls are not reported for the bad calls beside them. The spam list and
// the deny rules do not count here, because reports feed the list.
func (p *period) blame() (rest, walk Level) {
	s := p.milder(partSequential, func(a *Agg) Score {
		own := *a
		own.Listed = 0
		return Rate(&own)
	})
	return Rate(&p.rest).Level, s.Level
}

// milder scores a part with and without the calls that repeat, and returns the
// lower score. Card terminals and alarm panels make short calls of one length
// from many caller IDs, like a dialer, but to the same few numbers all day.
// Those can be in a row or in their own exchange. Without the repeats almost
// nothing is left of them, and calls of people in the same part do not change
// that. The whole part still counts, because the first calls to a busy number
// that end are the short ones.
func (p *period) milder(i int, judge func(*Agg) Score) Score {
	if p.part[i] == nil {
		return Score{}
	}
	s := judge(p.part[i])
	s.Part, s.PartCalls = partNames[i], p.part[i].Calls
	if i == partListed {
		return s
	}
	few := p.part[parts+i]
	if few == nil {
		return Score{}
	}
	if t := judge(few); s.worse(t) {
		s, s.Part, s.PartCalls, s.few = t, partNames[i], few.Calls, true
	}
	return s
}

// count keeps the busiest caller IDs in a fixed space. A new number takes
// the place of the smallest one and its count (Space-Saving). Of two that are as
// small it is the lower number, so the same file gives the same report.
func (p *period) count(c Call) {
	c.From = cmp.Or(c.From, "unknown") // A caller can have that name too.
	e, known := p.callers[c.From]
	if !known {
		e.Number = c.From
		if len(p.callers) >= topCallers {
			e.Calls = math.MaxInt64
			out := ""
			for n, v := range p.callers {
				if v.Calls < e.Calls || v.Calls == e.Calls && n < out {
					out, e.Calls = n, v.Calls
				}
			}
			delete(p.callers, out)
			e.extra = e.Calls
		}
	}
	e.Calls++
	if c.Answered {
		e.Answered++
		if c.Seconds <= ShortSeconds {
			e.Short++
		}
	}
	if c.Blocked {
		e.Blocked++
	}
	e.Listed = e.Listed || c.Listed
	if p.callers == nil {
		p.callers = map[string]Caller{}
	}
	p.callers[c.From] = e
}

func (p *period) merge(o *period) {
	p.all.Merge(&o.all)
	p.rest.Merge(&o.rest)
	if p.callers == nil {
		p.callers = make(map[string]Caller, len(o.callers))
	}
	for n, c := range o.callers {
		e := p.callers[n]
		c.Calls += e.Calls
		c.extra += e.extra
		c.Answered += e.Answered
		c.Short += e.Short
		c.Blocked += e.Blocked
		c.Listed = c.Listed || e.Listed
		p.callers[n] = c
	}
	for i, a := range o.part {
		if a == nil {
			continue
		}
		if p.part[i] == nil {
			p.part[i] = &Agg{}
		}
		p.part[i].Merge(a)
	}
}

// settled is how old the calls must be on average before they make an alert. A
// call counts when it ends. So in the first minutes after Falcon starts, or
// after the customer does, the calls that count are the short ones, and a good
// customer looks like a review and, for a minute, even like an act.
var settled = map[Level]time.Duration{LevelReview: 7 * time.Minute, LevelAct: 2 * time.Minute}

// rate is the score of the worst part. now is zero for a file, which has all of
// its calls.
func (p *period) rate(now time.Time) Score {
	judge := func(a *Agg) Score {
		s := Rate(a)
		if wait := settled[s.Level]; wait > 0 && !now.IsZero() && now.Sub(time.Unix(a.starts/a.Calls, 0)) < wait {
			s.Level = LevelWatch
		}
		return s
	}
	best := judge(&p.all)
	if p.all.Neighbor > 0 {
		// The lower score counts here too, with and without the neighbor calls
		// that repeat. The first calls to a busy local line that end are the
		// short ones, so on their own they look like nobody talks.
		own := p.all
		own.Neighbor, own.NeighborTalk = 0, 0
		if few := p.part[parts+partNeighbor]; few != nil {
			own.Neighbor, own.NeighborTalk = few.Neighbor, few.NeighborTalk
		}
		if s := judge(&own); best.worse(s) {
			best = s
		}
	}
	for i := range parts {
		if a := p.part[i]; a == nil || a.Calls == p.all.Calls {
			continue
		}
		if s := p.milder(i, judge); s.worse(best) {
			best = s
		}
	}
	return best
}
