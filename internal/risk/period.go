package risk

import "math"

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
	all     Agg
	part    [parts]*Agg
	rest    Agg // the calls that are in no part
	callers map[string]Caller
}

// next is a call to the number beside one just called. All of those are one
// part, also the ones that are not a walk, so the share of the walk inside the
// part tells a dialer from calls that reach a block of numbers in no order.
func (p *period) add(c Call, from, to uint64, next, walk bool) {
	neighbor := isNeighbor(from, to)
	p.all.add(c, from, to, walk, neighbor)
	p.count(c)
	for i, in := range [parts]bool{neighbor, next, c.Listed} {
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
	if a := p.part[partSequential]; a != nil {
		own := *a
		own.Listed = 0
		walk = Rate(&own).Level
	}
	return Rate(&p.rest).Level, walk
}

// count keeps the busiest caller IDs in a fixed space. A new number takes
// the place of the smallest one and its count (Space-Saving).
func (p *period) count(c Call) {
	e, known := p.callers[c.From]
	if !known {
		e.Number = c.From
		if len(p.callers) >= topCallers {
			e.Calls = math.MaxInt64
			out := ""
			for n, v := range p.callers {
				if v.Calls < e.Calls {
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

func (p *period) rate() Score {
	best := Rate(&p.all)
	for i, a := range p.part {
		if a == nil || a.Calls == p.all.Calls {
			continue
		}
		if s := Rate(a); s.worse(best) {
			best = s
			best.Part, best.PartCalls = partNames[i], a.Calls
		}
	}
	return best
}
