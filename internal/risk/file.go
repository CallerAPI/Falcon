package risk

import (
	"sort"
	"time"
)

// Batch scores a finished set of calls, such as one day of records. Each
// customer is scored per clock hour and gets its worst hour: a campaign that
// ran for one hour must not hide in a quiet day.
type Batch struct {
	// Unsplit counts the calls whose origid did not get a score of its own,
	// because the file has more than MaxParties of them. A signer that makes
	// a new origid for every call would need gigabytes.
	Unsplit int
	parties map[[2]string]*batchParty
}

type batchParty struct {
	party // often counts the calls to a number in the whole file
	hours map[int64]*batchHour
	total period
	// few is the parts without the calls that repeat in the whole file. The
	// hours together have more of them: a few calls in each hour add up.
	few [2]*Agg
}

type batchHour struct {
	period
	often repeats
}

// NewBatch returns an empty batch.
func NewBatch() *Batch { return &Batch{parties: map[[2]string]*batchParty{}} }

// Add counts one call.
func (b *Batch) Add(c Call) {
	from, to := digits(c.From), digits(c.To)
	b.add([2]string{c.Customer, ""}, c, from, to)
	if c.Origin != "" {
		b.add([2]string{c.Customer, c.Origin}, c, from, to)
	}
}

func (b *Batch) add(k [2]string, c Call, from, to uint64) {
	p := b.parties[k]
	if p == nil {
		if k[1] != "" && len(b.parties) >= MaxParties {
			b.Unsplit++
			return
		}
		p = &batchParty{hours: map[int64]*batchHour{}}
		p.customer, p.origin = k[0], k[1]
		b.parties[k] = p
	}
	h := int64(0)
	if !c.At.IsZero() {
		h = c.At.Unix() / 3600
	}
	x := p.hours[h]
	if x == nil {
		x = &batchHour{}
		p.hours[h] = x
	}
	neighbor := isNeighbor(from, to)
	next, walk := p.dialing(to, c)
	// One table is for this hour and one for the whole file, so no call in them
	// gets too old, whatever the order of the records is.
	const at = 1
	x.add(c, from, to, neighbor, next, walk, x.often.few(neighbor, next, to, at))
	for i, in := range p.often.few(neighbor, next, to, at) {
		if !in {
			continue
		}
		if p.few[i] == nil {
			p.few[i] = &Agg{}
		}
		p.few[i].add(c, from, to, walk, neighbor)
	}
	if c.At.After(p.last) {
		p.last = c.At
	}
}

// DayResult is one customer over the whole batch.
type DayResult struct {
	Result
	// WorstHour is the hour the score comes from. Zero when the whole batch
	// scored higher than any hour, or the records carry no time.
	WorstHour time.Time `json:"worst_hour,omitzero"`
	// ScoredCalls is the calls of the period the score comes from.
	ScoredCalls int64 `json:"scored_calls"`
}

// Results scores every party, worst first.
func (b *Batch) Results() []DayResult {
	out := make([]DayResult, 0, len(b.parties))
	for _, p := range b.parties {
		for _, a := range p.hours {
			p.total.merge(&a.period)
		}
		copy(p.total.part[parts:], p.few[:])
		r := DayResult{Result: p.describe(&p.total, time.Time{}), ScoredCalls: p.total.all.Calls}
		worst := int64(0)
		for h, a := range p.hours {
			if h <= 0 {
				continue
			}
			// Of two hours that are as bad, the first one, so the same file
			// gives the same report.
			if s := a.rate(time.Time{}); s.worse(r.Score) || worst != 0 && h < worst && !r.Score.worse(s) {
				r.Score, r.WorstHour, r.ScoredCalls, worst = s, time.Unix(h*3600, 0).UTC(), a.all.Calls, h
			}
		}
		p.total = period{}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return worse(out[i].Result, out[j].Result) })
	return out
}
