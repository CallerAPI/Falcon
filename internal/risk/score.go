package risk

import "fmt"

// Level is what the compliance team should do.
type Level string

const (
	LevelOK     Level = "ok"
	LevelWatch  Level = "watch"  // look at it this week
	LevelReview Level = "review" // look at it today
	LevelAct    Level = "act"    // stop or limit the customer now
	LevelFew    Level = "few_calls"
)

func (l Level) rank() int {
	switch l {
	case LevelAct:
		return 3
	case LevelReview:
		return 2
	case LevelWatch:
		return 1
	}
	return 0
}

// worse reports whether s needs a person more than o. The level goes first:
// review needs two kinds of evidence, so it can have fewer points than a
// watch with one kind, and it is still the one that alerts.
func (s Score) worse(o Score) bool {
	if a, b := s.Level.rank(), o.Level.rank(); a != b {
		return a > b
	}
	return s.Value > o.Value
}

// MinCalls is the floor before a share means anything.
const MinCalls = 200

// Reason is one finding in words a compliance team can send to the customer.
type Reason struct {
	Code   string `json:"code"`
	Family string `json:"family"`
	Points int    `json:"points"`
	Detail string `json:"detail"`
}

// Score is the verdict on one party.
type Score struct {
	Value   int      `json:"score"`
	Level   Level    `json:"level"`
	Reasons []Reason `json:"reasons"`
	// Part names the slice of the calls the score and the reasons are about.
	// Empty is all of them.
	Part      string `json:"part,omitempty"`
	PartCalls int64  `json:"part_calls,omitempty"`
	few       bool   // the part is without the calls that repeat
}

// A family is one independent kind of evidence. Each is capped, so no single
// habit makes a customer bad. An appointment reminder service has calls of
// the same length and nothing else, and it must stay at watch.
var families = []struct {
	name string
	max  float64
}{
	{"identity", 40}, // who the calls say they are from
	{"dialing", 40},  // how the called numbers are picked
	{"reaction", 35}, // what people do when they answer
	{"evidence", 50}, // what others already said about these calls
}

// ramp is 0 at lo, pts at hi, and linear between.
func ramp(x, lo, hi, pts float64) float64 {
	t := (x - lo) / (hi - lo)
	return pts * min(max(t, 0), 1)
}

func share(n, of int64) float64 {
	if of == 0 {
		return 0
	}
	return float64(n) / float64(of)
}

// Rate scores one period.
func Rate(a *Agg) Score {
	if a.Calls < MinCalls {
		return Score{Level: LevelFew, Reasons: []Reason{}}
	}
	sum := map[string]float64{}
	out := Score{Reasons: []Reason{}}
	add := func(family, code string, pts float64, format string, args ...any) {
		if pts < 1 {
			return
		}
		sum[family] += pts
		out.Reasons = append(out.Reasons, Reason{Code: code, Family: family, Points: int(pts + 0.5), Detail: fmt.Sprintf(format, args...)})
	}
	pct := func(f float64) float64 { return f * 100 }

	// Identity. A local phone company also calls its own exchange a lot, but
	// those calls become conversations, and a school or a group of clinics
	// uses the same few numbers. A spoofer shows a new one almost every time.
	// Only the neighbor calls themselves are judged, so good traffic from
	// the same customer does not hide them.
	callers := a.Callers()
	if s := share(a.Neighbor, a.NANP); a.Neighbor >= 50 {
		silent := ramp(-share(a.NeighborTalk, a.Neighbor), -.25, -.08, 1)
		add("identity", "neighbor_caller_id", ramp(s, .02, .25, 40)*silent*ramp(share(callers, a.Calls), .3, .6, 1), "%.0f%% of calls show a caller ID from the same exchange as the person called, and almost none become a conversation", pct(s))
	}
	if s := share(a.InvalidCaller, a.NANP); a.NANP >= MinCalls {
		add("identity", "invalid_caller_id", ramp(s, .02, .20, 30), "%.1f%% of calls show a caller ID that cannot exist", pct(s))
	}
	// Many caller IDs is normal for a phone company. It is a warning only
	// when nobody talks to them either.
	if s := share(callers, a.Calls); callers >= 100 && a.Answered >= 50 {
		acd := float64(a.TalkSeconds) / float64(a.Answered)
		cold := ramp(-acd, -90, -30, 1)
		add("identity", "caller_id_rotation", ramp(s, .20, .70, 30)*cold, "about %d caller IDs for %d calls, and answered calls last %.0f seconds on average", callers, a.Calls, acd)
	}

	// Dialing.
	if s := share(a.Unassigned, a.Calls); a.Failed > 0 {
		add("dialing", "unassigned_numbers", ramp(s, .08, .30, 30), "%.0f%% of the called numbers do not exist", pct(s))
	}
	s := share(a.Sequential, a.Calls)
	add("dialing", "sequential_dialing", ramp(s, .05, .30, 35), "%.0f%% of calls walk through a range of numbers in order", pct(s))
	if a.Traps >= 3 {
		s := share(a.Traps, a.Calls)
		add("dialing", "trap_numbers", 15+ramp(s, .0005, .005, 25), "%d calls to your trap numbers", a.Traps)
	}

	// Reaction.
	if a.Answered >= 100 {
		s := share(a.Short, a.Answered)
		add("reaction", "short_calls", ramp(s, .15, .50, 25), "%.0f%% of answered calls end within %d seconds", pct(s), ShortSeconds)
	}
	if a.Long >= 100 {
		s, sec := a.sameLength()
		add("reaction", "same_length", ramp(s, .05, .25, 20), "%.0f%% of the longer calls last about %d seconds, like a recording", pct(s), sec)
	}
	// A file of billed calls holds no failed ones, and then this says nothing.
	if a.Failed > 0 {
		s := share(a.Answered, a.Calls)
		add("reaction", "low_answer_rate", ramp(-s, -.30, -.08, 10), "%.0f%% of calls are answered", pct(s))
	}

	// Evidence.
	s = share(a.Blocked, a.Calls)
	add("evidence", "blocked_downstream", ramp(s, .01, .10, 40), "%.1f%% of calls were refused by another network's spam analytics", pct(s))
	s = share(a.Listed, a.Calls)
	add("evidence", "listed_caller_id", ramp(s, .02, .20, 40), "%.1f%% of calls come from caller IDs on the spam list", pct(s))

	total, kinds := 0.0, 0
	for _, f := range families {
		if v := min(sum[f.name], f.max); v >= 1 {
			total += v
			if v >= 5 {
				kinds++
			}
		}
	}
	out.Value = int(min(total, 100) + 0.5)
	switch {
	case out.Value >= 70 && kinds >= 2:
		out.Level = LevelAct
	case out.Value >= 45 && kinds >= 2:
		out.Level = LevelReview
	case out.Value >= 25:
		out.Level = LevelWatch
	default:
		out.Level = LevelOK
	}
	return out
}
