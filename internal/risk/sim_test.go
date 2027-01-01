package risk

import (
	"fmt"
	"hash/maphash"
	"math"
	"math/rand/v2"
	"slices"
	"sort"
	"testing"
	"time"
)

// These profiles are made up. They show that the score separates shapes of
// traffic. They do not show how it does on a real carrier.

type profile struct {
	name string
	bad  bool
	// next returns one call. i counts the calls of this customer.
	next func(r *rand.Rand, i int) Call
}

func pickNANP(r *rand.Rand) uint64 {
	for {
		n := uint64(200+r.IntN(800))*10_000_000 + uint64(200+r.IntN(800))*10_000 + uint64(r.IntN(10_000))
		if validNANP(n) {
			return n
		}
	}
}

func e164(n uint64) string { return fmt.Sprintf("+1%010d", n) }

func pool(r *rand.Rand, n int) []uint64 {
	p := make([]uint64, n)
	for i := range p {
		p[i] = pickNANP(r)
	}
	return p
}

func talk(r *rand.Rand, median, spread float64) int {
	return max(1, int(median*math.Exp(r.NormFloat64()*spread)))
}

// near returns v moved by up to 30 percent, so no two customers are alike.
func near(r *rand.Rand, v float64) float64 { return v * (0.7 + 0.6*r.Float64()) }

func outcome(r *rand.Rand, c *Call, answer, unassigned, blocked float64, seconds func() int) {
	switch x := r.Float64(); {
	case x < unassigned:
		c.Unassigned = true
	case x < unassigned+blocked:
		c.Blocked = true
	case x < unassigned+blocked+answer:
		c.Answered, c.Seconds = true, seconds()
	}
}

// recording is a prerecorded message: most people hang up, voicemail and the
// patient ones hear it to the end.
func recording(r *rand.Rand, length int, hangup float64) int {
	if r.Float64() < hangup {
		return 1 + r.IntN(ShortSeconds)
	}
	if r.Float64() < 0.35 {
		return ShortSeconds + 1 + r.IntN(max(length-ShortSeconds, 1))
	}
	return length + r.IntN(2)
}

func profiles(r *rand.Rand) []profile {
	own := func(n int) func() string {
		p := pool(r, n)
		return func() string { return e164(p[r.IntN(len(p))]) }
	}
	a, u, b, h := near(r, .30), near(r, .20), near(r, .04), near(r, .55)
	length := 18 + r.IntN(25)
	rotating := own(3000)
	tollFree := own(3)
	start := pickNANP(r)
	center, reminder, presence := own(60), own(2), pool(r, 500)
	school, clinics := pickNANP(r), pool(r, 120)
	office := own(4000)
	ca, cu, cb, ch, cm := near(r, .22), near(r, .06), near(r, .004), near(r, .18), near(r, 45)
	region := uint64(200+r.IntN(700)) * 10_000_000

	neighbor := func(r *rand.Rand, i int) Call {
		to := pickNANP(r)
		c := Call{From: e164(to/10_000*10_000 + uint64(r.IntN(10_000))), To: e164(to)}
		outcome(r, &c, a, u, b, func() int { return recording(r, length, h) })
		return c
	}
	retail := func(r *rand.Rand, i int) Call {
		c := Call{From: office(), To: e164(pickNANP(r))}
		outcome(r, &c, near(r, .6), .02, .001, func() int { return talk(r, 90, 1.1) })
		return c
	}
	return []profile{
		{"scam: neighbor spoofing, recording", true, neighbor},
		{"scam: rotates 3,000 rented numbers", true, func(r *rand.Rand, i int) Call {
			c := Call{From: rotating(), To: e164(pickNANP(r))}
			outcome(r, &c, a, u, b, func() int { return recording(r, length, h) })
			return c
		}},
		{"scam: live agents walk number ranges", true, func(r *rand.Rand, i int) Call {
			c := Call{From: tollFree(), To: e164(start/10_000_000*10_000_000 + (start+uint64(i))%8_000_000 + 2_000_000)}
			outcome(r, &c, a, u, b, func() int { return talk(r, 14, 1.2) })
			return c
		}},
		{"legal: sales call center", false, func(r *rand.Rand, i int) Call {
			c := Call{From: center(), To: e164(pickNANP(r))}
			outcome(r, &c, ca, cu, cb, func() int {
				if r.Float64() < ch {
					return 1 + r.IntN(ShortSeconds)
				}
				return talk(r, cm, 1.1)
			})
			return c
		}},
		{"legal: appointment reminders", false, func(r *rand.Rand, i int) Call {
			c := Call{From: reminder(), To: e164(pickNANP(r))}
			outcome(r, &c, .75, .03, cb, func() int { return recording(r, length, near(r, .2)) })
			return c
		}},
		{"legal: school alert, one town", false, func(r *rand.Rand, i int) Call {
			to := school/10_000_000*10_000_000 + school/10_000%1000*10_000 + uint64(r.IntN(10_000))
			if r.Float64() < .6 {
				to = pickNANP(r)
			}
			c := Call{From: e164(school), To: e164(to)}
			outcome(r, &c, .8, .03, cb, func() int { return recording(r, length, .15) })
			return c
		}},
		{"legal: reminders from 120 clinics", false, func(r *rand.Rand, i int) Call {
			from, to := clinics[r.IntN(len(clinics))], pickNANP(r)
			if r.Float64() < .3 {
				to = from/10_000*10_000 + uint64(r.IntN(10_000))
			}
			c := Call{From: e164(from), To: e164(to)}
			outcome(r, &c, .75, .03, cb, func() int { return recording(r, length, near(r, .2)) })
			return c
		}},
		{"legal: local presence dialer", false, func(r *rand.Rand, i int) Call {
			from := presence[r.IntN(len(presence))]
			c := Call{From: e164(from), To: e164(from/10_000_000*10_000_000 + pickNANP(r)%10_000_000)}
			outcome(r, &c, ca, cu, cb, func() int {
				if r.Float64() < ch {
					return 1 + r.IntN(ShortSeconds)
				}
				return talk(r, cm, 1.1)
			})
			return c
		}},
		{"legal: cloud phone company", false, retail},
		{"legal: rural phone company", false, func(r *rand.Rand, i int) Call {
			x := region + uint64(200+r.IntN(4)*7)*10_000
			c := Call{From: e164(x + uint64(r.IntN(10_000))), To: e164(region + uint64(200+r.IntN(4)*7)*10_000 + uint64(r.IntN(10_000)))}
			outcome(r, &c, .65, .02, .001, func() int { return talk(r, 80, 1.1) })
			return c
		}},
	}
}

func run(p profile, r *rand.Rand, calls int) Score {
	b := NewBatch()
	at := time.Unix(1_797_900_000, 0)
	for i := range calls {
		c := p.next(r, i)
		c.Customer, c.At = "x", at
		b.Add(c)
	}
	return b.Results()[0].Score
}

func TestProfiles(t *testing.T) {
	const customers = 150
	caught, wrong := map[string]int{}, map[string]int{}
	worst := map[string]Score{}
	for n := range customers {
		r := rand.New(rand.NewPCG(uint64(n), 7))
		for _, p := range profiles(r) {
			s := run(p, r, 1500)
			stop := s.Level == LevelAct || s.Level == LevelReview
			if stop && p.bad {
				caught[p.name]++
			}
			if stop && !p.bad {
				wrong[p.name]++
			}
			if w, ok := worst[p.name]; !ok || p.bad == (s.Value < w.Value) {
				worst[p.name] = s
			}
		}
	}
	for _, p := range profiles(rand.New(rand.NewPCG(1, 7))) {
		if p.bad {
			t.Logf("%-40s caught %d of %d, lowest score %d", p.name, caught[p.name], customers, worst[p.name].Value)
			if caught[p.name] < customers*95/100 {
				t.Errorf("%s: caught %d of %d: %+v", p.name, caught[p.name], customers, worst[p.name])
			}
			continue
		}
		t.Logf("%-40s wrong  %d of %d, highest score %d", p.name, wrong[p.name], customers, worst[p.name].Value)
		if wrong[p.name] > 0 {
			t.Errorf("%s: %d of %d flagged: %+v", p.name, wrong[p.name], customers, worst[p.name])
		}
	}
}

// A carrier customer mixes calls from rented numbers into a lot of good ones.
// Its own score stays low. The origid takes the bad part out.
func TestBadCustomerInsideACustomer(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 3))
	ps := profiles(r)
	bad, good := ps[1], ps[8]
	b := NewBatch()
	for i := range 40_000 {
		p, id := good, fmt.Sprintf("good-%d", i%9)
		if i%33 == 0 {
			p, id = bad, "bad-1"
		}
		c := p.next(r, i)
		c.Customer, c.Origin = "carrier", id
		b.Add(c)
	}
	for _, x := range b.Results() {
		stop := x.Level == LevelAct || x.Level == LevelReview
		if stop != (x.Origin == "bad-1") {
			t.Errorf("%s/%s: %+v", x.Customer, x.Origin, x.Score)
		}
		t.Logf("%-10s %-8s %6d calls, score %d %s", x.Customer, x.Origin, x.Calls, x.Value, x.Level)
	}
}

// Bad traffic mixed into 20,000 good calls an hour, with no origid to split
// it. The count that matters is the bad calls, not their share.
func TestBadPartOfAMixedCustomer(t *testing.T) {
	const customers = 40
	for _, which := range []struct {
		index int
		name  string
		// want is the number of customers caught at 5 percent bad.
		want int
	}{{0, "neighbor spoofing", customers}, {2, "number ranges", customers * 9 / 10}, {1, "rented numbers", 0}} {
		for _, part := range []float64{.01, .02, .05, .20, .50} {
			if !testing.Verbose() && (part < .05 || which.want == 0) {
				continue // this row can not fail, it is printed for a reader
			}
			stopped := 0
			for n := range customers {
				r := rand.New(rand.NewPCG(uint64(n), 11))
				ps := profiles(r)
				bad := 0
				mixed := profile{next: func(r *rand.Rand, i int) Call {
					if r.Float64() < part {
						bad++
						return ps[which.index].next(r, bad)
					}
					return ps[8].next(r, i)
				}}
				if l := run(mixed, r, 20_000).Level; l == LevelAct || l == LevelReview {
					stopped++
				}
			}
			t.Logf("%-18s %3.0f%% bad: caught %d of %d", which.name, part*100, stopped, customers)
			if part >= .05 && stopped < which.want {
				t.Errorf("%s at %.0f%%: caught %d of %d", which.name, part*100, stopped, customers)
			}
		}
	}
}

// A careful scammer with few calls, a real number, and live agents looks like
// a small office. The score misses it. Only outside evidence finds it.
func TestCarefulScammerNeedsEvidence(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 5))
	from := e164(pickNANP(r))
	call := func(listed bool) Score {
		b := NewBatch()
		for range 400 {
			c := Call{Customer: "x", From: from, To: e164(pickNANP(r)), Listed: listed}
			outcome(r, &c, .4, .04, .005, func() int { return talk(r, 50, 1.2) })
			b.Add(c)
		}
		return b.Results()[0].Score
	}
	if s := call(false); s.Level != LevelOK {
		t.Errorf("without evidence: %+v", s)
	}
	if s := call(true); s.Level == LevelOK {
		t.Errorf("with evidence: %+v", s)
	}
}

// The same rented numbers with no origid, once the spam list knows some.
func TestSpamListFindsTheBadPart(t *testing.T) {
	r := rand.New(rand.NewPCG(4, 4))
	ps := profiles(r)
	for _, known := range []bool{false, true} {
		b := NewBatch()
		for i := range 20_000 {
			c := ps[8].next(r, i)
			if i%20 == 0 {
				c = ps[1].next(r, i)
				c.Listed = known && digits(c.From)%3 == 0
			}
			c.Customer = "x"
			b.Add(c)
		}
		s := b.Results()[0].Score
		if known != (s.Level == LevelAct || s.Level == LevelReview) {
			t.Errorf("list knows a third of the numbers: %v, got %+v", known, s)
		}
	}
}

func TestLiveWindowForgets(t *testing.T) {
	r := rand.New(rand.NewPCG(9, 9))
	e, bad := New(), profiles(r)[0]
	now := time.Unix(1_797_900_000, 0)
	for i := range 2000 {
		c := bad.next(r, i)
		c.Customer, c.At = "x", now.Add(-time.Duration(i)*time.Second)
		e.Add(c)
	}
	got := e.Results(now)
	if len(got) != 1 || got[0].Level != LevelAct {
		t.Fatalf("now: %+v", got)
	}
	if got := e.Results(now.Add(2 * time.Hour)); len(got) != 0 {
		t.Fatalf("two hours later: %+v", got)
	}
	e.Add(Call{Customer: "x", From: "+16465550100", To: "+14155550123", At: time.Unix(-3600, 0)})
	e.Sweep(now.Add(2 * time.Hour))
	if n := e.Stats()["parties"]; n != 0 {
		t.Fatalf("%d parties after the sweep", n)
	}
}

// A signer may make a new origid for every call, and anyone can send from
// made-up addresses. A real customer that starts later must still be seen.
func TestAFloodDoesNotKeepACustomerOut(t *testing.T) {
	r := rand.New(rand.NewPCG(6, 6))
	e, b, bad, now := New(), NewBatch(), profiles(r)[0], time.Now()
	for i := range 4 * MaxParties {
		c := Call{Customer: "carrier", Origin: fmt.Sprint(i), From: "+16465550100", To: "+14155550123", At: now}
		e.Add(c)
		b.Add(c)
		if c = bad.next(r, i); i%10 == 0 {
			c.Customer, c.At = "new", now
			e.Add(c)
		}
	}
	if n := e.Stats()["parties"]; n > MaxParties {
		t.Errorf("%d parties", n)
	}
	got := map[string]Result{}
	for _, x := range e.Results(now.Add(10 * time.Minute)) {
		got[x.Customer+x.Origin] = x
	}
	if x := got["new"]; x.Level != LevelAct || x.Calls != 4*MaxParties/10 {
		t.Errorf("new: %d calls, %s", x.Calls, x.Level)
	}
	if n := got["carrier"].Calls; n != 4*MaxParties {
		t.Errorf("carrier: %d calls", n)
	}
	if n := len(b.Results()); n > MaxParties || b.Unsplit != 4*MaxParties-n+1 {
		t.Errorf("file: %d results, %d calls not split", n, b.Unsplit)
	}
}

// An origid is the caller's own word. A customer that sends new ones all the
// time, each with a few calls, must not push another customer out.
func TestOrigidsNeverPushOutACustomer(t *testing.T) {
	r := rand.New(rand.NewPCG(6, 6))
	e, bad, now := New(), profiles(r)[0], time.Now()
	flood := func(name string) {
		c := Call{Customer: "carrier", Origin: name, From: e164(2125550100), To: e164(4155550123), At: now}
		e.Add(c)
		e.Add(c)
	}
	for i := range 2 * MaxParties {
		flood(fmt.Sprint("warm-", i))
	}
	for i := range 300 {
		c := bad.next(r, i)
		c.Customer, c.At = "new", now
		e.Add(c)
		for j := range 200 {
			flood(fmt.Sprint(i, "-", j))
		}
	}
	for _, x := range e.Results(now.Add(10 * time.Minute)) {
		if x.Customer == "new" {
			if x.Calls != 300 || x.Level != LevelAct {
				t.Errorf("new: %d calls, %s", x.Calls, x.Level)
			}
			return
		}
	}
	t.Errorf("new is gone: %v", e.Stats())
}

// inOneShard returns names of customers that share a table.
func inOneShard(e *Engine, n int) (names []string) {
	for i := 0; len(names) < n; i++ {
		name := fmt.Sprint("customer-", i)
		if maphash.String(e.seed, name)%shards == maphash.String(e.seed, "customer-0")%shards {
			names = append(names, name)
		}
	}
	return names
}

// What makes room is the customer with the fewest calls now, not the one that
// is new. A customer that was busy an hour ago has made its calls.
func TestTheQuietCustomerMakesRoom(t *testing.T) {
	e, now := New(), time.Unix(1_797_900_000, 0)
	names := inOneShard(e, perShard+1)
	call := func(name string, n int, at time.Time) {
		for range n {
			e.Add(Call{Customer: name, From: e164(2125550100), To: e164(4155550123), At: at})
		}
	}
	for _, name := range names[2:] {
		call(name, 50, now.Add(-90*time.Minute))
		call(name, 2, now)
	}
	call(names[0], 10, now) // busy now
	e.Sweep(now)
	call(names[1], 1, now)
	for _, x := range e.Results(now) {
		if x.Customer == names[0] {
			return
		}
	}
	t.Error("the customer with the most calls now is gone")
}

// Sweep runs while calls come in. A party with no call yet is not an idle one.
func TestSweepLeavesANewParty(t *testing.T) {
	e, now := New(), time.Unix(1_797_900_000, 0)
	p := e.party("x", "", now)
	e.Sweep(now)
	if e.party("x", "", now) != p {
		t.Error("swept before its first call")
	}
}

// review needs two kinds of evidence, so a part of the calls can be a review
// with 49 points while all of them are a watch with 50. The review must win,
// because only it alerts.
func TestAReviewWinsOverAWatchWithMorePoints(t *testing.T) {
	var p period
	add := func(c Call) { p.add(c, digits(c.From), digits(c.To), false, false, false, [2]bool{}) }
	for i := range 200 {
		c := Call{From: e164(2125550100), To: e164(4155550000 + uint64(i*7%9000)), Answered: true, Seconds: 10 + i*13%110, Listed: true}
		if i < 54 {
			c.Seconds = 3
		}
		add(c)
	}
	for i := range 800 {
		add(Call{From: e164(2125550101), To: e164(4155550000 + uint64(i*7%9000)), Answered: i >= 160, Seconds: 10 + i*17%110, Blocked: i < 160})
	}
	if all, part := Rate(&p.all), Rate(p.part[partListed]); all.Level != LevelWatch || part.Level != LevelReview || part.Value >= all.Value {
		t.Fatalf("the case is gone: all %d %s, part %d %s", all.Value, all.Level, part.Value, part.Level)
	}
	if got := p.rate(time.Time{}); got.Level != LevelReview || got.Part != partNames[partListed] {
		t.Errorf("%d %s %q", got.Value, got.Level, got.Part)
	}
}

// sequence is the points for a walk through a range.
func sequence(s Score) int {
	for _, r := range s.Reasons {
		if r.Code == "sequential_dialing" {
			return r.Points
		}
	}
	return 0
}

// points are those for a walk, read once a minute: the highest, and the last
// while calls are still made.
type points struct{ high, last int }

func (p *points) read(e *Engine, at time.Time, last bool) {
	n := sequence(e.Results(at)[0].Score)
	if p.high = max(p.high, n); last {
		p.last = n
	}
}

// hour plays calls that carry their start and their length. The live engine
// gets each one when it ends. A posted call has its end only. The file is in the
// order of the starts. Times in the post and in the file are cut to a whole
// unit.
func hour(r *rand.Rand, calls []Call, cut time.Duration) (live, post points, file Score) {
	b := NewBatch()
	sort.SliceStable(calls, func(i, j int) bool { return calls[i].Start.Before(calls[j].Start) })
	stop := calls[len(calls)-1].Start
	for i, c := range calls {
		calls[i].Customer = "x"
		ring := 4 + 26*r.Float64()
		if c.Answered {
			ring *= .6
		}
		calls[i].At = c.Start.Add(time.Duration((ring + float64(c.Seconds)) * float64(time.Second)))
		c.Customer, c.At, c.Start = "x", c.Start.Truncate(cut), time.Time{}
		b.Add(c)
	}
	sort.SliceStable(calls, func(i, j int) bool { return calls[i].At.Before(calls[j].At) })
	e, q, tick := New(), New(), time.Time{}
	for _, c := range calls {
		end := c.At
		e.Add(c)
		c.At, c.Start = end.Truncate(cut), time.Time{}
		q.Add(c)
		if end.Sub(tick) > time.Minute {
			tick = end
			live.read(e, tick, !tick.After(stop))
			post.read(q, tick, !tick.After(stop))
		}
	}
	return live, post, b.Results()[0].Score
}

// A carrier that delivers calls to a block of the operator's own numbers calls
// neighbours all day. That is not a walk, at any size of the block and at any
// rate, also when some lines are much busier than others, and also when many
// calls have the same time because it was cut to the minute.
func TestCallsIntoABlockAreNotAWalk(t *testing.T) {
	start := time.Unix(1_797_900_000, 0)
	for _, c := range []struct {
		block int
		each  []int
	}{{300, []int{1, 10, 33}}, {1000, []int{3, 10}}, {10_000, []int{1, 3}}} {
		block := c.block
		for _, each := range c.each {
			for n, short := range []float64{0, .3} {
				for _, busy := range []string{"even", "the lowest", "the middle"} {
					r := rand.New(rand.NewPCG(uint64(block), uint64(each)))
					calls := make([]Call, block*each)
					for i := range calls {
						x := r.Float64()
						switch busy {
						case "the lowest":
							x = x * x * x
						case "the middle":
							x = min(max(.5+r.NormFloat64()/6, 0), .9999)
						}
						c := Call{From: e164(pickNANP(r)), To: e164(4155550000 + uint64(x*float64(block))), Start: start.Add(time.Duration(r.IntN(3000_000)) * time.Millisecond)}
						outcome(r, &c, .55, 0, 0, func() int {
							if r.Float64() < short {
								return 1 + r.IntN(ShortSeconds)
							}
							return talk(r, 90, 1.1)
						})
						calls[i] = c
					}
					cut := []time.Duration{time.Second, time.Minute}[n]
					live, post, file := hour(r, calls, cut)
					// Many calls to the middle of a small block can still get a few
					// points in a file.
					if live.high > 0 || post.high > 0 || sequence(file) > 5 || file.Level.rank() > 1 {
						t.Errorf("%d numbers, %d calls each, %.0f%% short, busy lines %s, times cut to %s: live %d points for a walk, posted %d, file %+v", block, each, short*100, busy, cut, live.high, post.high, file)
					}
				}
			}
		}
	}
	// One time for a whole batch of posted calls. Records with no time count in
	// the order of the file. An office that calls two lines next to each other is
	// not a walk either.
	r := rand.New(rand.NewPCG(4, 2))
	b, e := NewBatch(), New()
	for i := range 3000 {
		e.Add(Call{Customer: "x", From: e164(pickNANP(r)), To: e164(4155550000 + uint64(r.IntN(300))), At: start, Answered: i%2 == 0, Seconds: i % 2 * talk(r, 120, 1)})
		b.Add(Call{Customer: "inbound", From: e164(pickNANP(r)), To: e164(4155550000 + uint64(r.IntN(300))), Answered: true, Seconds: talk(r, 120, 1)})
		b.Add(Call{Customer: "two lines", From: e164(2125550100), To: e164(4155551000 + uint64(i%2)), Answered: true, Seconds: talk(r, 120, 1)})
	}
	for _, x := range b.Results() {
		if sequence(x.Score) > 0 {
			t.Errorf("%s: %+v", x.Customer, x.Score)
		}
	}
	if x := e.Results(start)[0]; sequence(x.Score) > 0 {
		t.Errorf("one time for all: %+v", x.Score)
	}
}

// A dialer that walks a range keeps its points when it comes back to the same
// numbers, walks many ranges at once, has many calls up at a time, or hides in
// good calls. It keeps them when the calls are posted with their end only.
func TestAWalkKeepsItsPoints(t *testing.T) {
	start := time.Unix(1_797_900_000, 0)
	for _, w := range []struct {
		name                          string
		ranges, numbers, passes, good int
		down                          bool
		talk                          float64
	}{
		{"one pass", 1, 400, 1, 0, false, 14},
		{"one pass down", 1, 400, 1, 0, true, 14},
		{"three passes", 1, 400, 3, 0, false, 14},
		{"ten passes with long talks", 1, 300, 10, 0, false, 45},
		{"ten ranges at 250 calls an hour", 10, 25, 1, 0, false, 14},
		{"40 ranges", 40, 50, 1, 0, false, 14},
		{"2,000 calls an hour with long talks", 1, 2000, 1, 0, false, 45},
		{"10,000 calls an hour with long talks", 1, 10_000, 1, 0, false, 45},
		{"20,000 calls an hour", 1, 16_600, 1, 0, false, 14}, // in 50 minutes
		{"in 20,000 good calls", 1, 400, 1, 20_000, false, 14},
		{"ten ranges in 20,000 good calls", 10, 100, 1, 20_000, false, 14},
	} {
		r := rand.New(rand.NewPCG(uint64(w.numbers), 8))
		first, good := pool(r, w.ranges), profiles(r)[8]
		n := w.ranges * w.numbers * w.passes
		var calls []Call
		for i := range n {
			step := uint64(i / w.ranges % w.numbers)
			if w.down {
				step = -step
			}
			c := Call{From: e164(2125550100), To: e164(first[i%w.ranges] + step), Start: start.Add(3000 * time.Second * time.Duration(i) / time.Duration(n))}
			answer := .3
			if w.talk > 14 {
				answer = .6
			}
			outcome(r, &c, answer, .05, 0, func() int { return talk(r, w.talk, 1.2) })
			calls = append(calls, c)
		}
		for i := range w.good {
			c := good.next(r, i)
			c.Start = start.Add(time.Duration(r.IntN(3000_000)) * time.Millisecond)
			calls = append(calls, c)
		}
		live, post, file := hour(r, calls, time.Second)
		if live.last != 35 || post.last != 35 || sequence(file) != 35 {
			t.Errorf("%s: live %d points for a walk, posted %d, file %+v", w.name, live.last, post.last, file)
		}
		if _, _, file = hour(r, calls, time.Minute); sequence(file) != 35 {
			t.Errorf("%s, times cut to the minute: %+v", w.name, file)
		}
		b := NewBatch()
		sort.SliceStable(calls, func(i, j int) bool { return calls[i].Start.After(calls[j].Start) })
		for _, c := range calls {
			c.At, c.Start = c.Start, time.Time{}
			b.Add(c)
		}
		if s := b.Results()[0].Score; sequence(s) != 35 {
			t.Errorf("%s, newest first: %+v", w.name, s)
		}
	}
}

// A call counts when it ends, so the first minutes hold mostly short calls. A
// good customer with many caller IDs must not alert for that, also when it made
// a few calls earlier. A bad one alerts after a few minutes at act, and after a
// quarter of an hour at review.
func TestNoAlertFromTheFirstShortCalls(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 31))
	ps, start := profiles(r), time.Unix(1_797_900_000, 0)
	good := func(r *rand.Rand, _ int) Call {
		c := Call{From: e164(pickNANP(r)), To: e164(pickNANP(r))}
		outcome(r, &c, .55, 0, 0, func() int {
			if r.Float64() < .3 {
				return 1 + r.IntN(ShortSeconds)
			}
			return talk(r, 120, 1.1)
		})
		return c
	}
	for _, x := range []struct {
		name     string
		next     func(*rand.Rand, int) Call
		from, to int // the minutes in which the first alert may come
	}{
		{"new caller IDs, 30% short", good, 99, 99},
		{"rented numbers", ps[1].next, 3, 6},
		{"walks a range", ps[2].next, 12, 16},
	} {
		var calls []Call
		for i := range 12_000 + 10 {
			c := x.next(r, i)
			c.Customer, c.Start = "x", start.Add(time.Duration(i)*300*time.Millisecond)
			if i >= 12_000 {
				c.Start = start.Add(-time.Duration(i%10*4) * time.Minute)
			}
			c.At = c.Start.Add(time.Duration(4+r.IntN(20)+c.Seconds) * time.Second)
			calls = append(calls, c)
		}
		sort.Slice(calls, func(i, j int) bool { return calls[i].At.Before(calls[j].At) })
		e, minute, alert := New(), 0, 99
		for _, c := range calls {
			for ; minute < 60 && c.At.After(start.Add(time.Duration(minute)*time.Minute)); minute++ {
				if res := e.Results(start.Add(time.Duration(minute) * time.Minute)); alert == 99 && len(res) > 0 && res[0].Level.rank() > 1 {
					alert = minute
				}
			}
			e.Add(c)
		}
		if alert < x.from || alert > x.to {
			t.Errorf("%s: first alert in minute %d, want %d to %d", x.name, alert, x.from, x.to)
		}
	}
	// The same calls get their level when they are old enough.
	for i, want := range map[int]Level{1: LevelAct, 2: LevelReview} {
		e := New()
		for n := range 2000 {
			c := ps[i].next(r, n)
			c.Customer, c.At, c.Start = "x", start.Add(time.Minute), start
			e.Add(c)
		}
		for _, wait := range []time.Duration{settled[want] - time.Second, settled[want]} {
			got := e.Results(start.Add(wait))[0].Level
			if (got == want) != (wait == settled[want]) || got != want && got != LevelWatch {
				t.Errorf("%s after %s: %s", ps[i].name, wait, got)
			}
		}
	}
}

// A posted call with no ended_at ended just now, so its talk comes off too.
func TestACallWithNoTimeStartedBeforeItsTalk(t *testing.T) {
	e := New()
	e.Add(Call{Customer: "x", From: e164(2125550100), To: e164(4155550123), Answered: true, Seconds: 600})
	for _, s := range e.party("x", "", time.Now()).slot {
		if s != nil && time.Since(time.Unix(s.all.starts, 0)).Round(time.Minute) != 10*time.Minute {
			t.Errorf("started at %v", time.Unix(s.all.starts, 0))
		}
	}
}

// Billed seconds are often rounded up, and then many calls have one length.
// That is no recording. A recording is still one where the bill can show it.
func TestRoundedBillsAreNotARecording(t *testing.T) {
	for _, plan := range []struct{ first, step, tape int }{
		{1, 1, 28}, {6, 6, 28}, {10, 10, 28}, {15, 15, 28},
		{30, 30, 28}, {60, 60, 28}, {30, 6, 28}, {60, 6, 28}, // all of it is in the first bill
		{30, 6, 35}, {30, 1, 35}, {60, 6, 75}, {60, 1, 75},
	} {
		up := func(s int) Call {
			return Call{Answered: true, Seconds: plan.first + (max(s-plan.first, 0)+plan.step-1)/plan.step*plan.step}
		}
		for _, median := range []float64{20, 40, 90} {
			r := rand.New(rand.NewPCG(uint64(plan.first+plan.step), uint64(median)))
			var people, tape Agg
			for range 3000 {
				people.add(up(talk(r, median, 1)), 1, 2, false, false)
				tape.add(up(recording(r, plan.tape, .3)), 1, 2, false, false)
			}
			if s, sec := people.sameLength(); s > .07 {
				t.Errorf("%d/%d: %.0f%% of the talks of %.0f seconds look like a recording of %d", plan.first, plan.step, s*100, median, sec)
			}
			if s, sec := tape.sameLength(); s < .25 || sec < plan.tape || sec > max(plan.first, plan.tape+plan.step) {
				t.Errorf("%d/%d: %.0f%% of the recordings of %d seconds are seen at %d", plan.first, plan.step, s*100, plan.tape, sec)
			}
		}
	}
	// The last length before two minutes and more, and a bot that is never off
	// by a second, alone and beside other calls. No call is shorter than the bot
	// but the ones that end at once, so 30 seconds is not the minimum of a bill.
	for _, seconds := range []int{30, 60, 126} {
		for name, other := range map[string][]int{"none": {}, "short and long": {2, 200}, "short and longer": {2, 3, seconds + 11, seconds + 35, 200}} {
			var a Agg
			for i := range 200 {
				a.add(Call{Answered: true, Seconds: seconds}, 1, 2, false, false)
				if len(other) > 0 && i < 60 {
					a.add(Call{Answered: true, Seconds: other[i%len(other)]}, 1, 2, false, false)
				}
			}
			if s, sec := a.sameLength(); s < .7 || sec < seconds-1 || sec > seconds+1 {
				t.Errorf("200 calls of %d seconds, others %s: %.0f%% at %d", seconds, name, s*100, sec)
			}
		}
	}
}

// Few people hang up on a voicemail drop. The calls that end before it are then
// the shortest bill, and the message is not.
func TestAMessageFewHangUpOnIsARecording(t *testing.T) {
	for _, plan := range [][2]int{{1, 1}, {6, 6}, {10, 10}, {30, 1}, {30, 6}} {
		for _, early := range []int{1, 3} {
			var a Agg
			for i := range 2000 {
				s := 35
				switch x := i % 100; {
				case x < early:
					s = 7 + i/100
				case x < 10:
					s = 36 + i%60
				}
				a.add(Call{Answered: true, Seconds: billed(s, plan[0], plan[1])}, 1, 2, false, false)
			}
			if s, sec := a.sameLength(); s < .8 || sec < 34 || sec > 40 {
				t.Errorf("%d/%d, %d%% hang up: %.0f%% at %d", plan[0], plan[1], early, s*100, sec)
			}
		}
	}
	// Nobody hangs up, and the whole seconds fall on both sides. No plan has a
	// minimum of 35 seconds, so it is seen beside long calls too.
	for _, long := range []int{0, 100} {
		var a Agg
		for i := range 400 + long {
			s := 35 + i%10/9
			if i >= 400 {
				s = 200
			}
			a.add(Call{Answered: true, Seconds: s}, 1, 2, false, false)
		}
		if s, sec := a.sameLength(); s < .75 || sec != 35 {
			t.Errorf("35 or 36 seconds and %d long calls: %.0f%% at %d", long, s*100, sec)
		}
	}
}

// Short calls and long talks are one pile below two minutes when the minimum is
// a minute or more.
func TestAMinimumBesideLongTalksIsNotARecording(t *testing.T) {
	for _, plan := range [][2]int{{60, 60}, {60, 6}, {60, 1}, {90, 60}, {120, 60}, {120, 6}, {120, 1}} {
		r := rand.New(rand.NewPCG(uint64(plan[0]), uint64(plan[1])))
		var a Agg
		for i := range 2000 {
			s := talk(r, 300, .4)
			if i%10 < 4 {
				s = 10 + r.IntN(36) // voicemail, or nobody has time
			}
			a.add(Call{Answered: true, Seconds: billed(s, plan[0], plan[1])}, 1, 2, false, false)
		}
		if s, sec := a.sameLength(); s > .05 {
			t.Errorf("%d/%d: %.0f%% at %d", plan[0], plan[1], s*100, sec)
		}
	}
	// No call is under two minutes, so there is no length to look at.
	var a Agg
	for range 200 {
		a.add(Call{Answered: true, Seconds: 200}, 1, 2, false, false)
	}
	if s, sec := a.sameLength(); s != 0 || sec != 0 {
		t.Errorf("long calls only: %.0f%% at %d", s*100, sec)
	}
}

// billed rounds a length up: at least first seconds, and then in steps.
func billed(s, first, step int) int { return first + (max(s-first, 0)+step-1)/step*step }

func TestShapeOfANumber(t *testing.T) {
	for n, want := range map[uint64]bool{
		8004115555: true, 8889115555: true, 8224115555: true, // toll free
		2124115555: false, 8014115555: false, 8114115555: false, 4115555555: false, 2125550100: true,
	} {
		if validNANP(n) != want {
			t.Errorf("%d: want %v", n, want)
		}
	}
}

func TestTopCallersAreFromTheLastHour(t *testing.T) {
	e, start := New(), time.Unix(1_797_900_000, 0)
	for i := range 5000 {
		e.Add(Call{Customer: "x", From: fmt.Sprintf("+1646555%04d", i%5), To: "+14155550123", At: start})
	}
	later := start.Add(3 * time.Hour)
	for i := range 900 {
		// Three slots, and more numbers than one slot keeps.
		c := Call{Customer: "x", From: "+12125550199", To: "+14155550123", At: later.Add(time.Duration(i) * 2 * time.Second), Answered: true, Seconds: 3}
		if i%3 == 0 {
			c.From = fmt.Sprintf("+1312555%04d", i)
		}
		e.Add(c)
	}
	got := e.Results(later.Add(30 * time.Minute))[0]
	// The other 300 numbers made one call each, so none of them is busy.
	if len(got.Callers) != 1 || got.Callers[0].Number != "+12125550199" || got.Callers[0].Calls != 600 || got.Callers[0].Short != 600 || got.Calls != 900 {
		t.Errorf("%d calls, %+v", got.Calls, got.Callers)
	}
}

// A copied call with no caller ID has no number to show.
func TestTopCallerWithNoNumberIsUnknown(t *testing.T) {
	e, start := New(), time.Unix(1_797_900_000, 0)
	for range 2 {
		e.Add(Call{Customer: "x", To: "+14155550123", At: start})
	}
	// A caller whose name is that word is no second entry.
	for range 2 {
		e.Add(Call{Customer: "x", From: "unknown", To: "4155550123", At: start})
	}
	if got := e.Results(start)[0].Callers; len(got) != 1 || got[0].Number != "unknown" || got[0].Calls != 4 {
		t.Errorf("%+v", got)
	}
}

func TestDistinctCount(t *testing.T) {
	for _, n := range []int{10, 1000, 50_000} {
		var h hll
		for i := range n {
			h.add(uint64(i) + 1e10)
		}
		if got := float64(h.count()); math.Abs(got-float64(n)) > .1*float64(n) {
			t.Errorf("%d distinct: got %.0f", n, got)
		}
	}
}

// Many numbers with as many calls each, and no room for all of them. The same
// file must give the same report.
func TestTopCallersAreTheSameEachTime(t *testing.T) {
	var first []Caller
	for i := range 20 {
		b := NewBatch()
		for n := range uint64(3 * topCallers) {
			b.Add(Call{Customer: "x", From: e164(2125550000 + n/2), To: e164(4155550123)})
		}
		got := b.Results()[0].Callers
		if i == 0 {
			first = got
		}
		if len(got) != 10 || !slices.Equal(got, first) {
			t.Fatalf("run %d: %+v, before %+v", i, got, first)
		}
	}
}

func BenchmarkAdd(b *testing.B) {
	r := rand.New(rand.NewPCG(1, 1))
	ps := profiles(r)
	calls := make([]Call, 1<<16)
	for i := range calls {
		calls[i] = ps[i%len(ps)].next(r, i)
		calls[i].Customer = fmt.Sprintf("customer-%d", i%500)
		calls[i].At = time.Now()
	}
	e := New()
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		e.Add(calls[i&(1<<16-1)])
	}
}
