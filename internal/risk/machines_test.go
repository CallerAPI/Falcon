package risk

import (
	"math/rand/v2"
	"slices"
	"testing"
	"time"
)

// Card terminals, alarm panels and lifts call the same few numbers all day, for
// a few seconds, and everyone answers. The traffic here is made up, as in
// sim_test.go.

var dayStart = time.Date(2026, 12, 1, 13, 0, 0, 0, time.UTC)

type day struct {
	r     *rand.Rand
	hours float64
	calls []Call
}

func (d *day) add(from, to uint64, at time.Duration, answered bool, seconds int) *Call {
	start := dayStart.Add(at)
	d.calls = append(d.calls, Call{Customer: "x", From: e164(from), To: e164(to), Start: start, Answered: answered, Seconds: seconds})
	return &d.calls[len(d.calls)-1]
}

func (d *day) any() time.Duration { return time.Duration(d.r.Float64() * d.hours * float64(time.Hour)) }

// people is a clean phone company with 2,000 numbers. local is the share of
// the calls that stay in its exchange.
func (d *day) people(calls int, exchange uint64, local float64) {
	own := pool(d.r, 2000)
	for i := range own {
		if exchange > 0 {
			own[i] = exchange*10_000 + uint64(d.r.IntN(10_000))
		}
	}
	for range calls {
		to := pickNANP(d.r)
		if d.r.Float64() < local {
			to = exchange*10_000 + uint64(d.r.IntN(10_000))
		}
		d.person(own[d.r.IntN(len(own))], to)
	}
}

func (d *day) person(from, to uint64) {
	if d.r.IntN(10) < 6 {
		d.add(from, to, d.any(), true, 10+d.r.IntN(200))
	} else {
		d.add(from, to, d.any(), false, 0)
	}
}

// terminals are 300 machines with eight calls a day of 4 to 12 seconds.
func (d *day) terminals(exchange uint64, gateways []uint64) {
	for i, from := range pool(d.r, 300) {
		if exchange > 0 {
			from = exchange*10_000 + uint64(i)
		}
		for range 8 {
			d.add(from, gateways[d.r.IntN(len(gateways))], d.any(), true, 4+d.r.IntN(9))
		}
	}
}

// campaign calls every number in turn, over the given hours.
func (d *day) campaign(numbers []uint64, times int, from func(to uint64) uint64, first, hours int) {
	n := len(numbers) * times
	for i := range n {
		to := numbers[i%len(numbers)]
		at := time.Duration(first)*time.Hour + time.Duration(i)*time.Duration(hours)*time.Hour/time.Duration(n)
		outcome(d.r, d.add(from(to), to, at, false, 0), .3, .2, .04, func() int { return recording(d.r, 28, .55) })
	}
}

func inARow(first uint64, n int) []uint64 {
	row := make([]uint64, n)
	for i := range row {
		row[i] = first + uint64(i)
	}
	return row
}

var orders = []string{"by start", "by end", "newest first"}

// file scores the day as a file with its records in one of the orders.
func (d *day) file(order string) Score {
	slices.SortStableFunc(d.calls, func(a, b Call) int {
		if order == "by end" {
			a.Start = a.Start.Add(time.Duration(a.Seconds) * time.Second)
			b.Start = b.Start.Add(time.Duration(b.Seconds) * time.Second)
		}
		return a.Start.Compare(b.Start)
	})
	if order == "newest first" {
		slices.Reverse(d.calls)
	}
	b := NewBatch()
	for _, c := range d.calls {
		c.At = c.Start
		b.Add(c)
	}
	return b.Results()[0].Score
}

// live plays the day as it happens. It returns the minutes at review or act
// and the calling numbers that telemetry counts.
func (d *day) live() (minutes int, told map[string]bool) {
	for i, c := range d.calls {
		d.calls[i].At = c.Start.Add(time.Duration(4+d.r.IntN(16)+c.Seconds) * time.Second)
	}
	slices.SortStableFunc(d.calls, func(a, b Call) int { return a.At.Compare(b.At) })
	e, tick := New(), dayStart
	e.Numbers = &Numbers{}
	told = map[string]bool{}
	for _, c := range d.calls {
		for ; c.At.After(tick); tick = tick.Add(time.Minute) {
			res := e.Results(tick)
			e.Mark(res)
			if len(res) > 0 && res[0].Level.rank() > 1 {
				minutes++
			}
			for _, n := range counted(e.Numbers, tick) {
				told[n.Number] = true
			}
		}
		e.Add(c)
	}
	return minutes, told
}

func TestMachinesThatCallAFewNumbersAreNotADialer(t *testing.T) {
	const exchange = 212555
	for _, x := range []struct {
		name     string
		exchange uint64
		local    float64
		gateways []uint64
		days     uint64
	}{
		{"gateways far apart", 0, 0, []uint64{8005550100, 8665550900}, 8},
		{"gateways in a row", 0, 0, inARow(8005550100, 2), 8},
		{"gateways in the exchange of the terminals", exchange, 0, []uint64{exchange*10_000 + 9000, exchange*10_000 + 9500}, 8},
		{"gateways in the exchange, 256 apart", exchange, 0, []uint64{exchange*10_000 + 9000, exchange*10_000 + 9256}, 2},
		{"40 lines in a row", 0, 0, inARow(8005550100, 40), 2},
		{"40 lines in a row, 5% local calls", exchange, .05, inARow(8005550100, 40), 2},
		{"gateways in the exchange, 10% local calls", exchange, .1, []uint64{exchange*10_000 + 9000, exchange*10_000 + 9500}, 2},
	} {
		for seed := range x.days {
			people := 10_000 + 20_000*int(seed%2)
			d := &day{r: rand.New(rand.NewPCG(seed, 12)), hours: 10}
			d.people(people, x.exchange, x.local)
			d.terminals(x.exchange, x.gateways)
			for _, order := range orders {
				if s := d.file(order); s.Level != LevelOK {
					t.Errorf("%s, %d calls of people, day %d %s: %+v", x.name, people, seed, order, s)
				}
			}
			if seed > 1 {
				continue // the race detector makes this slow
			}
			if minutes, told := d.live(); minutes > 0 || len(told) > 0 {
				t.Errorf("%s, %d calls of people, day %d live: %d minutes at review or act, %d numbers told", x.name, people, seed, minutes, len(told))
			}
		}
	}
}

// The machines must not hide a campaign that calls the way they do, and their
// numbers must not be reported with it.
func TestACampaignBesideMachinesIsStillSeen(t *testing.T) {
	const exchange = 212555
	r := rand.New(rand.NewPCG(1, 12))
	rented, block := pool(r, 3000), pickNANP(r)/10_000*10_000
	neighbor := func(to uint64) uint64 { return to/10_000*10_000 + uint64(r.IntN(10_000)) }
	rotate := func(uint64) uint64 { return rented[r.IntN(len(rented))] }
	for _, x := range []struct {
		name         string
		numbers      []uint64
		times, hours int
		from         func(uint64) uint64
		minutes      int // at review or act, live
	}{
		{"neighbour caller IDs, 300 people", pool(r, 300), 1, 1, neighbor, 20},
		{"neighbour caller IDs, 60 people five times", pool(r, 60), 5, 1, neighbor, 10},
		{"a walk over 300 numbers", inARow(block, 300), 1, 1, rotate, 15},
		{"a walk over 100 numbers, ten times", inARow(block, 100), 10, 1, rotate, 40},
		{"a walk over 80 numbers, four times an hour, all day", inARow(block, 80), 32, 8, rotate, 300},
	} {
		for _, gateways := range [][]uint64{inARow(8005550100, 2), {exchange*10_000 + 9000, exchange*10_000 + 9500}} {
			d := &day{r: r, hours: 10}
			d.people(30_000, exchange, 0)
			d.terminals(exchange, gateways)
			d.campaign(x.numbers, x.times, x.from, 1, x.hours)
			for _, order := range orders {
				if s := d.file(order); s.Level.rank() < 2 {
					t.Errorf("%s, gateways %d, %s: %+v", x.name, gateways, order, s)
				}
			}
			minutes, told := d.live()
			if minutes < x.minutes {
				t.Errorf("%s, gateways %d: %d minutes at review or act, want %d", x.name, gateways, minutes, x.minutes)
			}
			wrong := 0
			for i := range uint64(300) {
				if told[e164(exchange*10_000+i)] {
					wrong++
				}
			}
			// Four calls an hour to each of two gateways do not repeat.
			if wrong > 8*(x.hours+1) {
				t.Errorf("%s, gateways %d: the numbers of %d terminals are reported", x.name, gateways, wrong)
			}
		}
	}
}

// People call a block of numbers all day, and in the last hour a dialer walks
// it. The calls of the day must not make the walk look like repeats.
func TestNormalCallsDoNotHideALaterWalk(t *testing.T) {
	for _, x := range []struct{ numbers, times int }{{300, 1}, {100, 10}} {
		d := &day{r: rand.New(rand.NewPCG(uint64(x.times), 12)), hours: 10}
		d.people(20_000, 0, 0)
		block, rented := inARow(pickNANP(d.r)/10_000*10_000, x.numbers), pool(d.r, 3000)
		d.hours = 9
		for range x.numbers * 10 {
			d.person(pickNANP(d.r), block[d.r.IntN(x.numbers)])
		}
		d.campaign(block, x.times, func(uint64) uint64 { return rented[d.r.IntN(len(rented))] }, 9, 1)
		for _, order := range orders {
			if s := d.file(order); s.Level.rank() < 2 {
				t.Errorf("%d numbers, %d times, %s: %+v", x.numbers, x.times, order, s)
			}
		}
	}
}

// Calls count when they end, so the first calls to each number of a busy block
// are the short ones. They must not speak for all calls to the block.
func TestTheFirstCallsToABusyBlockDoNotAlert(t *testing.T) {
	for seed := range uint64(4) {
		d := &day{r: rand.New(rand.NewPCG(seed, 12)), hours: 1.5}
		block := pickNANP(d.r) / 10_000 * 10_000
		for range 13_500 {
			c := d.add(pickNANP(d.r), block+uint64(d.r.IntN(100)), d.any(), false, 0)
			outcome(d.r, c, .55, 0, 0, func() int {
				if d.r.Float64() < .3 {
					return 1 + d.r.IntN(ShortSeconds)
				}
				return talk(d.r, 120, 1.1)
			})
		}
		if minutes, _ := d.live(); minutes > 0 {
			t.Errorf("seed %d: %d minutes at review or act", seed, minutes)
		}
	}
}

// A local phone company calls 40 busy lines of its own exchange. The first four
// calls to each line are short, and the many after them are conversations.
func TestTheFirstCallsToBusyLocalLinesDoNotSpeakForAllCalls(t *testing.T) {
	var p period
	for i := range uint64(600) {
		c := Call{From: e164(2125550000 + i*7), To: e164(2125559000 + i%40*5), Answered: true, Seconds: 45 + int(i*13%200)}
		repeat := i >= 40*seldom
		if !repeat {
			c.Seconds = 3
		}
		p.add(c, digits(c.From), digits(c.To), true, false, false, [2]bool{!repeat, false})
	}
	if s := p.rate(time.Time{}); s.Level != LevelOK {
		t.Errorf("%+v", s)
	}
}

// The report says that calls are left out only when the score is without them.
func TestTheReportSaysWhichCallsAreLeftOut(t *testing.T) {
	const all = "Judged on the 600 of 6600 calls that go to a number next to one just called"
	const few = "Judged on the 300 of 6600 calls that go to a number next to one just called, without the fifth and later calls to one number"
	for repeatsAreWorse, want := range map[bool]string{false: all, true: few} {
		var p period
		for i := range uint64(6600) {
			part, repeat := i < 600, i < 300
			c := Call{From: e164(2125550100 + i), To: e164(4155550000 + i), Blocked: part && (repeat || !repeatsAreWorse)}
			p.add(c, digits(c.From), digits(c.To), false, part, part, [2]bool{false, part && !repeat})
		}
		if s := p.rate(time.Time{}); s.Lead(6600) != want {
			t.Errorf("repeats are worse %v: %s", repeatsAreWorse, s.Lead(6600))
		}
	}
}

func TestRepeats(t *testing.T) {
	const start = 1_797_900_000
	var o often
	call := func(to uint64, at int32, want bool) {
		t.Helper()
		if got := o.repeats(to, start+at); got != want {
			t.Errorf("call to %d at %d: %v", to, at, got)
		}
	}
	for _, at := range []int32{0, 600, 1200, 1800} {
		call(7, at, false)
	}
	call(7, 2400, true) // the fifth call in an hour
	call(7, 1700, true) // it ended earlier and came in later
	call(7, 3599, true)
	call(7, 3600, false) // the first one is an hour old
	call(7, 3700, true)

	// Many other numbers. The one that repeats keeps its place, the one with
	// three calls does not.
	for range seldom - 1 {
		call(8, 3700, false)
	}
	for to := range uint64(oftenSize) {
		call(1000+to, 3700, false)
	}
	call(7, 3700, true)
	call(8, 3700, false)
	call(8, 3700, false)

	// An hour later 7 makes room too.
	for to := range uint64(oftenSize) {
		call(1000+to, 7300, false)
	}
	if len(o) != oftenSize || slices.ContainsFunc(o, func(l line) bool { return l.to == 7 }) {
		t.Errorf("%d numbers, the first %+v", len(o), o[0])
	}

	// All of them repeat, so there is no room for one more.
	for range seldom {
		for to := range uint64(oftenSize) {
			o.repeats(1000+to, start+7300)
		}
	}
	for range seldom + 1 {
		call(9, 7300, false)
	}
	call(1000, 7300, true)
}

// The local calls of people have a table of their own.
func TestLocalCallsLeaveTheLinesInARowAlone(t *testing.T) {
	var r repeats
	for i := range uint64(3 * seldom) {
		for to := range uint64(oftenSize) {
			r.few(true, false, i*oftenSize+to, 1)
		}
		if few := r.few(true, true, 8005550100, 1); few != [2]bool{true, i < seldom} {
			t.Errorf("call %d: %v", i, few)
		}
	}
}
