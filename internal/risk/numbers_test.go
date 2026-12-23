package risk

import (
	"fmt"
	"math/rand/v2"
	"testing"
	"time"
)

var numbersHour = time.Unix(1_797_900_000, 0).Truncate(time.Hour)

// feed gives an engine an hour of calls and marks it once a minute.
func feed(t *testing.T, perMinute int, next func(i int) Call) *Engine {
	t.Helper()
	e := New()
	e.Numbers = &Numbers{}
	i := 0
	for m := range 60 {
		for range perMinute {
			c := next(i)
			c.At = numbersHour.Add(time.Duration(m)*time.Minute + time.Duration(i%60)*time.Second)
			e.Add(c)
			i++
		}
		e.Mark(e.Results(numbersHour.Add(time.Duration(m+1) * time.Minute)))
	}
	return e
}

func TestNumbersOfABadCustomerAreCounted(t *testing.T) {
	r := rand.New(rand.NewPCG(2, 2))
	ps := profiles(r)
	bad, good := ps[1], ps[7]
	fromBad := map[string]bool{}
	e := feed(t, 100, func(i int) Call {
		if i%2 == 0 {
			c := good.next(r, i)
			c.Customer = "good"
			return c
		}
		c := bad.next(r, i)
		c.Customer = "bad"
		fromBad[c.From] = true
		return c
	})
	got := e.Numbers.Hour(numbersHour)
	calls := 0
	for _, n := range got {
		if !fromBad[n.Number] {
			t.Fatalf("%s belongs to the good customer", n.Number)
		}
		if n.Called > n.Calls || n.Answered > n.Calls || n.First.Before(numbersHour) || n.Last.Before(n.First) {
			t.Fatalf("%+v", n)
		}
		calls += n.Calls
	}
	// 3,000 calls. The first ones come before the customer is at act.
	if calls < 2500 {
		t.Errorf("%d calls of the bad customer counted", calls)
	}
	if again := e.Numbers.Hour(numbersHour.Add(time.Hour)); len(again) != 0 {
		t.Errorf("%d numbers in the next hour", len(again))
	}
}

// A calling number is reported in E.164 or not at all. A national number
// without its country would name a stranger in another one, and a caller ID
// that equals the called number or stands beside it is not the customer's.
func TestOnlyAFullNumberOfTheCustomerIsCounted(t *testing.T) {
	uk, us := "+4420"+"79460123", "+1415"+"5550123"
	for _, c := range []struct{ from, to, want string }{
		{"+1646" + "2220100", us, "+1646" + "2220100"},
		{"646" + "2220100", us, "+1646" + "2220100"},
		{"1646" + "2220100", us, "+1646" + "2220100"},
		{uk, us, uk},
		{"00" + uk[1:], us, uk},
		{"020" + "79460123", us, ""},       // the UK, or Egypt
		{"0151" + "23456789", us, ""},      // a German mobile, or Texas
		{"612" + "345678", us, ""},         // Spain, or Australia
		{uk[1:], us, ""},                   // no plus and not North American
		{"+0" + uk[1:], us, ""},            // no country starts with 0
		{"+1646" + "222010", us, ""},       // a digit short
		{"+1046" + "2220100", us, ""},      // no such area code
		{"+44" + "20794601239999", us, ""}, // longer than a number can be
		{"anonymous", us, ""},
		{uk, uk, ""},                         // the called number
		{uk[:11] + "99", uk, ""},             // beside it
		{us, "999" + us[1:], ""},             // the called number behind a tech prefix
		{us[:8] + "9999", "7#" + us[2:], ""}, // beside it, behind another
		{uk, "0" + uk[3:], ""},               // the called number as a national one
	} {
		var n Numbers
		n.add(Call{From: c.from, To: c.to, At: numbersHour}, digits(c.to))
		got := ""
		if x := n.Hour(numbersHour); len(x) > 0 {
			got = x[0].Number
		}
		if got != c.want {
			t.Errorf("from %q to %q: got %q, want %q", c.from, c.to, got, c.want)
		}
	}
}

// One origid of a carrier is bad enough to pull the whole carrier down. The
// numbers of another one stay here once it has the calls for its own score.
func TestNumbersOfAGoodOrigidAreNotCounted(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 3))
	ps := profiles(r)
	fromBad := map[string]bool{}
	e := feed(t, 200, func(i int) Call {
		c := ps[8].next(r, i)
		c.Customer, c.Origin = "carrier", "good"
		if i%10 < 8 {
			c = ps[1].next(r, i)
			c.Customer, c.Origin = "carrier", "bad"
			fromBad[c.From] = true
		}
		return c
	})
	for _, x := range e.Results(numbersHour.Add(time.Hour)) {
		if bad := x.Level == LevelAct || x.Level == LevelReview; bad != (x.Origin != "good") {
			t.Fatalf("%q is at %s, so this shows nothing", x.Origin, x.Level)
		}
	}
	bad, good := 0, 0
	for _, n := range e.Numbers.Hour(numbersHour) {
		if fromBad[n.Number] {
			bad += n.Calls
		} else {
			good += n.Calls
		}
	}
	// Of 9,600 and 2,400 calls.
	if bad < 8000 || good > MinCalls {
		t.Errorf("%d calls of the bad origid and %d of the good one", bad, good)
	}
	// A new origid for every call hides nothing.
	e = feed(t, 100, func(i int) Call {
		c := ps[1].next(r, i)
		c.Customer, c.Origin = "carrier", fmt.Sprint(i)
		return c
	})
	if n := len(e.Numbers.Hour(numbersHour)); n < 1000 {
		t.Errorf("%d numbers behind origids of one call", n)
	}
}

// A deny rule and the spam list must not get other numbers of the customer
// reported, or one operator lists a rival and the list feeds itself.
func TestListedNumbersDoNotBlameTheOthers(t *testing.T) {
	r := rand.New(rand.NewPCG(8, 5))
	ps := profiles(r)
	listed := func(from string) bool { return mix(digits(from))%3 == 0 }
	count := func(p profile) (int, Level) {
		e := feed(t, 100, func(i int) Call {
			c := p.next(r, i)
			c.Customer, c.Listed = "x", listed(c.From)
			return c
		})
		got := e.Numbers.Hour(numbersHour)
		for _, n := range got {
			if listed(n.Number) {
				t.Errorf("%s is listed already", n.Number)
			}
		}
		return len(got), e.Results(numbersHour.Add(time.Hour))[0].Level
	}
	// The same call center with one company as its customer, a block of numbers.
	block := profile{next: func(r *rand.Rand, i int) Call {
		c := ps[3].next(r, i)
		c.To = e164(4155550000 + uint64(r.IntN(1000)))
		return c
	}}
	if n, l := count(block); n != 0 || l != LevelReview {
		t.Errorf("calls into a block: %d numbers, %s", n, l)
	}
	if n, l := count(ps[3]); n != 0 || l != LevelReview {
		t.Errorf("sales call center: %d numbers, %s", n, l)
	}
	if n, l := count(ps[1]); n < 500 || l != LevelAct {
		t.Errorf("rented numbers: %d numbers, %s", n, l)
	}
}

// Clinics that call their own town look like neighbor spoofing in a quiet
// hour. The rest of their calls does not, so no number goes out.
func TestNumbersOfAGoodCustomerAreNotCounted(t *testing.T) {
	for _, perMinute := range []int{5, 20, 100} {
		sent := map[string]int{}
		for n := range 20 {
			r := rand.New(rand.NewPCG(uint64(n), 77))
			for _, p := range profiles(r) {
				if p.bad {
					continue
				}
				e := feed(t, perMinute, func(i int) Call { c := p.next(r, i); c.Customer = "x"; return c })
				if len(e.Numbers.Hour(numbersHour)) > 0 {
					sent[p.name]++
				}
			}
		}
		if len(sent) > 0 {
			t.Errorf("%d calls a minute, of 20 each: %v", perMinute, sent)
		}
	}
}

// A caller ID beside the called number belongs to a stranger, and a listed
// number is known. Neither is reported, however bad the customer is.
func TestStrangersAndListedNumbersAreNotCounted(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 2))
	ps := profiles(r)
	for name, next := range map[string]func(i int) Call{
		"neighbor": func(i int) Call { return ps[0].next(r, i) },
		"listed":   func(i int) Call { c := ps[1].next(r, i); c.Listed = true; return c },
		"text":     func(i int) Call { c := ps[1].next(r, i); c.From = "anonymous"; return c },
		"impossible": func(i int) Call {
			c := ps[1].next(r, i)
			c.From = "+1" + "0" + c.From[3:]
			return c
		},
	} {
		e := feed(t, 50, func(i int) Call { c := next(i); c.Customer = "x"; return c })
		if l := e.Results(numbersHour.Add(time.Hour))[0].Level; l != LevelAct && l != LevelReview {
			t.Errorf("%s: the customer is at %s, so this shows nothing", name, l)
		}
		if got := e.Numbers.Hour(numbersHour); len(got) != 0 {
			t.Errorf("%s: %d numbers counted, first %+v", name, len(got), got[0])
		}
	}
}

// Bad calls in a range walk are a part of a good customer. Only the numbers
// of that part are reported.
func TestOnlyTheBadPartIsCounted(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 2))
	ps := profiles(r)
	walkers, walk := map[string]bool{}, 0
	e := feed(t, 200, func(i int) Call {
		c := ps[7].next(r, i)
		if i%5 == 0 {
			walk++
			c = ps[2].next(r, walk)
			walkers[c.From] = true
		}
		c.Customer = "x"
		return c
	})
	got := e.Numbers.Hour(numbersHour)
	if len(got) < len(walkers) {
		t.Fatalf("%d numbers, want the %d that walk", len(got), len(walkers))
	}
	good := 0
	for _, n := range got {
		if !walkers[n.Number] {
			good += n.Calls
		}
	}
	if good > 12 {
		t.Errorf("%d calls of the good part counted", good)
	}
}

func TestAReviewMustLastBeforeItCounts(t *testing.T) {
	e := New()
	e.Numbers = &Numbers{}
	c := Call{Customer: "x", From: "+1646" + "2220100", To: "+1415" + "2220123", At: numbersHour}
	review := []Result{{Customer: "x", Score: Score{Level: LevelReview}, rest: LevelReview}}
	watch := []Result{{Customer: "x", Score: Score{Level: LevelWatch}, rest: LevelAct}}
	e.Add(c)
	e.Mark(watch) // the operator sees no alert, so nothing goes out
	e.Add(c)
	for range steadyMarks - 1 {
		e.Mark(review)
	}
	e.Add(c)
	e.Mark(nil) // it went away
	e.Mark(review)
	e.Add(c)
	if got := e.Numbers.Hour(numbersHour); len(got) != 0 {
		t.Fatalf("counted too early: %+v", got)
	}
	for range steadyMarks {
		e.Mark(review)
	}
	e.Add(c)
	if got := e.Numbers.Hour(numbersHour); len(got) != 1 || got[0].Calls != 1 {
		t.Fatalf("%+v", got)
	}
}

func TestNumbersStayInBounds(t *testing.T) {
	n := &Numbers{}
	from := func(i int) Call { return Call{From: fmt.Sprintf("+44207%07d", i), At: numbersHour} }
	for i := range maxNumbers + 500 {
		n.add(from(i), 1)
	}
	if got := len(n.Hour(numbersHour)); got != maxNumbers {
		t.Errorf("%d numbers in one hour", got)
	}
	later := from(0)
	later.At = numbersHour.Add(keepHours * time.Hour)
	n.add(later, 1)
	if len(n.hour) != 1 {
		t.Errorf("%d hours kept", len(n.hour))
	}
	for _, want := range []int{1, 24, 100, 800} {
		var x Numbers
		for i := range want {
			x.add(from(0), uint64(13_000_000_000+i*7919))
		}
		if got := x.Hour(numbersHour)[0].Called; got < want*85/100 || got > want*115/100 {
			t.Errorf("%d different numbers called: got %d", want, got)
		}
	}
}
