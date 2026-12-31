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

// counted is every number with a count in that hour, also the ones that Hour
// keeps here because their own calls are good.
func counted(n *Numbers, at time.Time) (out []NumberCount) {
	for number, t := range n.hour[at.Unix()/3600] {
		out = append(out, NumberCount{
			Number: fmt.Sprintf("+%d", number), Calls: t.calls, Answered: t.answered, TalkSeconds: t.talk, Called: t.called(),
			First: time.Unix(t.first, 0), Last: time.Unix(t.last, 0),
		})
	}
	return out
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
	got := counted(e.Numbers, numbersHour)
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
	if again := counted(e.Numbers, numbersHour.Add(time.Hour)); len(again) != 0 {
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
		{"+1 (646) " + "222-0100", us, "+1646" + "2220100"},
		{"+ 1646" + "2220100", us, "+1646" + "2220100"},
		{uk, us, uk},
		{"00" + uk[1:], us, uk},
		{"0049" + "301234", us, "+49" + "301234"}, // eight digits, ten with the 00
		{"(00) 49 " + "301234", us, "+49" + "301234"},
		{"646" + "2220100", us, ""},        // New York, or Mexico
		{"1646" + "2220100", us, ""},       // New York, or a mobile in China
		{"020" + "79460123", us, ""},       // the UK, or Egypt
		{"0151" + "23456789", us, ""},      // a German mobile, or Texas
		{"612" + "345678", us, ""},         // Spain, or Australia
		{uk[1:], us, ""},                   // no plus
		{"+0" + uk[1:], us, ""},            // no country starts with 0
		{"0044" + "1234", us, ""},          // shorter than a number can be
		{"+1646" + "222010", us, ""},       // a digit short
		{"+ 1646" + "22201001", us, ""},    // a digit too many
		{"+1046" + "2220100", us, ""},      // no such area code
		{"+44" + "20794601239999", us, ""}, // longer than a number can be
		{"anonymous", us, ""},
		{"", us, ""},
		{uk, uk, ""},                         // the called number
		{uk[:11] + "99", uk, ""},             // beside it
		{us, "999" + us[1:], ""},             // the called number behind a tech prefix
		{us[:8] + "9999", "7#" + us[2:], ""}, // beside it, behind another
		{uk, "0" + uk[3:], ""},               // the called number as a national one
		{us, us[5:], ""},                     // the called number without its area code
		{us[:8] + "9999", us[5:], ""},        // beside it
		{us, us[8:], ""},                     // the called number as an extension
		{us, "alice", ""},                    // nobody can tell
		{uk, us[5:], uk},
		{uk, "611", uk},
	} {
		var n Numbers
		n.add(Call{From: c.from, To: c.to, At: numbersHour})
		got := ""
		if x := counted(&n, numbersHour); len(x) > 0 {
			got = x[0].Number
		}
		// The spam list and the deny rules must look for the number that goes out.
		if got != "" && E164(c.from) != got {
			t.Errorf("%q goes out as %q, and the lists read %q", c.from, got, E164(c.from))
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
	for _, n := range counted(e.Numbers, numbersHour) {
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
	// A new origid for every call hides nothing. 1,200 calls from 3,000 numbers.
	e = feed(t, 20, func(i int) Call {
		c := ps[1].next(r, i)
		c.Customer, c.Origin = "carrier", fmt.Sprint(i)
		return c
	})
	if n := len(counted(e.Numbers, numbersHour)); n < 600 {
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
		got := counted(e.Numbers, numbersHour)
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
				if len(counted(e.Numbers, numbersHour)) > 0 {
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
		if got := counted(e.Numbers, numbersHour); len(got) != 0 {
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
	got := counted(e.Numbers, numbersHour)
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
	e, minute := New(), 0
	e.Numbers = &Numbers{}
	call := func() {
		e.Add(Call{Customer: "x", From: "+1646" + "2220100", To: "+1415" + "2220123", At: numbersHour.Add(time.Duration(minute) * time.Minute)})
		minute++
	}
	review := []Result{{Customer: "x", Score: Score{Level: LevelReview}, rest: LevelReview}}
	watch := []Result{{Customer: "x", Score: Score{Level: LevelWatch}, rest: LevelAct}}
	call()
	e.Mark(watch) // the operator sees no alert, so nothing goes out
	for range 2 {
		for range steadyMinutes - 1 {
			call()
			e.Mark(review)
		}
		for range 2 * steadyMinutes {
			// A call of a listed number says nothing new about the others.
			e.Add(Call{Customer: "x", From: "+1646" + "2220177", To: "+1312" + "2220123", Listed: true, At: numbersHour.Add(time.Duration(minute) * time.Minute)})
			minute++
			e.Mark(review)
		}
		call()
		e.Mark(nil) // it went away
	}
	if got := counted(e.Numbers, numbersHour); len(got) != 0 {
		t.Fatalf("counted too early: %+v", got)
	}
	// A switch that posts five minutes of calls at once, the newest first.
	first := minute
	for i := range steadyMinutes {
		minute = first + steadyMinutes - 1 - i
		call()
	}
	minute = first + steadyMinutes
	e.Mark(review)
	call()
	if got := counted(e.Numbers, numbersHour); len(got) != 1 || got[0].Calls != 1 {
		t.Fatalf("%+v", got)
	}
}

// A trunk of a carrier that is mostly robocalls, or a customer that sells to
// others, brings calls of good numbers too. Only the numbers whose own calls
// are bad go out.
func TestAGoodNumberOfABadCustomerStaysHere(t *testing.T) {
	r := rand.New(rand.NewPCG(6, 1))
	robots, lines, dids := pool(r, 5), pool(r, 40), pool(r, 2000)
	bad := map[string]bool{}
	for _, n := range robots {
		bad[e164(n)] = true
	}
	e := feed(t, 600, func(i int) Call {
		c := Call{Customer: "trunk", From: e164(pickNANP(r)), To: e164(dids[r.IntN(len(dids))])}
		switch {
		case i%10 == 0:
			c.From = e164(lines[r.IntN(len(lines))]) // busy lines, 90 calls each
			fallthrough
		case i%10 == 1: // people who call once
			outcome(r, &c, .7, .01, 0, func() int { return talk(r, 90, 1.1) })
		default: // robocalls, a few of them from the same five numbers
			if i%10 == 2 {
				c.From = e164(robots[r.IntN(len(robots))])
			}
			outcome(r, &c, .3, .1, .02, func() int { return recording(r, 28, .55) })
		}
		return c
	})
	if l := e.Results(numbersHour.Add(time.Hour))[0].Level; l != LevelReview && l != LevelAct {
		t.Fatalf("the trunk is at %s, so this shows nothing", l)
	}
	if n := len(counted(e.Numbers, numbersHour)); n < 1000 {
		t.Fatalf("%d numbers counted, so this shows nothing", n)
	}
	got := e.Numbers.Hour(numbersHour)
	for _, n := range got {
		if !bad[n.Number] {
			t.Errorf("%+v", n)
		}
	}
	if len(got) != len(robots) {
		t.Errorf("%d numbers go out, want the %d that robocall", len(got), len(robots))
	}
}

// One bad hour does not send a number with good calls before it. A number that
// went out goes out in its later hours too, or CallerAPI would only ever see the
// bad ones.
func TestTheHoursOfANumberSpeakForIt(t *testing.T) {
	for _, x := range []struct {
		name  string
		hours []int // calls answered of 100
		want  []bool
	}{
		{"bad", []int{12, 12}, []bool{true, true}},
		{"half answered", []int{50}, []bool{true}},
		{"more than half answered", []int{51}, []bool{false}},
		{"good with one bad hour", []int{60, 60, 60, 60, 12, 60}, []bool{false, false, false, false, false, false}},
		{"bad in all hours together", []int{60, 12, 60}, []bool{false, true, true}},
		{"good after a bad hour", []int{12, 95, 95}, []bool{true, true, true}},
		{"six hours together", []int{100, 45, 45, 45, 45, 45, 45}, []bool{false, false, false, false, false, false, true}},
	} {
		n := &Numbers{}
		for h, answered := range x.hours {
			at := numbersHour.Add(time.Duration(h) * time.Hour)
			for i := range 100 {
				n.add(Call{From: "+1646" + "2220100", To: e164(4152220000 + uint64(i)*7919), At: at, Answered: i < answered, Seconds: 20})
			}
			// The post goes out in the next hour, which has calls by then.
			n.add(Call{From: "+1646" + "2220199", To: "+1312" + "2220123", At: at.Add(time.Hour)})
			for range 2 { // a post that failed asks again
				if got := len(n.Hour(at)) == 1; got != x.want[h] {
					t.Errorf("%s: hour %d goes out: %v", x.name, h, got)
				}
			}
		}
	}
	// A post that failed is judged by the same hours as at first, for six hours.
	// Then the first of them are gone, and nobody can tell.
	n := &Numbers{}
	for h, answered := range []int{100, 45, 45, 45, 45, 45} {
		for i := range 100 {
			n.add(Call{From: "+1646" + "2220100", To: e164(4152220000 + uint64(i)*7919), At: numbersHour.Add(time.Duration(h) * time.Hour), Answered: i < answered, Seconds: 20})
		}
	}
	bad := "+1646" + "2220111"
	for i := range 100 {
		n.add(Call{From: bad, To: e164(4152220000 + uint64(i)*7919), At: numbersHour.Add(5 * time.Hour)})
	}
	for wait := range 3 * keepHours {
		n.add(Call{From: "+1646" + "2220199", To: "+1312" + "2220123", At: numbersHour.Add(time.Duration(5+wait) * time.Hour)})
		got := n.Hour(numbersHour.Add(5 * time.Hour))
		if wait <= keepHours && (len(got) != 1 || got[0].Number != bad) || wait > keepHours && len(got) != 0 {
			t.Fatalf("goes out after %d hours: %+v", wait, got)
		}
	}
	for _, x := range []struct {
		what          string
		called, talks int
	}{{"few numbers", 20, 20}, {"long talks", 100, 31}} {
		n := &Numbers{}
		for i := range 100 {
			n.add(Call{From: "+1646" + "2220100", To: e164(4152220000 + uint64(i%x.called)*7919), At: numbersHour, Answered: i < 40, Seconds: x.talks})
		}
		if got := n.Hour(numbersHour); len(got) != 0 {
			t.Errorf("%s: %+v", x.what, got)
		}
	}
}

// A call to a number of the operator's own customer came from a carrier.
func TestACallerThatACarrierBroughtIsNotCounted(t *testing.T) {
	did := "+1415" + "2220123"
	n := &Numbers{Inbound: func(from, to string) bool { return to == did }}
	n.add(Call{From: "+1646" + "2220100", To: did, At: numbersHour})
	n.add(Call{From: "+1646" + "2220101", To: "+1312" + "2220123", At: numbersHour})
	if got := counted(n, numbersHour); len(got) != 1 || got[0].Number != "+1646"+"2220101" {
		t.Errorf("%+v", got)
	}
}

func TestNumbersStayInBounds(t *testing.T) {
	n := &Numbers{}
	from := func(i int) Call {
		return Call{From: fmt.Sprintf("+44207%07d", i), To: "+1312" + "2220123", At: numbersHour}
	}
	for i := range maxNumbers + 500 {
		n.add(from(i))
	}
	if got := len(counted(n, numbersHour)); got != maxNumbers {
		t.Errorf("%d numbers in one hour", got)
	}
	later := from(0)
	later.At = numbersHour.Add(2 * keepHours * time.Hour)
	n.add(later)
	if len(n.hour) != 1 {
		t.Errorf("%d hours kept", len(n.hour))
	}
	for _, prefix := range []string{"+1", "", "7#", "*81*"} {
		for _, want := range []int{1, 24, 100, 800} {
			var x Numbers
			for i := range want {
				c := from(0)
				c.To = fmt.Sprintf("%s%d", prefix, 3_122_220_000+i*7919)
				x.add(c)
			}
			if got := counted(&x, numbersHour)[0].Called; got < want*85/100 || got > want*115/100 {
				t.Errorf("%d different numbers called behind %q: got %d", want, prefix, got)
			}
		}
	}
}
