package risk

import (
	"fmt"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Calls come in from many goroutines while others score, mark, sweep, and send
// the numbers. With -race this names a lock that is missing. The counts show one
// that is let go too early, which -race does not see.
func TestTheEngineTakesCallsWhileItIsRead(t *testing.T) {
	const workers, each = 4, 750 // calls of each profile, from each worker
	e, now := New(), numbersHour.Add(time.Hour)
	e.Numbers = &Numbers{}
	add := func(w int) {
		r := rand.New(rand.NewPCG(uint64(w), 12))
		for c, p := range profiles(r) {
			for i := range each {
				x := p.next(r, i)
				x.Customer, x.Origin = fmt.Sprint(c), []string{"", "a", "b"}[i%3]
				x.At = now.Add(-time.Duration(i*7%2900) * time.Second)
				e.Add(x)
				if i%10 == 0 { // the next Sweep drops this one
					e.Add(Call{Customer: fmt.Sprint(w, c, i), At: now.Add(-2 * Window)})
				}
			}
		}
	}
	add(workers) // enough for a mark, so Numbers gets calls from the start
	e.Mark(e.Results(now))

	var adding, reading sync.WaitGroup
	var done atomic.Bool
	for _, read := range []func(){
		func() { e.Mark(e.Results(now)); e.Sweep(now) },
		func() { e.Results(now); e.Stats() },
		func() { e.Numbers.Hour(numbersHour) },
	} {
		reading.Go(func() {
			for !done.Load() {
				read()
				time.Sleep(time.Millisecond) // on a busy machine the calls take much longer without it
			}
		})
	}
	for w := range workers {
		adding.Go(func() { add(w) })
	}
	adding.Wait()
	done.Store(true)
	reading.Wait()

	calls, want := 0, (workers+1)*each*len(profiles(rand.New(rand.NewPCG(0, 0))))
	for _, x := range e.Results(now) {
		if x.Origin == "" {
			calls += int(x.Calls)
		}
	}
	if calls != want {
		t.Errorf("%d calls of the customers, want %d", calls, want)
	}
	if n := len(counted(e.Numbers, numbersHour)); n < 1000 {
		t.Errorf("%d numbers counted, so this shows little", n)
	}
}
