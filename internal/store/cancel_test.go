package store

import (
	"context"
	"fmt"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/callerapi/falcon/internal/lists"
)

// A page that is left and a switch that gives up cancel their reads. The
// SQLite driver must close such a read. Else its connection stays on the
// calls and rules of that moment, and the WAL can not be emptied.
func TestACancelledReadLeavesNothingOpen(t *testing.T) {
	s, path := openTest(t)
	s.stopCheckpoints()
	ctx := context.Background()
	reads := map[string]func(context.Context) (string, error){
		"call": func(ctx context.Context) (string, error) {
			evs, err := s.Query(ctx, Filter{Limit: 60})
			return append(evs, Event{})[0].CallID, err
		},
		"rule": func(ctx context.Context) (string, error) {
			rules, err := s.Rules(ctx)
			return append(rules, lists.Rule{})[0].Value, err
		},
	}
	for i := range 10 {
		want := fmt.Sprintf("+1212555%04d", i)
		if _, err := s.Insert(ctx, call(want)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.AddRule(ctx, lists.Rule{Kind: lists.Deny, Subject: lists.Number, Value: want}); err != nil {
			t.Fatal(err)
		}
		for name, read := range reads {
			start := time.Now()
			if got, err := read(ctx); got != want || err != nil {
				t.Fatalf("the newest %s is %q (%v), want %q", name, got, err, want)
			}
			took := time.Since(start)
			for range 50 {
				left, leave := context.WithCancel(ctx)
				time.AfterFunc(rand.N(took), leave)
				_, _ = read(left)
				leave()
			}
		}
	}
	if emptied, err := s.checkpoint(ctx, checkpointWait); !emptied || err != nil || walSize(t, path) != 0 {
		t.Errorf("emptied %v, WAL %d bytes, %v", emptied, walSize(t, path), err)
	}
}
