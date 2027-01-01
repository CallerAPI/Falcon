package export

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/callerapi/falcon/internal/score"
	"github.com/callerapi/falcon/internal/store"
)

// restart is a stop and a start of Falcon. A nil api is FALCON_SHARE=false. Only
// the database knows what was before.
func restart(t *testing.T, q *Queue, api *CallerAPI) *Queue {
	t.Helper()
	q = &Queue{Store: q.Store, S3: q.S3, CallerAPI: api, Flagged: q.Flagged, now: q.now}
	if err := q.noteSharing(context.Background()); err != nil {
		t.Fatal(err)
	}
	return q
}

// take stores one rejected call and three clean ones of the same caller, each
// to another number.
func take(t *testing.T, db *store.SQLite, at time.Time) {
	t.Helper()
	for i := range 4 {
		ev := cleanCall
		if i == 0 {
			ev = normalCall
		}
		ev.From, ev.To, ev.ReceivedAt = "+1312"+"5550100", fmt.Sprintf("+1415%07d", at.Sub(splitHour)/time.Minute*4+time.Duration(i)), at
		if _, err := db.Insert(context.Background(), ev); err != nil {
			t.Fatal(err)
		}
	}
}

// sent has the ids of the events that arrived, and the hour, the calls and the
// called numbers of each count for a caller.
func (c *collector) sent() (ids []int64, counts []string) {
	for _, ev := range c.events {
		ids = append(ids, ev.EventID)
	}
	for _, r := range c.rollups {
		if r.Dim == "caller" {
			counts = append(counts, fmt.Sprintf("%s %d %d", r.Hour[8:13], r.Calls, r.Callees))
		}
	}
	return ids, counts
}

// stopsAt is a store of a Falcon that is stopped when it writes one key.
type stopsAt struct {
	store.Store
	key string
}

func (s stopsAt) KVSet(ctx context.Context, key, value string) error {
	if key == s.key {
		return errors.New("stopped")
	}
	return s.Store.KVSet(ctx, key, value)
}

// The operator turns sharing off for some hours and on again, on two days. The
// calls of these hours never go to CallerAPI, not as events and not in a count.
// The bucket gets every call once.
func TestCallsTakenWithoutSharingStayHere(t *testing.T) {
	ctx := context.Background()
	for _, withBucket := range []bool{false, true} {
		t.Run(fmt.Sprintf("bucket %v", withBucket), func(t *testing.T) {
			c := &collector{}
			q, db, now, b := bucketQueue(t, c)
			if !withBucket {
				q.S3 = nil
			}
			var asked []int
			q.Flagged = func(hour time.Time) []store.RollupRow { asked = append(asked, hour.Hour()); return nil }
			api := q.CallerAPI
			for day := range 2 {
				at := func(hour, minute int) time.Time {
					*now = splitHour.Add(time.Duration(24*day+hour-9)*time.Hour + time.Duration(minute)*time.Minute)
					return *now
				}
				at(9, 0)
				q = restart(t, q, api)
				take(t, db, at(9, 10))
				q.drain(ctx)
				at(10, 15)
				q.drain(ctx) // The counts of 9.

				q = restart(t, q, nil)
				for hour := 10; hour <= 12; hour++ {
					take(t, db, at(hour, 50))
					q.drain(ctx)
				}
				take(t, db, at(12, 55)) // The last tick does not see these.

				at(12, 58)
				for _, key := range []string{kvCutoff, kvRollupNext, kvSharingWasOff} {
					if err := (&Queue{Store: stopsAt{db, key}, CallerAPI: api, now: q.now}).noteSharing(ctx); err == nil {
						t.Errorf("a start that can not write %s goes on", key)
					}
				}
				q = restart(t, q, api)
				take(t, db, at(12, 59))
				q.drain(ctx)
				q = restart(t, q, api) // Sharing stays on.
				take(t, db, at(13, 10))
				q.drain(ctx)
				at(14, 15)
				q.drain(ctx) // The counts of 13.
			}
			ids, counts := c.sent()
			// Each day has 4 calls with sharing on, 16 with sharing off, and 8 on.
			if want := []int64{1, 21, 25, 29, 49, 53}; !slices.Equal(ids, want) {
				t.Errorf("events %v arrived, want %v", ids, want)
			}
			if want := []string{"21T09 3 4", "21T13 3 8", "22T09 3 12", "22T13 3 8"}; !slices.Equal(counts, want) || len(c.rollups) != 12 {
				t.Errorf("counts %v arrived, %d in all, want %v and 12", counts, len(c.rollups), want)
			}
			for _, hour := range []int{10, 11, 12} {
				if slices.Contains(asked, hour) {
					t.Errorf("the flagged numbers of %d were asked for", hour)
				}
			}
			if withBucket {
				b.has(t, 56, 12)
			}
			if left, err := db.InBucket(ctx, 100); err != nil || len(left)+waiting(t, db) != 0 {
				t.Errorf("%d calls still wait, %v", len(left)+waiting(t, db), err)
			}
		})
	}
}

// The share switch holds by itself, also for a queue that has a CallerAPI. With
// it on, the same calls make two posts: the rejected call and the hourly counts.
func TestShareSwitchHoldsEachPost(t *testing.T) {
	for _, on := range []bool{false, true} {
		for _, withBucket := range []bool{false, true} {
			t.Run(fmt.Sprintf("on %v bucket %v", on, withBucket), func(t *testing.T) {
				c := &collector{}
				q, db, _, b := bucketQueue(t, c)
				if !withBucket {
					q.S3 = nil
				}
				q.CallerAPIReady = func(context.Context) bool { return on }
				take(t, db, splitHour)
				q.drain(context.Background())
				if want := map[bool]int{true: 2}[on]; len(c.bodies) != want {
					t.Errorf("%d posts, want %d", len(c.bodies), want)
				}
				if withBucket {
					b.has(t, 4, 1)
				}
				if left, err := db.InBucket(context.Background(), 100); err != nil || len(left) != 0 {
					t.Errorf("%d calls wait for CallerAPI, %v", len(left), err)
				}
			})
		}
	}
}

// Calls that waited for CallerAPI when sharing went off do not go out later.
func TestCallsThatWaitedWhenSharingWentOffStayHere(t *testing.T) {
	for _, withBucket := range []bool{false, true} {
		t.Run(fmt.Sprintf("bucket %v", withBucket), func(t *testing.T) {
			status := http.StatusBadGateway
			c := &collector{refuse: func(int, telemetryRequest) int { return status }}
			q, db, now, _ := bucketQueue(t, c)
			if !withBucket {
				q.S3 = nil
			}
			api := q.CallerAPI
			q = restart(t, q, api)
			add(t, db, 130, normalCall)
			q.drain(context.Background())
			if c.refused != 1 {
				t.Fatalf("%d posts refused, want 1", c.refused)
			}
			q = restart(t, q, nil)
			q.drain(context.Background())
			status = http.StatusOK
			*now = now.Add(time.Hour)
			q = restart(t, q, api)
			add(t, db, 1, normalCall)
			q.drain(context.Background())
			if ids, _ := c.sent(); !slices.Equal(ids, []int64{131}) {
				t.Fatalf("%d events arrived, want only the call taken after the change", len(ids))
			}
		})
	}
}

// A host can start with a clock that is hours behind. The counts then begin too
// early, and the id of the last call keeps the calls out of them.
func TestClockBehindWhenSharingComesOn(t *testing.T) {
	c := &collector{}
	q, db, now := splitQueue(t, c)
	api := q.CallerAPI
	q = restart(t, q, nil)
	for hour := range 3 {
		take(t, db, splitHour.Add(time.Duration(hour)*time.Hour))
	}
	*now = splitHour.Add(-2 * time.Hour)
	q = restart(t, q, api)
	*now = splitHour.Add(3 * time.Hour)
	take(t, db, *now)
	*now = now.Add(2 * time.Hour)
	q.drain(context.Background())
	ids, counts := c.sent()
	if !slices.Equal(ids, []int64{13}) || !slices.Equal(counts, []string{"21T12 3 4"}) {
		t.Fatalf("events %v and counts %v arrived, want 13 and only the hour of 12", ids, counts)
	}
}

// A hub counts its own calls. The calls that other switches copy to it are not
// in its counts, and not in the called numbers of a caller that both have.
func TestHubDoesNotCountTheCallsOfOtherSwitches(t *testing.T) {
	c := &collector{}
	q, db, _ := splitQueue(t, c)
	take(t, db, splitHour)
	for i := range 14 {
		ev := cleanCall
		if i%7 == 0 {
			ev.Action = score.ActionReject
		}
		ev.Peer, ev.ReceivedAt = "member", splitHour.Add(time.Minute)
		ev.From, ev.To = fmt.Sprint("+1312"+"555010", i/7), fmt.Sprintf("+1646%07d", i)
		if _, err := db.InsertPeer(context.Background(), ev); err != nil {
			t.Fatal(err)
		}
	}
	q.drain(context.Background())
	ids, counts := c.sent()
	if !slices.Equal(ids, []int64{1}) || !slices.Equal(counts, []string{"21T09 3 4"}) {
		t.Errorf("events %v and counts %v arrived, want those of the hub", ids, counts)
	}
	for _, r := range c.rollups {
		if r.Calls != 3 {
			t.Errorf("%s has %d calls, want 3", r.Dim, r.Calls)
		}
	}
}

// Falcon takes calls as soon as Start returns.
func TestStartKnowsTheCutoffBeforeItReturns(t *testing.T) {
	q, db, _ := splitQueue(t, &collector{})
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	for _, step := range []struct {
		api       *CallerAPI
		key, want string
	}{{nil, kvSharingWasOff, "1"}, {q.CallerAPI, kvCutoff, "3"}} {
		if err := (&Queue{Store: db, CallerAPI: step.api, now: q.now}).Start(ctx); err != nil {
			t.Fatal(err)
		}
		if got, err := db.KVGet(ctx, step.key); err != nil || got != step.want {
			t.Fatalf("%s is %q after the start, want %q, %v", step.key, got, step.want, err)
		}
		add(t, db, 3, normalCall)
	}
}
