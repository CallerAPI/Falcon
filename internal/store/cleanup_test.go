package store

import (
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// everyBatch runs f before each batch of a clean-up: cleanup sets a time
// limit for the batch, and that asks the context for the one it has.
type everyBatch struct {
	context.Context
	f func()
}

func (c everyBatch) Deadline() (time.Time, bool) {
	c.f()
	return c.Context.Deadline()
}

// A clean-up of many calls gives the connection back after each batch, so a
// new call is stored in between. When Falcon stops then, what is done stays
// done, and the next round does the rest.
func TestCallsAreStoredBetweenCleanupBatches(t *testing.T) {
	// One second can have more calls than a batch.
	const old, second = 4 * cleanupBatch, cleanupBatch * 3 / 2
	for name, c := range map[string]struct {
		run   func(*SQLite, context.Context, time.Time) (int64, error)
		batch int64
		left  string
	}{
		"Prune":       {(*SQLite).Prune, cleanupBatch, `SELECT COUNT(*) FROM events WHERE received_unix BETWEEN ? AND 2`},
		"ScrubRawSIP": {(*SQLite).ScrubRawSIP, second, `SELECT COUNT(*) FROM events WHERE received_unix BETWEEN ? AND 2 AND raw_sip != ''`},
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := openTest(t)
			if _, err := s.db.Exec(`INSERT INTO events (received_at, received_unix, action, risk_score, raw_sip)
WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM c WHERE i < ?) SELECT '', i / ?, 'allow', 0, 'INVITE' FROM c`, old-1, second); err != nil {
				t.Fatal(err)
			}
			left := func(from int) (n int64) {
				if err := s.calls.QueryRow(c.left, from).Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n
			}
			hour := time.Now().Add(-time.Hour)
			ctx, stop := context.WithCancel(context.Background())
			defer stop()
			batch := 0
			n, err := c.run(s, everyBatch{ctx, func() {
				if batch++; batch == 2 {
					if _, err := s.Insert(ctx, call("new")); err != nil {
						t.Error(err)
					}
					stop()
				}
			}}, hour)
			if n != c.batch || left(0) != old-n || !errors.Is(err, context.Canceled) {
				t.Errorf("stopped after one batch of %d: %d done, %d of %d left, %v", c.batch, n, left(0), old, err)
			}
			if left(1) != old-second {
				t.Error("the oldest calls do not come first")
			}
			if n, err := c.run(s, context.Background(), hour); n != old-c.batch || left(0) != 0 || err != nil {
				t.Errorf("the next round: %d done, want %d, %v", n, old-c.batch, err)
			}
			if _, ok, err := s.EventByCallID(context.Background(), "new"); !ok || err != nil {
				t.Errorf("the new call: found %v, %v", ok, err)
			}
		})
	}
}

// A round does not read blanked calls again, but it finds the ones that
// come late and the ones that a failed round has left.
func TestScrubStartsWhereTheLastRoundEnded(t *testing.T) {
	s, _ := openTest(t)
	ctx, now := context.Background(), time.Now()
	late := func(days int) Event {
		return Event{Peer: "member", RawSIP: "INVITE", ReceivedAt: now.AddDate(0, 0, -days)}
	}
	scrub := func(ctx context.Context, what string, want int64) {
		t.Helper()
		if n, err := s.ScrubRawSIP(ctx, now.AddDate(0, 0, -7)); n != want || err != ctx.Err() {
			t.Errorf("%s: blanked %d, want %d, %v", what, n, want, err)
		}
	}
	if _, err := s.Insert(ctx, late(20)); err != nil {
		t.Fatal(err)
	}
	scrub(ctx, "first round", 1)
	// Only a round that reads the call again can see this.
	if _, err := s.db.Exec(`UPDATE events SET raw_sip = 'again'`); err != nil {
		t.Fatal(err)
	}
	scrub(ctx, "nothing new", 0)
	if _, err := s.InsertPeer(ctx, late(10)); err != nil {
		t.Fatal(err)
	}
	scrub(ctx, "a late call of a fleet member", 1)
	s.Queue(late(9), func(Event, error) {})
	s.flush()
	stopped, stop := context.WithCancel(ctx)
	stop()
	scrub(stopped, "a stopped round", 0)
	scrub(ctx, "the round after it", 1)
	s.scrubbed.Store(0)
	scrub(ctx, "the first round after a start, which finds the first call", 1)
}

type failingCleanup struct {
	Store
	t *testing.T
}

func (s failingCleanup) ScrubRawSIP(ctx context.Context, _ time.Time) (int64, error) {
	if _, limited := ctx.Deadline(); limited {
		s.t.Error("the round has a time limit")
	}
	return 3, errors.New("disk")
}

func (s failingCleanup) Prune(ctx context.Context, before time.Time) (int64, error) {
	return s.ScrubRawSIP(ctx, before)
}

func TestJanitorLogsWhatIsDoneBeforeAnError(t *testing.T) {
	var out strings.Builder
	log.SetOutput(&out)
	defer log.SetOutput(os.Stderr)
	ctx, stop := context.WithCancel(context.Background())
	stop() // one round
	Janitor(ctx, failingCleanup{t: t}, func() Retention { return Retention{Events: time.Hour, RawSIP: time.Hour} })
	// In this order: an event that is deleted needs no blanking.
	rest := out.String()
	for _, want := range []string{"prune: disk", "pruned 3 events", "scrub: disk", "raw SIP from 3 events"} {
		var found bool
		if _, rest, found = strings.Cut(rest, want); !found {
			t.Errorf("no %q in the log, or too early:\n%s", want, out.String())
		}
	}
}

// One round deletes all expired recordings, however many there are.
func TestJanitorDeletesEveryExpiredRecording(t *testing.T) {
	s, _ := openTest(t)
	dir := t.TempDir()
	for i := range 2100 {
		if err := os.WriteFile(filepath.Join(dir, strconv.Itoa(i+1)+".wav"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const numbers = `WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < ?) `
	if _, err := s.db.Exec(`INSERT INTO media_calls (call_id, started_unix, recording) `+numbers+`SELECT i, i, i || '.wav' FROM c`, 1200); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO voice_samples (event_id, call_id, at_unix, audio_path) `+numbers+`SELECT 0, i, i, i || '.wav' FROM c`, 2100); err != nil {
		t.Fatal(err)
	}
	r := Retention{Recordings: time.Hour, RecordingsDir: dir}
	pruneRecordings(context.Background(), s, r)
	left, err := os.ReadDir(dir)
	if err != nil || len(left) != 0 {
		t.Errorf("%d expired recordings are still there, %v", len(left), err)
	}
	// It must end when the database takes no change.
	if _, err := s.db.Exec(`UPDATE media_calls SET recording = '1.wav'; PRAGMA query_only(1)`); err != nil {
		t.Fatal(err)
	}
	pruneRecordings(context.Background(), s, r)
}
