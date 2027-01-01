package export

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/callerapi/falcon/internal/score"
	"github.com/callerapi/falcon/internal/share"
	"github.com/callerapi/falcon/internal/store"
)

var splitHour = time.Date(2026, 10, 21, 9, 0, 0, 0, time.UTC)

// collector answers like CallerAPI: 413 for a post above 8 MB, 100 events or
// 5,000 counts. refuse can name another status for a post.
type collector struct {
	events  []share.Event
	rollups []share.Rollup
	bodies  [][]byte
	refused int
	refuse  func(post int, req telemetryRequest) int
}

func (c *collector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<20))
	c.bodies = append(c.bodies, body)
	var req telemetryRequest
	status := http.StatusOK
	if err != nil || json.Unmarshal(body, &req) != nil || len(req.Events) > 100 || len(req.Rollups) > 5000 {
		status = http.StatusRequestEntityTooLarge
	} else if c.refuse != nil {
		status = c.refuse(len(c.bodies), req)
	}
	if status != http.StatusOK {
		c.refused++
		w.WriteHeader(status)
		return
	}
	c.events, c.rollups = append(c.events, req.Events...), append(c.rollups, req.Rollups...)
}

// splitQueue is a queue on a real store, two hours after splitHour.
func splitQueue(t *testing.T, c *collector) (*Queue, *store.SQLite, *time.Time) {
	t.Helper()
	db, err := store.OpenSQLite(filepath.Join(t.TempDir(), "q.db"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(c)
	t.Cleanup(func() { srv.Close(); db.Close() })
	now := splitHour.Add(2 * time.Hour)
	return &Queue{Store: db, CallerAPI: &CallerAPI{BaseURL: srv.URL, InstallID: "i", Version: "t", HMACKey: []byte("k")}, now: func() time.Time { return now }}, db, &now
}

func add(t *testing.T, db *store.SQLite, n int, ev store.Event) {
	t.Helper()
	ev.ReceivedAt = splitHour.Add(10 * time.Minute)
	for range n {
		if _, err := db.Insert(context.Background(), ev); err != nil {
			t.Fatal(err)
		}
	}
}

func waiting(t *testing.T, db *store.SQLite) int {
	t.Helper()
	left, err := db.Unexported(context.Background(), 1000)
	if err != nil {
		t.Fatal(err)
	}
	return len(left)
}

// inOrder fails unless the collector has the events 1 to n once each, and each
// with its own kind.
func (c *collector) inOrder(t *testing.T, n int) {
	t.Helper()
	if len(c.events) != n {
		t.Fatalf("%d events arrived, want %d", len(c.events), n)
	}
	for i, ev := range c.events {
		if ev.EventID != int64(i+1) || (ev.Kind == share.KindSample) != (ev.Action == "allow") {
			t.Fatalf("place %d has event %d of kind %q", i+1, ev.EventID, ev.Kind)
		}
	}
}

func largeCall(char string) store.Event {
	return store.Event{Action: score.ActionReject, CallID: "large", RawSIP: "INVITE sip:a@c.example SIP/2.0\nX: " + strings.Repeat(char, 65000) + "\n\n"}
}

var (
	normalCall = store.Event{Action: score.ActionReject, CallID: "normal", RawSIP: "INVITE sip:a@c.example SIP/2.0\nX: 1\n\n"}
	cleanCall  = store.Event{Action: score.ActionAllow, CallID: "clean", Fingerprint: "aaaa1111", UserAgent: "pbx"}
)

// JSON writes both characters as six, so 100 large calls are about 39 MB. One
// tick sends all of them, in order, and the counts behind them.
func TestLargeCallsGoOutInSeveralPosts(t *testing.T) {
	for name, char := range map[string]string{"markup": "<", "control": "\x01"} {
		for large, posts := range map[int]int{0: 3, 21: 6, 22: 6, 30: 6, 100: 13} {
			t.Run(fmt.Sprintf("%s %d", name, large), func(t *testing.T) {
				c := &collector{}
				q, db, _ := splitQueue(t, c)
				add(t, db, large, largeCall(char))
				add(t, db, 300, normalCall)
				add(t, db, 3, cleanCall)
				q.drain(context.Background())
				if n := waiting(t, db); n != 0 || c.refused != 0 {
					t.Fatalf("%d events still wait, %d of %d posts refused", n, c.refused, len(c.bodies))
				}
				c.inOrder(t, large+300)
				if len(c.rollups) == 0 {
					t.Error("the hourly counts did not go out")
				}
				// One more post has the counts.
				if len(c.bodies) != posts+1 {
					t.Errorf("%d posts, want %d", len(c.bodies), posts+1)
				}
				for _, b := range c.bodies {
					if len(b) > maxPostBytes {
						t.Errorf("a post of %d bytes", len(b))
					}
				}
			})
		}
	}
}

func TestNormalBatchIsOnePost(t *testing.T) {
	c := &collector{}
	q, db, _ := splitQueue(t, c)
	add(t, db, 100, store.Event{Action: score.ActionReject, From: "+1312" + "5550100", To: "+1415" + "5550100", CallID: "a<b>&c", UserAgent: "pbx", RawSIP: normalCall.RawSIP,
		Reasons: []score.Reason{{Code: "shaken_verify_failed", Weight: 45, Detail: "PASSporT failed verification: " + strings.Repeat("chain; ", 100), Category: "shaken"}}})
	events, err := db.Unexported(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	want := telemetryRequest{InstallID: "i", Version: "t"}
	for _, ev := range events {
		out := share.Redact(ev, []byte("k"))
		out.Kind = share.KindEvidence
		if out.CallID != ev.CallID || out.UserAgent != ev.UserAgent || out.Reasons[0] != ev.Reasons[0] {
			t.Fatalf("a normal call was changed: %+v", out)
		}
		want.Events = append(want.Events, out)
	}
	body, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	q.drain(context.Background())
	if len(c.bodies) != 1 || !bytes.Equal(c.bodies[0], body) {
		t.Fatalf("%d posts, the first has %d bytes, want one of %d", len(c.bodies), len(c.bodies[0]), len(body))
	}
}

// A caller can write 64 KB into one header. The stored event keeps it.
func TestLongCallerTextIsCutInThePostOnly(t *testing.T) {
	c := &collector{}
	q, db, _ := splitQueue(t, c)
	long := strings.Repeat("<", 60000)
	ev := store.Event{Action: score.ActionReject, CallID: long, UserAgent: long}
	for i := range 20 {
		ev.Reasons = append(ev.Reasons, score.Reason{Code: fmt.Sprintf("r%d", i), Detail: long})
	}
	add(t, db, 3, ev)
	q.drain(context.Background())
	c.inOrder(t, 3)
	got := c.events[0]
	if len(got.CallID) != 255 || len(got.UserAgent) != 255 || len(got.Reasons) != 20 || len(got.Reasons[19].Detail) != 1024 {
		t.Errorf("sent %d bytes of Call-ID, %d of User-Agent, %d reasons", len(got.CallID), len(got.UserAgent), len(got.Reasons))
	}
	kept, err := db.Get(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if kept.CallID != long || kept.UserAgent != long || kept.Reasons[19].Detail != long {
		t.Error("the stored event changed")
	}
}

// The label of a sending tool in the hourly counts is a User-Agent.
func TestLongUserAgentsDoNotHoldTheHourlyCounts(t *testing.T) {
	c := &collector{}
	q, db, _ := splitQueue(t, c)
	ev := cleanCall
	ev.UserAgent = strings.Repeat("<", 60000)
	for i := range 30 {
		ev.Fingerprint = fmt.Sprintf("aaaa%04d", i)
		add(t, db, 1, ev)
	}
	q.drain(context.Background())
	if c.refused != 0 || len(c.rollups) != 31 {
		t.Fatalf("%d posts refused, %d counts arrived, want 0 and 31", c.refused, len(c.rollups))
	}
	if n := len(c.rollups[1].Label); n != 255 {
		t.Errorf("a label of %d bytes", n)
	}
}

// hourOf has the clean calls of the hour that is ready.
type hourOf struct {
	store.Store
	rows []store.RollupRow
}

func (s hourOf) CleanRollups(context.Context, time.Time, time.Time, int, int64) ([]store.RollupRow, error) {
	return s.rows, nil
}

func tools(n int, label string) []store.RollupRow {
	rows := make([]store.RollupRow, n)
	for i := range rows {
		rows[i] = store.RollupRow{Dim: "fingerprint", Key: fmt.Sprintf("%016x", i), Label: label, Calls: 1, Completed: 1, FirstSeen: splitHour, LastSeen: splitHour}
	}
	return rows
}

// JSON writes a label of 255 bytes as up to 1,530, so the counts of 5,000
// sending tools can pass 8 MB. They go out in several posts, in order. An
// hour of plain labels is still one post.
func TestHourlyCountsGoOutInSeveralPosts(t *testing.T) {
	alone := tools(3, "pbx")
	alone[0].Key = strings.Repeat("k", maxPostBytes)
	for name, tc := range map[string]struct {
		rows           []store.RollupRow
		posts, largest int
	}{
		"plain":            {tools(maxRollupsPerPost, strings.Repeat("a", 300)), 1, maxPostBytes},
		"one row more":     {tools(maxRollupsPerPost+1, "pbx"), 2, maxPostBytes},
		"markup":           {tools(maxRollupsPerPost, strings.Repeat("<", 300)), 3, maxPostBytes},
		"control":          {tools(maxRollupsPerPost, strings.Repeat("\x01", 300)), 3, maxPostBytes},
		"one row too long": {alone, 2, 8 << 20},
	} {
		t.Run(name, func(t *testing.T) {
			c := &collector{}
			q, db, _ := splitQueue(t, c)
			q.Store = hourOf{db, tc.rows}
			q.drain(context.Background())
			if c.refused != 0 || len(c.bodies) != tc.posts || len(c.rollups) != len(tc.rows) || !q.pauseUntil.IsZero() {
				t.Fatalf("%d of %d posts refused, want 0 of %d, and %d counts arrived", c.refused, len(c.bodies), tc.posts, len(c.rollups))
			}
			for i, r := range c.rollups {
				if r.Key != tc.rows[i].Key {
					t.Fatalf("place %d has the count of another tool", i+1)
				}
			}
			for _, b := range c.bodies {
				if len(b) > tc.largest {
					t.Errorf("a post of %d bytes", len(b))
				}
			}
		})
	}
}

// Only an event is skipped after a 413. Counts wait for the backoff.
func TestRefusedCountsAreSentAgain(t *testing.T) {
	c := &collector{refuse: func(post int, _ telemetryRequest) int {
		if post == 1 {
			return http.StatusRequestEntityTooLarge
		}
		return http.StatusOK
	}}
	q, db, now := splitQueue(t, c)
	add(t, db, 3, cleanCall)
	q.drain(context.Background())
	q.drain(context.Background()) // The backoff holds this one.
	if len(c.bodies) != 1 || q.apiFailures != 1 || len(c.rollups) != 0 {
		t.Fatalf("%d posts, %d failures, %d counts arrived", len(c.bodies), q.apiFailures, len(c.rollups))
	}
	*now = now.Add(time.Minute)
	q.drain(context.Background())
	if len(c.bodies) != 2 || len(c.rollups) == 0 {
		t.Fatalf("%d posts, %d counts arrived", len(c.bodies), len(c.rollups))
	}
}

func TestEventTooLargeAloneGoesWithoutItsSIP(t *testing.T) {
	c := &collector{}
	q, db, _ := splitQueue(t, c)
	add(t, db, 2, normalCall)
	huge := largeCall("<")
	huge.Switch = strings.Repeat("x", maxPostBytes-200_000)
	add(t, db, 1, huge)
	add(t, db, 2, normalCall)
	q.drain(context.Background())
	c.inOrder(t, 5)
	if c.events[2].RawSIP != "" || c.events[2].CallID != "large" || c.events[3].RawSIP == "" {
		t.Errorf("SIP of %d bytes, the next call has %d", len(c.events[2].RawSIP), len(c.events[3].RawSIP))
	}
	if len(c.bodies) != 3 {
		t.Errorf("%d posts, want 3", len(c.bodies))
	}
}

// An event that CallerAPI never takes is dropped from the queue. It does not
// hold the calls behind it or the hourly counts.
func TestRefusedEventIsSkippedOnce(t *testing.T) {
	c := &collector{refuse: func(_ int, req telemetryRequest) int {
		if slices.ContainsFunc(req.Events, func(ev share.Event) bool { return ev.CallID == "refused-id" }) {
			return http.StatusRequestEntityTooLarge
		}
		return http.StatusOK
	}}
	q, db, _ := splitQueue(t, c)
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	huge := largeCall("<")
	huge.CallID, huge.From, huge.Switch = "refused-id", "refused-caller", strings.Repeat("x", maxPostBytes)
	add(t, db, 1, huge)
	add(t, db, 2, normalCall)
	add(t, db, 3, cleanCall)
	for range 3 {
		q.drain(context.Background())
	}
	if n := waiting(t, db); n != 0 || c.refused != 1 || !q.pauseUntil.IsZero() {
		t.Fatalf("%d events wait, %d posts refused, paused until %v", n, c.refused, q.pauseUntil)
	}
	if len(c.events) != 2 || len(c.rollups) == 0 {
		t.Errorf("%d events and %d counts arrived", len(c.events), len(c.rollups))
	}
	if s := logged.String(); strings.Count(s, "\n") != 1 || !strings.Contains(s, "event 1 ") || strings.Contains(s, "refused") || len(s) > 200 {
		t.Errorf("logged %q", s)
	}
}

// What was accepted before a failure is done. The rest waits for the backoff,
// also when a post of several events gets a 413.
func TestFailedPostKeepsTheEventsBehindIt(t *testing.T) {
	c := &collector{refuse: func(post int, _ telemetryRequest) int {
		switch post {
		case 2:
			return http.StatusInternalServerError
		case 4:
			return http.StatusRequestEntityTooLarge
		}
		return http.StatusOK
	}}
	q, db, now := splitQueue(t, c)
	q.CleanEvery = 1
	clean := largeCall("<")
	clean.Action = score.ActionAllow
	for range 20 {
		add(t, db, 1, largeCall("<"))
		add(t, db, 1, clean)
	}
	add(t, db, 300, normalCall)
	for posts := 2; posts <= 4; posts += 2 {
		q.drain(context.Background())
		q.drain(context.Background()) // The backoff holds this one.
		n := len(c.events)
		if len(c.bodies) != posts || n == 0 || waiting(t, db) != 340-n || len(c.rollups) != 0 || q.apiFailures != 1 {
			t.Fatalf("%d posts, %d events arrived, %d wait, %d counts, %d failures", len(c.bodies), n, waiting(t, db), len(c.rollups), q.apiFailures)
		}
		*now = now.Add(time.Minute)
	}
	q.drain(context.Background())
	c.inOrder(t, 340)
	if n := waiting(t, db); n != 0 {
		t.Fatalf("%d events still wait", n)
	}
}

// fullStore always has another batch.
type fullStore struct {
	store.Store
	label string
}

func (s fullStore) Unexported(_ context.Context, limit int) ([]store.Event, error) {
	return slices.Repeat([]store.Event{{ID: 1, Action: score.ActionReject, Switch: s.label}}, limit), nil
}
func (fullStore) MarkExported(context.Context, []int64) error { return nil }

// countPosts takes 3*batchSize posts, or one more than the limit of a tick when
// that is more. The error after them ends a tick that has no limit.
type countPosts int

func (n *countPosts) RoundTrip(r *http.Request) (*http.Response, error) {
	*n++
	status := http.StatusOK
	if *n > max(3*batchSize, maxPostsPerTick+1) {
		status = http.StatusInternalServerError
	}
	return &http.Response{StatusCode: status, Body: http.NoBody, Request: r}, nil
}

func TestPostsOfOneTickAreBounded(t *testing.T) {
	var posts countPosts
	q, db, _ := splitQueue(t, &collector{})
	// Each event needs its own post.
	q.Store = fullStore{db, strings.Repeat("x", maxPostBytes/2)}
	q.CallerAPI.HTTP = &http.Client{Transport: &posts}
	q.CallerAPIReady = func(context.Context) bool { return posts < 3*batchSize }
	q.drain(context.Background())
	if posts != batchSize {
		t.Errorf("%d posts in one tick, want the %d of one batch", posts, batchSize)
	}
	posts = 0
	q.Store, q.CallerAPI = fullStore{db, "x"}, nil
	q.S3 = &S3{Endpoint: "http://s3.example", Bucket: "b", AccessKey: "a", SecretKey: "s", HTTP: &http.Client{Transport: &posts}}
	q.drain(context.Background())
	if posts != maxPostsPerTick {
		t.Errorf("%d S3 files in one tick, want %d", posts, maxPostsPerTick)
	}
}

// cleanStore has clean calls for twice the batches that one tick may take.
type cleanStore struct {
	fullStore
	batches int
}

func (s *cleanStore) Unexported(_ context.Context, limit int) ([]store.Event, error) {
	if s.batches++; s.batches > 2*maxPostsPerTick {
		return nil, nil
	}
	return slices.Repeat([]store.Event{{ID: 1, Action: score.ActionAllow}}, limit), nil
}

// A batch of clean calls makes no post. It counts for the limit all the same.
func TestBatchesWithoutAPostAreBounded(t *testing.T) {
	c := &collector{}
	q, db, _ := splitQueue(t, c)
	s := &cleanStore{fullStore: fullStore{Store: db}}
	q.Store = s
	q.drain(context.Background())
	if s.batches != maxPostsPerTick || len(c.bodies) != 0 {
		t.Errorf("%d batches and %d posts in one tick, want %d and 0", s.batches, len(c.bodies), maxPostsPerTick)
	}
}

// stopAtThree stops Falcon when the bucket has the third file.
type stopAtThree struct {
	countPosts
	stop context.CancelFunc
}

func (s *stopAtThree) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := s.countPosts.RoundTrip(r)
	if s.countPosts == 3 {
		s.stop()
	}
	return resp, err
}

func TestStopEndsTheTick(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	files, posts := stopAtThree{stop: stop}, countPosts(0)
	q, db, _, _ := bucketQueue(t, &collector{})
	q.Store = fullBucket{fullStore{db, "x"}}
	q.S3.HTTP, q.CallerAPI.HTTP = &http.Client{Transport: &files}, &http.Client{Transport: &posts}
	q.drain(ctx)
	if files.countPosts != 3 || posts != 0 {
		t.Errorf("%d files and %d posts in a tick that was stopped at the third file, want 3 and 0", files.countPosts, posts)
	}
}
