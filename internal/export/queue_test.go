package export

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/callerapi/falcon/internal/score"
	"github.com/callerapi/falcon/internal/share"
	"github.com/callerapi/falcon/internal/store"
)

// A carrier ingress writes far more than 100 events per 30 s. One tick must
// drain the backlog in batches instead of leaving it to grow for the life
// of the process.
func TestDrainClearsABacklogInOneTick(t *testing.T) {
	db, err := store.OpenSQLite(filepath.Join(t.TempDir(), "q.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	const backlog = 1234
	for i := 0; i < backlog; i++ {
		if _, err := db.Insert(ctx, store.Event{ReceivedAt: time.Now(), Action: score.ActionReject, From: "+13125550100", To: "+14155550100", CallID: "c"}); err != nil {
			t.Fatal(err)
		}
	}
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	q := &Queue{Store: db, CallerAPI: &CallerAPI{BaseURL: srv.URL, InstallID: "i", Version: "t", HMACKey: []byte("k")}}
	q.drain(ctx)
	left, err := db.Unexported(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Fatalf("%d events still unexported after one tick", len(left))
	}
	if got := calls.Load(); got != 13 {
		t.Fatalf("expected 13 batches of 100, got %d", got)
	}

	// A failing endpoint stops the tick after one attempt, so a dead
	// upstream does not cost 50 requests every 30 s.
	for i := 0; i < 250; i++ {
		_, _ = db.Insert(ctx, store.Event{ReceivedAt: time.Now(), Action: score.ActionReject, From: "+13125550100", To: "+14155550100", CallID: "c"})
	}
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer bad.Close()
	q.CallerAPI.BaseURL = bad.URL
	calls.Store(0)
	q.drain(ctx)
	if calls.Load() != 1 {
		t.Fatalf("a failing upstream must be tried once per tick, got %d", calls.Load())
	}
}

// bucket keeps one file for each name, like a bucket without versioning.
type bucket struct {
	mu    sync.Mutex
	files map[string][]byte
}

func (b *bucket) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil || r.Method != http.MethodPut || r.Header.Get("Content-Type") != "application/x-ndjson" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.files[r.URL.Path] = body
}

// has fails unless the bucket has the calls 1 to n once each, in so many files.
func (b *bucket) has(t *testing.T, n, files int) {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	stored, lines := map[int64]bool{}, 0
	for _, body := range b.files {
		for dec := json.NewDecoder(bytes.NewReader(body)); dec.More(); lines++ {
			var ev store.Event
			if err := dec.Decode(&ev); err != nil {
				t.Fatal(err)
			}
			if ev.ID < 1 || ev.ID > int64(n) {
				t.Fatalf("the bucket has call %d", ev.ID)
			}
			stored[ev.ID] = true
		}
	}
	if len(stored) != n || lines != n || len(b.files) != files {
		t.Fatalf("the bucket has %d of %d calls, in %d lines and %d files, want %d files", len(stored), n, lines, len(b.files), files)
	}
}

// bucketQueue is splitQueue with a bucket.
func bucketQueue(t *testing.T, c *collector) (*Queue, *store.SQLite, *time.Time, *bucket) {
	t.Helper()
	b := &bucket{files: map[string][]byte{}}
	srv := httptest.NewServer(b)
	t.Cleanup(srv.Close)
	q, db, now := splitQueue(t, c)
	q.S3 = &S3{Endpoint: srv.URL, Bucket: "b", AccessKey: "a", SecretKey: "s", Prefix: "falcon/i"}
	return q, db, now, b
}

// One tick writes the files of a backlog in the same second. A bucket without
// versioning keeps only the last file of each name.
func TestBacklogKeepsEachS3File(t *testing.T) {
	q, db, _, b := bucketQueue(t, &collector{})
	q.CallerAPI = nil
	add(t, db, 330, normalCall)
	q.drain(context.Background())
	b.has(t, 330, 4)
	if n := waiting(t, db); n != 0 {
		t.Fatalf("%d calls still wait after one tick", n)
	}
	name := regexp.MustCompile(`^/b/falcon/i/dt=2026-10-21/hour=11/20261021T110000-[0-9a-f]{16}\.jsonl$`)
	for path := range b.files {
		if !name.MatchString(path) {
			t.Errorf("file name %s", path)
		}
	}
}

// A host that can not reach CallerAPI fills its bucket all the same, each call
// once. The events wait, and go out once when CallerAPI answers.
func TestCallerAPIOutOfReachDoesNotHoldTheBucket(t *testing.T) {
	status := http.StatusBadGateway
	c := &collector{refuse: func(int, telemetryRequest) int { return status }}
	q, db, now, b := bucketQueue(t, c)
	add(t, db, 330, normalCall)
	for try := 1; try <= 3; try++ {
		q.drain(context.Background())
		if c.refused != try {
			t.Fatalf("%d posts refused, want %d", c.refused, try)
		}
		b.has(t, 330, 4)
		*now = now.Add(time.Hour)
	}
	// A restart. Only the database knows what is in the bucket.
	q = &Queue{Store: db, S3: q.S3, CallerAPI: q.CallerAPI, now: q.now}
	q.drain(context.Background())
	b.has(t, 330, 4)
	add(t, db, 5, normalCall)
	q.drain(context.Background()) // CallerAPI pauses, the bucket does not.
	b.has(t, 335, 5)
	if ev, err := db.Get(context.Background(), 1); err != nil || ev.Exported {
		t.Fatalf("a call that waits for CallerAPI shows as exported, %v", err)
	}

	status = http.StatusOK
	*now = now.Add(time.Hour)
	for range 2 {
		q.drain(context.Background())
		c.inOrder(t, 335)
		b.has(t, 335, 5)
	}
	if ev, err := db.Get(context.Background(), 335); err != nil || !ev.Exported {
		t.Fatalf("a call that is done does not show as exported, %v", err)
	}
}

// An install without a key gets 429 on a long backlog. The files of the batch
// that waits are not written again, also when a part of it went out.
func TestSlowDownWritesNoFileTwice(t *testing.T) {
	c := &collector{refuse: func(post int, _ telemetryRequest) int {
		if post%3 == 0 {
			return http.StatusTooManyRequests
		}
		return http.StatusOK
	}}
	q, db, now, b := bucketQueue(t, c)
	add(t, db, 30, largeCall("<")) // The first batch is several posts.
	add(t, db, 704, normalCall)
	for range 10 {
		q.drain(context.Background())
		*now = now.Add(time.Hour)
	}
	c.inOrder(t, 734)
	b.has(t, 734, 8)
	if c.refused < 3 {
		t.Errorf("%d posts refused, want 3 or more", c.refused)
	}
}

// With FALCON_SHARE=false a call is done when it is in the bucket. Its event is
// not sent, also when the operator turns sharing on later.
func TestCallsInTheBucketWithoutSharingAreNeverSent(t *testing.T) {
	c := &collector{}
	q, db, _, b := bucketQueue(t, c)
	api := q.CallerAPI
	q.CallerAPI = nil
	add(t, db, 330, normalCall)
	q.drain(context.Background())
	b.has(t, 330, 4)
	q.CallerAPI = api
	add(t, db, 1, normalCall)
	for range 2 {
		q.drain(context.Background())
	}
	b.has(t, 331, 5)
	if len(c.events) != 1 || c.events[0].EventID != 331 {
		t.Fatalf("%d events arrived, want only the call taken with sharing on", len(c.events))
	}
}

// When the operator takes the S3 variables out, the calls that are in the
// bucket and wait for CallerAPI go out first, then the new ones.
func TestEventsWaitingFromTheBucketGoOutWithoutIt(t *testing.T) {
	status := http.StatusBadGateway
	c := &collector{refuse: func(int, telemetryRequest) int { return status }}
	q, db, now, b := bucketQueue(t, c)
	add(t, db, 130, normalCall)
	q.drain(context.Background())
	b.has(t, 130, 2)
	q.S3 = nil
	add(t, db, 130, normalCall)
	status = http.StatusOK
	*now = now.Add(time.Hour)
	for range 2 {
		q.drain(context.Background())
	}
	c.inOrder(t, 260)
	b.has(t, 130, 2)
}

// A call that the bridge still carries waits, and goes out behind calls that
// came after it.
func TestCallTheBridgeCarriesGoesOutLater(t *testing.T) {
	c := &collector{}
	q, db, _, b := bucketQueue(t, c)
	carried := normalCall
	carried.CallID = "carried"
	add(t, db, 1, carried)
	add(t, db, 2, normalCall)
	m := store.MediaCall{CallID: carried.CallID, StartedAt: time.Now()}
	var err error
	if m.ID, err = db.InsertMediaCall(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	q.drain(context.Background())
	if len(b.files) != 1 || len(c.events) != 2 {
		t.Fatalf("%d files and %d events while the bridge carries a call, want 1 and 2", len(b.files), len(c.events))
	}
	m.EndMS = 1
	if err := db.UpdateMediaCall(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		q.drain(context.Background())
	}
	b.has(t, 3, 2)
	if len(c.events) != 3 || c.events[2].EventID != 1 {
		t.Fatalf("%d events arrived, want 3 and the carried call last", len(c.events))
	}
}

// A call that the bucket refuses does not go to CallerAPI either.
func TestRefusedFileHoldsItsTelemetry(t *testing.T) {
	c := &collector{}
	q, db, _, b := bucketQueue(t, c)
	add(t, db, 3, normalCall)
	open := q.S3.Endpoint
	q.S3.Endpoint = open + "/%zz" // no URL
	q.drain(context.Background())
	if n := waiting(t, db); n != 3 || len(c.bodies) != 0 {
		t.Fatalf("%d calls wait, %d posts, want 3 and 0", n, len(c.bodies))
	}
	q.S3.Endpoint = open
	q.drain(context.Background())
	b.has(t, 3, 1)
	c.inOrder(t, 3)
}

// fullBucket always has another batch for the bucket and for CallerAPI.
type fullBucket struct{ fullStore }

func (s fullBucket) InBucket(ctx context.Context, limit int) ([]store.Event, error) {
	return s.Unexported(ctx, limit)
}
func (fullBucket) MarkInBucket(context.Context, []int64) error { return nil }

func TestBucketAndCallerAPIHaveALimitEach(t *testing.T) {
	var files, posts countPosts
	q, db, _, _ := bucketQueue(t, &collector{})
	q.Store = fullBucket{fullStore{db, "x"}}
	q.S3.HTTP, q.CallerAPI.HTTP = &http.Client{Transport: &files}, &http.Client{Transport: &posts}
	q.pauseUntil = q.clock().Add(time.Hour)
	q.drain(context.Background())
	if files != maxPostsPerTick || posts != 0 {
		t.Errorf("%d files and %d posts in a pause, want %d and 0", files, posts, maxPostsPerTick)
	}
	q.pauseUntil, files = time.Time{}, 0
	q.drain(context.Background())
	if files != maxPostsPerTick || posts != maxPostsPerTick {
		t.Errorf("%d files and %d posts in one tick, want %d of each", files, posts, maxPostsPerTick)
	}
}

func seedEvents(t *testing.T, n int) store.Store {
	t.Helper()
	db, err := store.OpenSQLite(filepath.Join(t.TempDir(), "q.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	for i := 0; i < n; i++ {
		if _, err := db.Insert(context.Background(), store.Event{ReceivedAt: time.Now(), Action: score.ActionReject, From: "+13125550100", To: "+14155550100", CallID: "c"}); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

// A throttled install waits as long as CallerAPI asks. It does not post
// again on the next tick.
func TestRetryAfterHoldsTheNextPost(t *testing.T) {
	db := seedEvents(t, 10)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	now := time.Date(2026, 10, 21, 12, 0, 0, 0, time.UTC)
	q := &Queue{Store: db, CallerAPI: &CallerAPI{BaseURL: srv.URL, InstallID: "i", Version: "t", HMACKey: []byte("k")}, now: func() time.Time { return now }}
	ctx := context.Background()

	q.drain(ctx)
	if calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1", calls.Load())
	}
	now = now.Add(119 * time.Second)
	q.drain(ctx)
	if calls.Load() != 1 {
		t.Fatal("posted again before Retry-After ran out")
	}
	now = now.Add(30 * time.Second)
	q.drain(ctx)
	if calls.Load() != 2 {
		t.Fatalf("calls = %d after the wait, want 2", calls.Load())
	}
	if left, _ := db.Unexported(ctx, 100); len(left) != 0 {
		t.Fatalf("%d events left after the retry", len(left))
	}
}

// With no Retry-After the wait doubles from one interval and stops at
// maxBackoff, with up to 20% jitter.
func TestBackoffDoublesToTheCap(t *testing.T) {
	q := &Queue{Interval: 30 * time.Second}
	plain := errors.New("connection refused")
	for failures, want := range map[int]time.Duration{1: 30 * time.Second, 2: time.Minute, 3: 2 * time.Minute, 6: maxBackoff, 40: maxBackoff} {
		q.apiFailures = failures
		got := q.backoff(plain)
		if got > want || got < want-want/5 {
			t.Fatalf("failure %d: wait %s, want %s minus up to 20%%", failures, got, want)
		}
	}
	q.apiFailures = 1
	got := q.backoff(&HTTPError{Status: "429 Too Many Requests", RetryAfter: 90 * time.Second})
	if got < 90*time.Second || got > 108*time.Second {
		t.Fatalf("Retry-After 90s gave %s", got)
	}
	got = q.backoff(&HTTPError{Status: "429 Too Many Requests", RetryAfter: 24 * time.Hour})
	if got > maxBackoff+maxBackoff/5 {
		t.Fatalf("Retry-After of a day gave %s, cap is %s", got, maxBackoff)
	}
}

// Clean calls leave the host as hourly counts. Calls with a signal leave
// as rows. The hour is sent once.
func TestCleanCallsTravelAsCounts(t *testing.T) {
	db, err := store.OpenSQLite(filepath.Join(t.TempDir(), "q.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	hour := time.Date(2026, 10, 21, 9, 0, 0, 0, time.UTC)
	insert := func(ev store.Event) {
		t.Helper()
		if ev.ReceivedAt.IsZero() {
			ev.ReceivedAt = hour.Add(10 * time.Minute)
		}
		if ev.Action == "" {
			ev.Action = score.ActionAllow
		}
		if _, err := db.Insert(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 6; i++ {
		insert(store.Event{From: "+13125550100", To: fmt.Sprintf("+1415555010%d", i), CallID: "clean", Direction: "inbound",
			SignerSPC: "567J", SignerName: "Graystone Gateway LLC", Verstat: "TN-Validation-Passed", Fingerprint: "aaaa1111", UserAgent: "Graystone-SBC/1.0",
			Shaken: json.RawMessage(`{"present":true,"verstat":"TN-Validation-Passed"}`)})
	}
	insert(store.Event{From: "+13125550188", To: "+14155550199", Action: score.ActionReject, CallID: "bad"})
	insert(store.Event{From: "+13125550177", To: "+14155550198", Honeypot: true, CallID: "trap"})
	insert(store.Event{From: "+14155550111", To: "+13125550100", Direction: "outbound", CallID: "out"})
	insert(store.Event{From: "+14155550123", To: "+14155550123", CallID: "spoof"})
	insert(store.Event{From: "+13125550166", To: "+14155550197", SignerSPC: "999Z", CallID: "switch",
		Shaken: json.RawMessage(`{"source":"switch","attest":"A"}`)})

	var posts []telemetryRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req telemetryRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		posts = append(posts, req)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	now := hour.Add(2 * time.Hour)
	q := &Queue{Store: db, CallerAPI: &CallerAPI{BaseURL: srv.URL, InstallID: "i", Version: "t", HMACKey: []byte("k")}, now: func() time.Time { return now }}
	q.drain(ctx)

	var rows []string
	rollups := map[string]share.Rollup{}
	for _, p := range posts {
		for _, ev := range p.Events {
			rows = append(rows, ev.CallID+":"+ev.Kind)
		}
		for _, r := range p.Rollups {
			rollups[r.Dim+":"+r.Key] = r
		}
	}
	if strings.Join(rows, ",") != "bad:evidence,trap:evidence" {
		t.Fatalf("rows sent: %v", rows)
	}
	// Six clean calls, the call that shows the subscriber's own number, and
	// the call the switch signed. Not the outbound call.
	if r := rollups["install:"]; r.Calls != 8 || r.Hour != "2026-10-21T09:00:00Z" {
		t.Fatalf("install bucket %+v", r)
	}
	if r := rollups["caller:+13125550100"]; r.Calls != 6 || r.Callees != 6 || r.SPC != "567J" || r.Fingerprint != "aaaa1111" {
		t.Fatalf("caller bucket %+v", r)
	}
	if r := rollups["signer:567J"]; r.Calls != 6 || r.Verified != 6 || r.Label != "Graystone Gateway LLC" {
		t.Fatalf("signer bucket %+v", r)
	}
	if _, ok := rollups["signer:999Z"]; ok {
		t.Fatal("a signer the switch reported was counted")
	}
	for _, key := range []string{"caller:+14155550111", "caller:+14155550123"} {
		if _, ok := rollups[key]; ok {
			t.Fatalf("%s left the host", key)
		}
	}

	posts = nil
	q.drain(ctx)
	if len(posts) != 0 {
		t.Fatalf("the hour was sent again: %d posts", len(posts))
	}

	insert(store.Event{From: "+13125550100", To: "+14155550109", CallID: "late", ReceivedAt: hour.Add(time.Hour + 5*time.Minute)})
	q.CleanEvery = 1
	now = now.Add(time.Hour)
	q.drain(ctx)
	var kinds []string
	for _, p := range posts {
		for _, ev := range p.Events {
			kinds = append(kinds, ev.CallID+":"+ev.Kind)
		}
	}
	if strings.Join(kinds, ",") != "late:sample" {
		t.Fatalf("with every clean call sampled: %v", kinds)
	}
}

// noMark can not read the mark of the next hour while it is down.
type noMark struct {
	store.Store
	down bool
}

func (s *noMark) KVGet(ctx context.Context, key string) (string, error) {
	if s.down && key == kvRollupNext {
		return "", errors.New("no time left")
	}
	return s.Store.KVGet(ctx, key)
}

// Two hours wait after an outage. A failed read of the mark skips neither, and
// it does not send an hour again.
func TestAFailedReadOfTheMarkSkipsNoHour(t *testing.T) {
	ctx := context.Background()
	c := &collector{}
	q, db, now := splitQueue(t, c)
	mark := &noMark{Store: db}
	q.Store = mark
	for hour := range 3 {
		take(t, db, splitHour.Add(time.Duration(hour)*time.Hour))
	}
	q.drain(ctx) // The counts of 9.
	mark.down = true
	q.drain(ctx)
	*now = now.Add(2 * time.Hour)
	q.drain(ctx)
	mark.down = false
	q.drain(ctx)
	// The called numbers are counted over 24 hours.
	if _, counts := c.sent(); !slices.Equal(counts, []string{"21T09 3 4", "21T10 3 8", "21T11 3 12"}) {
		t.Errorf("counts %v arrived, want 9, 10 and 11 once each", counts)
	}
}

// A flagged number travels in the hour's counts, in a row of its own also when
// it has clean calls, so the two never mix.
func TestFlaggedNumbersJoinTheHour(t *testing.T) {
	db, err := store.OpenSQLite(filepath.Join(t.TempDir(), "q.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	hour := time.Date(2026, 10, 21, 9, 0, 0, 0, time.UTC)
	both, only := "+1312"+"5550100", "+1312"+"5550101"
	for i := range 4 {
		if _, err := db.Insert(ctx, store.Event{From: both, To: fmt.Sprintf("+1415"+"555010%d", i), Action: score.ActionAllow, Direction: "inbound", CallID: "c", ReceivedAt: hour.Add(10 * time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	got := map[string]share.Rollup{}
	posts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req telemetryRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		posts++
		for _, x := range req.Rollups {
			k := x.Dim + x.Key
			if x.Flagged > 0 {
				k += " flagged"
			}
			if _, dup := got[k]; dup {
				t.Errorf("two rows for %s", k)
			}
			got[k] = x
		}
	}))
	defer srv.Close()
	q := &Queue{Store: db, CallerAPI: &CallerAPI{BaseURL: srv.URL, InstallID: "i", Version: "t", HMACKey: []byte("k")}, now: func() time.Time { return hour.Add(2 * time.Hour) }}
	q.Flagged = func(h time.Time) []store.RollupRow {
		if !h.Equal(hour) {
			return nil
		}
		row := store.RollupRow{Dim: "caller", Calls: 30, Flagged: 30, Completed: 30, Answered: 9, TalkSeconds: 90, Callees: 28, FirstSeen: hour, LastSeen: hour.Add(50 * time.Minute)}
		a, b := row, row
		a.Key, b.Key = both, only
		return []store.RollupRow{a, b}
	}
	q.drain(ctx)
	if r := got["caller"+both]; r.Calls != 4 || r.Flagged != 0 || r.Callees != 4 {
		t.Errorf("%+v", r)
	}
	if r := got["caller"+both+" flagged"]; r.Calls != 30 || r.Flagged != 30 || r.Callees != 28 || r.FirstSeen != "2026-10-21T09:00:00Z" || r.LastSeen != "2026-10-21T09:50:00Z" {
		t.Errorf("%+v", r)
	}
	if r := got["caller"+only+" flagged"]; r.Calls != 30 || r.Flagged != 30 || r.Answered != 9 || r.TalkSeconds != 90 {
		t.Errorf("%+v", r)
	}
	if r := got["install"]; r.Calls != 4 || r.Flagged != 0 {
		t.Errorf("%+v", r)
	}
	before := posts
	q.drain(ctx)
	if posts != before {
		t.Error("the hour was sent again")
	}
}

func TestRetryAfterHeader(t *testing.T) {
	now := time.Date(2026, 10, 21, 12, 0, 0, 0, time.UTC)
	for in, want := range map[string]time.Duration{
		"":                              0,
		"60":                            time.Minute,
		" 5 ":                           5 * time.Second,
		"-3":                            0,
		"soon":                          0,
		"Wed, 21 Oct 2026 12:02:00 GMT": 2 * time.Minute,
		"Wed, 21 Oct 2026 11:00:00 GMT": 0,
	} {
		if got := retryAfter(in, now); got != want {
			t.Fatalf("retryAfter(%q) = %s, want %s", in, got, want)
		}
	}
}
