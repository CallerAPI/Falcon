package export

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"slices"
	"strconv"
	"time"

	"github.com/callerapi/falcon/internal/share"
	"github.com/callerapi/falcon/internal/store"
)

// Queue drains unexported events to S3 and/or CallerAPI. Each has its own mark,
// so a host that can not reach CallerAPI still fills its bucket.
type Queue struct {
	Store          store.Store
	S3             *S3
	CallerAPI      *CallerAPI
	CallerAPIReady func(context.Context) bool
	Interval       time.Duration
	// CleanEvery sends one clean inbound call in N in full as a sample.
	// Zero sends none. Every clean call is counted in the hourly rollup.
	CleanEvery int
	// Flagged returns the bad calling numbers of customers at review or act
	// in the hour that starts at the given time. Nil has none.
	Flagged func(hour time.Time) []store.RollupRow

	// cutoff is the last call that was taken before sharing came on again.
	// CallerAPI never gets the calls up to it.
	cutoff      int64
	apiFailures int
	// pauseUntil holds the next CallerAPI attempt after a failure.
	pauseUntil time.Time
	now        func() time.Time
}

// batchSize is one export call. maxPostsPerTick bounds one tick, so a
// carrier ingress at tens of calls a second drains between ticks instead
// of falling behind by a fixed 100 events every 30 s. A batch is one post,
// or several when its calls are large. maxBackoff caps the wait after
// failed posts.
const (
	batchSize       = 100
	maxPostsPerTick = 50
	maxBackoff      = 15 * time.Minute
	defaultInterval = 30 * time.Second
)

// An hour of clean calls is sent once, rollupDelay after it ends, so the
// outcomes of calls that ended late are in. A caller needs minCallerCalls
// clean calls in the hour to get its own row. CallerAPI takes at most
// maxRollupsPerPost rows in one post and keeps 7 days.
const (
	rollupDelay       = 10 * time.Minute
	minCallerCalls    = 3
	maxRollupsPerPost = 5000
	rollupMaxAge      = 7 * 24 * time.Hour
	kvRollupNext      = "telemetry_rollup_next"
	kvSharingWasOff   = "telemetry_was_off"
	kvCutoff          = "telemetry_cutoff"
)

// Start drains in the background until ctx ends. Falcon must take no call
// before it returns.
func (q *Queue) Start(ctx context.Context) error {
	if err := q.noteSharing(ctx); err != nil {
		return err
	}
	go q.run(ctx)
	return nil
}

// noteSharing leaves a note when sharing is off. The next start with sharing on
// finds it and sets the cutoff. The hour in which that happens is not counted,
// because the numbers from Flagged have no call id.
func (q *Queue) noteSharing(ctx context.Context) error {
	if q.CallerAPI == nil {
		return q.Store.KVSet(ctx, kvSharingWasOff, "1")
	}
	off, err := q.Store.KVGet(ctx, kvSharingWasOff)
	if err != nil {
		return err
	}
	if off != "" {
		last, err := q.Store.Recent(ctx, 1)
		if err != nil {
			return err
		}
		var id int64
		if len(last) > 0 {
			id = last[0].ID
		}
		for _, kv := range [][2]string{
			{kvCutoff, strconv.FormatInt(id, 10)},
			{kvRollupNext, q.clock().UTC().Truncate(time.Hour).Add(time.Hour).Format(time.RFC3339)},
			{kvSharingWasOff, ""}, // Last, so that a stop in between repeats all of it.
		} {
			if err := q.Store.KVSet(ctx, kv[0], kv[1]); err != nil {
				return err
			}
		}
	}
	v, err := q.Store.KVGet(ctx, kvCutoff)
	if err != nil || v == "" {
		return err
	}
	q.cutoff, err = strconv.ParseInt(v, 10, 64)
	return err
}

func (q *Queue) run(ctx context.Context) {
	if q.Interval <= 0 {
		q.Interval = defaultInterval
	}
	t := time.NewTicker(q.Interval)
	defer t.Stop()
	q.drain(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			q.drain(ctx)
		}
	}
}

// drain fills the bucket, then posts to CallerAPI, each until its backlog is
// below one batch or its per-tick cap is reached. Then it sends the hours of
// clean calls that are ready. A failure ends that step; the next tick retries.
func (q *Queue) drain(ctx context.Context) {
	defer q.sendRollups(ctx)
	for _, flush := range []func(context.Context) (int, int){q.flushS3, q.flushCallerAPI} {
		for posts := 0; posts < maxPostsPerTick && ctx.Err() == nil; {
			n, sent := flush(ctx)
			if n < batchSize {
				break
			}
			posts += max(sent, 1)
		}
	}
}

// flushS3 writes one batch to the bucket and returns how many events it marked
// and how many files it wrote. A pause of CallerAPI does not hold it. Fewer
// events than batchSize means that no more wait or that the export failed.
func (q *Queue) flushS3(ctx context.Context) (marked, files int) {
	if !q.S3.Enabled() {
		return 0, 0
	}
	events, err := q.Store.Unexported(ctx, batchSize)
	if err != nil || len(events) == 0 {
		return 0, 0
	}
	if err := q.putS3(ctx, events); err != nil {
		log.Printf("falcon export s3: %v", err)
		return 0, 0
	}
	if q.sharing(ctx) {
		return mark(ctx, q.Store.MarkInBucket, events), 1
	}
	return mark(ctx, q.Store.MarkExported, events), 1
}

// flushCallerAPI posts one batch and returns how many events it marked and how
// many posts CallerAPI took. With a bucket it takes only what is in there.
func (q *Queue) flushCallerAPI(ctx context.Context) (marked, posts int) {
	if !q.sharing(ctx) || q.clock().Before(q.pauseUntil) {
		return 0, 0
	}
	events, err := q.Store.InBucket(ctx, batchSize)
	if err == nil && len(events) == 0 && !q.S3.Enabled() {
		events, err = q.Store.Unexported(ctx, batchSize)
	}
	if err != nil || len(events) == 0 {
		return 0, 0
	}
	for i := range events {
		if !events[i].Sampled {
			continue
		}
		if v, ok, err := q.Store.VoiceSampleForEvent(ctx, events[i].ID); err == nil && ok && v.Category != "" {
			events[i].VoiceCategory, events[i].VoiceScore = v.Category, v.Score
		}
	}
	for b := q.classify(events); len(b.Events) > 0; posts++ {
		n, err := q.CallerAPI.Send(ctx, b)
		if err != nil {
			q.fail(err, fmt.Sprintf("%d events in this batch", len(b.Events)))
			// Only the events before the first one not sent are done.
			events = events[:slices.IndexFunc(events, func(ev store.Event) bool { return ev.ID == b.Events[0].ID })]
			break
		}
		q.recovered()
		b.Events, b.Kinds = b.Events[n:], b.Kinds[n:]
	}
	return mark(ctx, q.Store.MarkExported, events), posts
}

func (q *Queue) sharing(ctx context.Context) bool {
	return q.CallerAPI.Enabled() && (q.CallerAPIReady == nil || q.CallerAPIReady(ctx))
}

// mark returns how many events it marked: all or none.
func mark(ctx context.Context, as func(context.Context, []int64) error, events []store.Event) int {
	ids := make([]int64, len(events))
	for i, ev := range events {
		ids[i] = ev.ID
	}
	if err := as(ctx, ids); err != nil {
		log.Printf("falcon export mark: %v", err)
		return 0
	}
	return len(events)
}

// classify keeps each call with a signal as an evidence row and one clean
// inbound call in CleanEvery as a sample. The other clean calls travel in
// the hourly rollup. A clean outbound call is never sent, and neither is a call
// up to the cutoff.
func (q *Queue) classify(events []store.Event) Batch {
	var b Batch
	for _, ev := range events {
		switch {
		case ev.ID <= q.cutoff:
		case share.Evidence(ev):
			b.Events, b.Kinds = append(b.Events, ev), append(b.Kinds, share.KindEvidence)
		case q.CleanEvery > 0 && ev.Direction != "outbound" && ev.ID%int64(q.CleanEvery) == 0:
			b.Events, b.Kinds = append(b.Events, ev), append(b.Kinds, share.KindSample)
		}
	}
	return b
}

// sendRollups sends every hour of clean calls that is ready and not sent.
// A resent hour replaces the stored one, so a failure only means a retry.
func (q *Queue) sendRollups(ctx context.Context) {
	if !q.sharing(ctx) || q.clock().Before(q.pauseUntil) {
		return
	}
	now := q.clock().UTC()
	ready := now.Add(-time.Hour - rollupDelay).Truncate(time.Hour)
	next := ready
	v, err := q.Store.KVGet(ctx, kvRollupNext)
	if err != nil {
		log.Printf("falcon telemetry: read rollup mark: %v", err)
		return
	}
	if v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			next = t.UTC()
		}
	}
	if floor := now.Add(-rollupMaxAge).Truncate(time.Hour).Add(time.Hour); next.Before(floor) {
		next = floor
	}
	for !next.After(ready) {
		rows, err := q.Store.CleanRollups(ctx, next, next.Add(time.Hour), minCallerCalls, q.cutoff)
		if err != nil {
			log.Printf("falcon telemetry: rollup %s: %v", next.Format(time.RFC3339), err)
			return
		}
		if q.Flagged != nil {
			rows = append(rows, q.Flagged(next)...)
		}
		wire := wireRollups(next, rows)
		for len(wire) > 0 {
			n := rollupsPerPost(wire)
			if _, err := q.CallerAPI.Send(ctx, Batch{Rollups: wire[:n]}); err != nil {
				q.fail(err, "rollup of "+next.Format("2006-01-02 15:00"))
				return
			}
			wire = wire[n:]
		}
		q.recovered()
		next = next.Add(time.Hour)
		if err := q.Store.KVSet(ctx, kvRollupNext, next.Format(time.RFC3339)); err != nil {
			log.Printf("falcon telemetry: rollup mark: %v", err)
			return
		}
	}
}

// rollupsPerPost is how many rows, from the first, one post takes: at most
// maxRollupsPerPost, and maxPostBytes of encoded data. A label of 255 bytes
// can be 1,530 in JSON.
func rollupsPerPost(rows []share.Rollup) int {
	rows = rows[:min(len(rows), maxRollupsPerPost)]
	size := 1024
	for i, r := range rows {
		raw, _ := json.Marshal(r)
		if size += len(raw) + 1; size > maxPostBytes && i > 0 {
			return i
		}
	}
	return len(rows)
}

func wireRollups(hour time.Time, rows []store.RollupRow) []share.Rollup {
	out := make([]share.Rollup, 0, len(rows))
	stamp := func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.UTC().Format(time.RFC3339)
	}
	for _, r := range rows {
		out = append(out, share.Rollup{
			Hour: hour.UTC().Format(time.RFC3339), Dim: r.Dim, Key: r.Key, Label: share.SafeLabel(r.Label), SPC: r.SPC, Fingerprint: r.Fingerprint,
			Calls: r.Calls, Verified: r.Verified, Completed: r.Completed, Answered: r.Answered, TalkSeconds: r.TalkSeconds, Callees: r.Callees, Flagged: r.Flagged,
			FirstSeen: stamp(r.FirstSeen), LastSeen: stamp(r.LastSeen),
		})
	}
	return out
}

// fail pauses CallerAPI posts. An offline or air-gapped install would
// otherwise log on every attempt for the life of the process.
func (q *Queue) fail(err error, what string) {
	q.apiFailures++
	wait := q.backoff(err)
	q.pauseUntil = q.clock().Add(wait)
	if q.apiFailures == 1 || q.apiFailures%20 == 0 {
		log.Printf("falcon telemetry: %v (%d attempts, %s, next attempt in %s)", err, q.apiFailures, what, wait.Round(time.Second))
	}
}

func (q *Queue) recovered() {
	if q.apiFailures > 0 {
		log.Printf("falcon telemetry: reachable again after %d attempts", q.apiFailures)
		q.apiFailures = 0
	}
}

// backoff is the wait before the next CallerAPI attempt. A Retry-After from
// the server wins. Otherwise the wait doubles from one interval up to
// maxBackoff. Jitter keeps a fleet of installs from retrying in step.
func (q *Queue) backoff(err error) time.Duration {
	var he *HTTPError
	if errors.As(err, &he) && he.RetryAfter > 0 {
		wait := min(he.RetryAfter, maxBackoff)
		return wait + time.Duration(rand.Int64N(int64(wait/5)+1))
	}
	wait := q.Interval
	if wait <= 0 {
		wait = defaultInterval
	}
	for i := 1; i < q.apiFailures && wait < maxBackoff; i++ {
		wait *= 2
	}
	wait = min(wait, maxBackoff)
	return wait - time.Duration(rand.Int64N(int64(wait/5)+1))
}

func (q *Queue) clock() time.Time {
	if q.now != nil {
		return q.now()
	}
	return time.Now()
}

func (q *Queue) putS3(ctx context.Context, events []store.Event) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, ev := range events {
		if err := enc.Encode(ev); err != nil {
			return err
		}
	}
	now := q.clock().UTC()
	// One tick writes several files in the same second.
	key := now.Format("dt=2006-01-02/hour=15/") + now.Format("20060102T150405") + fmt.Sprintf("-%016x.jsonl", rand.Uint64())
	return q.S3.Put(ctx, key, buf.Bytes(), "application/x-ndjson")
}
