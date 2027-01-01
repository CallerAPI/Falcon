package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/callerapi/falcon/internal/score"
)

func openTest(t *testing.T) (*SQLite, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "falcon.db")
	s, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, path
}

func addCall(t *testing.T, s *SQLite) {
	t.Helper()
	if _, err := s.Insert(context.Background(), Event{Action: score.ActionAllow, From: "caller", To: "callee", Customer: "acme"}); err != nil {
		t.Fatal(err)
	}
}

// hold keeps the one connection of a pool inside a transaction, as a long
// report or a slow insert does.
func hold(t *testing.T, pool *sql.DB, stmts ...string) {
	t.Helper()
	conn, err := pool.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = conn.ExecContext(context.Background(), "ROLLBACK")
		_ = conn.Close()
	})
	for _, q := range stmts {
		if _, err := conn.ExecContext(context.Background(), q); err != nil {
			t.Fatal(err)
		}
	}
}

func soon(f func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	return f(ctx)
}

func TestReportsUseTheirOwnConnection(t *testing.T) {
	s, _ := openTest(t)
	s.stopCheckpoints()
	addCall(t, s)
	hold(t, s.db)
	for range s.calls.Stats().MaxOpenConnections {
		hold(t, s.calls)
	}
	from, to := time.Now().Add(-time.Hour), time.Now().Add(time.Minute)
	for name, report := range map[string]func(context.Context) error{
		"Stats":         func(ctx context.Context) error { _, err := s.Stats(ctx, from, to); return err },
		"Parties":       func(ctx context.Context) error { _, err := s.Parties(ctx, "customer", from, to, 0); return err },
		"Suspects":      func(ctx context.Context) error { _, err := s.Suspects(ctx, from, to, "", 0); return err },
		"Query":         func(ctx context.Context) error { _, err := s.Query(ctx, Filter{}); return err },
		"Latency":       func(ctx context.Context) error { _, err := s.Latency(ctx, from, to); return err },
		"FleetPending":  func(ctx context.Context) error { _, err := s.FleetPending(ctx, 0); return err },
		"AuditLog":      func(ctx context.Context) error { _, err := s.AuditLog(ctx, 0); return err },
		"Alerts":        func(ctx context.Context) error { _, err := s.Alerts(ctx, 0); return err },
		"ComplianceLog": func(ctx context.Context) error { _, err := s.ComplianceLog(ctx, 0); return err },
	} {
		// The connections are taken until the test ends, so a report that waits
		// fails with any limit. A busy machine needs a long one.
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if err := report(ctx); err != nil {
			t.Errorf("%s waits: %v", name, err)
		}
		cancel()
	}
}

// Calls come in bursts. A connection that closes after each burst costs the
// next one a read of the whole schema.
func TestCallConnectionsStayOpen(t *testing.T) {
	s, _ := openTest(t)
	most := s.calls.Stats().MaxOpenConnections
	var conns []*sql.Conn
	for range most {
		conn, err := s.calls.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, conn)
	}
	for _, conn := range conns {
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if n := s.calls.Stats().Idle; n != most {
		t.Errorf("%d of %d connections stay open", n, most)
	}
}

func TestCallsDoNotWaitForReportsOrInserts(t *testing.T) {
	s, _ := openTest(t)
	addCall(t, s)
	hour := time.Now().Add(-time.Hour)
	hold(t, s.reports, "BEGIN", "SELECT COUNT(*) FROM events")
	addCall(t, s)
	hold(t, s.db, "BEGIN IMMEDIATE", "UPDATE events SET risk_score = 1")
	for name, read := range map[string]func(context.Context) error{
		"CallerActivity": func(ctx context.Context) error {
			a, err := s.CallerActivity(ctx, "caller", hour)
			if err == nil && a.Calls != 2 {
				t.Errorf("CallerActivity: %d calls, want 2", a.Calls)
			}
			return err
		},
		"SamplesSince": func(ctx context.Context) error { _, err := s.SamplesSince(ctx, hour, "acme"); return err },
		"Customers":    func(ctx context.Context) error { _, err := s.Customers(ctx); return err },
		"Customer":     func(ctx context.Context) error { _, _, err := s.Customer(ctx, "acme"); return err },
		"LastAlert":    func(ctx context.Context) error { _, _, err := s.LastAlert(ctx, "key"); return err },
		"KVGet":        func(ctx context.Context) error { _, err := s.KVGet(ctx, "key"); return err },
		"Rules":        func(ctx context.Context) error { _, err := s.Rules(ctx); return err },
		"Routes":       func(ctx context.Context) error { _, err := s.Routes(ctx); return err },
		"Upstreams":    func(ctx context.Context) error { _, err := s.Upstreams(ctx); return err },
		"Upstream":     func(ctx context.Context) error { _, _, err := s.Upstream(ctx, 1); return err },
		"LiveCalls":    func(ctx context.Context) error { _, err := s.LiveCalls(ctx); return err },
	} {
		if err := soon(read); err != nil {
			t.Errorf("%s waits: %v", name, err)
		}
	}
}

func TestSamplesSinceUsesThePartialIndexes(t *testing.T) {
	s, _ := openTest(t)
	for customer, index := range map[string]string{"": "events_sampled ", "acme": "events_sampled_customer "} {
		q, args := samplesQuery(time.Now(), customer)
		var id, parent, unused int
		var plan string
		if err := s.calls.QueryRow("EXPLAIN QUERY PLAN "+q, args...).Scan(&id, &parent, &unused, &plan); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(plan, index) {
			t.Errorf("customer %q: %s, want %s", customer, plan, index)
		}
	}
}

// The filter looks for a clip of every call it passes. Without the index each
// look reads all clips.
func TestRecordedFilterDoesNotReadEveryClip(t *testing.T) {
	s, _ := openTest(t)
	q, args := queryFor(Filter{Recorded: true})
	if plan := planOf(t, s, q, args...); !strings.Contains(plan, "voice_samples_call_id") || strings.Contains(plan, "SCAN vs") {
		t.Errorf("plan:\n%s", plan)
	}
}

// Every INVITE reads the caller's last hour. From the index alone that is a
// few pages. With the rows it is a page for every call, and on a busy
// host the four connections do not keep up.
func TestCallerActivityReadsOnlyTheIndex(t *testing.T) {
	s, _ := openTest(t)
	sums, last := activityQueries("from_num")
	for q, args := range map[string][]any{sums: {"caller", 0, -1}, last: {"caller", 0}} {
		rows, err := s.calls.Query("EXPLAIN QUERY PLAN "+q, args...)
		if err != nil {
			t.Fatal(err)
		}
		var plan strings.Builder
		for rows.Next() {
			var id, parent, unused int
			var step string
			if err := rows.Scan(&id, &parent, &unused, &step); err != nil {
				t.Fatal(err)
			}
			plan.WriteString(step + "\n")
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(plan.String(), "USING COVERING INDEX events_caller ") {
			t.Errorf("%s\nplan: %s", q, plan.String())
		}
	}
	if a, err := s.CallerActivity(context.Background(), "nobody", time.Now()); err != nil || a.Calls != 0 {
		t.Errorf("a caller without calls: %+v, %v", a, err)
	}
}

// addCalls stores n calls of "caller", each to a number of its own.
func addCalls(t *testing.T, s *SQLite, n int) {
	t.Helper()
	if _, err := s.db.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?), old(calls) AS (SELECT COUNT(*) FROM events)
INSERT INTO events (received_at, received_unix, action, risk_score, from_num, to_num, reasons, customer)
SELECT '', ?, 'allow', 0, 'caller', calls + i, '[]', 'acme' FROM n, old`, n, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
}

// wantCalls fails when a call of "caller" does not see n calls at once.
func wantCalls(t *testing.T, s *SQLite, n int) {
	t.Helper()
	if err := soon(func(ctx context.Context) error {
		a, err := s.CallerActivity(ctx, "caller", time.Now().Add(-time.Hour))
		if err == nil && (a.Calls != n || a.DistinctCallees != n || len(a.LastCallees) != min(n, 8)) {
			t.Errorf("%+v, want %d calls", a, n)
		}
		return err
	}); err != nil {
		t.Errorf("want %d calls: %v", n, err)
	}
}

// holdAll takes all connections of a pool. A read on it then lasts until they
// are given back.
func holdAll(t *testing.T, pool *sql.DB) (giveBack func()) {
	t.Helper()
	var conns []*sql.Conn
	for range pool.Stats().MaxOpenConnections {
		conn, err := pool.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, conn)
	}
	return func() {
		for _, conn := range conns {
			_ = conn.Close()
		}
	}
}

// A number that calls a lot is counted once for all its calls. With a count for
// each call it takes all connections from the other callers. The clock is not
// real, so a count lasts exactly as long as its connections are held.
func TestBusyCallerIsCountedOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := openTest(t)
		addCalls(t, s, busyCalls-2)
		wantCalls(t, s, busyCalls-2)
		addCalls(t, s, 1)
		wantCalls(t, s, busyCalls-1)

		// The first two calls that see 1,000 calls come at the same moment. Both
		// wait for one count, and only as long as they have time. The count goes
		// on without the call that started it, on connections of its own.
		addCalls(t, s, 1)
		calls, counts := holdAll(t, s.calls), holdAll(t, s.counts)
		waited := s.counts.Stats().WaitCount
		for range 2 {
			go func() {
				if err := soon(func(ctx context.Context) error {
					_, err := s.CallerActivity(ctx, "caller", time.Now().Add(-time.Hour))
					return err
				}); !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("a call without time: %v", err)
				}
			}()
		}
		synctest.Wait()
		calls()
		synctest.Wait()
		if n := s.counts.Stats().WaitCount - waited; n != 1 {
			t.Errorf("%d counts for two calls", n)
		}
		time.Sleep(3 * time.Second)
		counts()
		synctest.Wait()
		wantCalls(t, s, busyCalls)

		// That count took 3 seconds, so the next one starts 30 seconds later. The
		// calls get the last count until the new one is there.
		addCalls(t, s, 1)
		time.Sleep(30*time.Second - 1)
		wantCalls(t, s, busyCalls)
		if a, err := s.CustomerActivity(t.Context(), "acme", time.Now().Add(-time.Hour)); err != nil || a.Calls != busyCalls+1 {
			t.Errorf("customer: %+v, %v", a, err)
		}
		counts = holdAll(t, s.counts)
		time.Sleep(time.Second / 2)
		wantCalls(t, s, busyCalls)
		counts()
		synctest.Wait()
		wantCalls(t, s, busyCalls+1)

		// That one took half a second. The next one still waits for busyFor.
		addCalls(t, s, 1)
		time.Sleep(busyFor - 1)
		wantCalls(t, s, busyCalls+1)
		time.Sleep(1)
		synctest.Wait()
		wantCalls(t, s, busyCalls+2)

		// When the number stops calling, its count goes away.
		time.Sleep(2 * busyFor)
		synctest.Wait()
		if _, ok := s.busy.Load("caller"); ok {
			t.Error("the count stays after the last call")
		}
		addCalls(t, s, 1)
		wantCalls(t, s, busyCalls+3)

		// The next count is of its own last hour. With few calls left there, the
		// number is counted for each call again.
		if _, err := s.db.Exec(`UPDATE events SET received_unix = ? WHERE id > 5`, time.Now().Add(busyFor/2-time.Hour).Unix()); err != nil {
			t.Fatal(err)
		}
		time.Sleep(busyFor)
		synctest.Wait()
		wantCalls(t, s, 5)
		addCalls(t, s, 1)
		wantCalls(t, s, 6)

		// A count that fails is not kept, and neither is the one before it.
		addCalls(t, s, busyCalls)
		wantCalls(t, s, busyCalls+6)
		_ = s.counts.Close()
		wantCalls(t, s, busyCalls+6)
		time.Sleep(busyFor)
		synctest.Wait()
		for range 2 {
			if a, err := s.CallerActivity(t.Context(), "caller", time.Now().Add(-time.Hour)); err == nil {
				t.Errorf("no error from a closed database: %+v", a)
			}
			synctest.Wait()
			if _, ok := s.busy.Load("caller"); ok {
				t.Error("a count that failed is kept")
			}
		}
	})
}

// The count of a busy number belongs to the file it was made from.
func TestReplaceFileDropsTheCounts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := openTest(t)
		other, src := openTest(t)
		addCalls(t, other, busyCalls+1)
		if err := other.Close(); err != nil {
			t.Fatal(err)
		}
		addCalls(t, s, busyCalls)
		wantCalls(t, s, busyCalls)
		time.Sleep(busyFor / 2)
		if err := s.ReplaceFile(src); err != nil {
			t.Fatal(err)
		}
		wantCalls(t, s, busyCalls+1)
		// The old count would be made again now. It must leave the new one alone.
		kept, _ := s.busy.Load("caller")
		time.Sleep(busyFor / 2)
		synctest.Wait()
		if now, _ := s.busy.Load("caller"); now != kept {
			t.Error("the count of the old file replaces or removes the new one")
		}
		time.Sleep(3 * busyFor)
		if _, ok := s.busy.Load("caller"); ok {
			t.Error("the count stays after the last call")
		}
	})
}

func TestReadsUseTheFileAfterReplaceFile(t *testing.T) {
	s, _ := openTest(t)
	other, src := openTest(t)
	addCall(t, other)
	if err := other.Close(); err != nil {
		t.Fatal(err)
	}
	// SQLite reads the path as an address, where # % and ? have a meaning.
	odd := filepath.Join(filepath.Dir(src), "demo #1 %41?.db")
	if err := os.Rename(src, odd); err != nil {
		t.Fatal(err)
	}
	src = odd
	ctx, hour := context.Background(), time.Now().Add(-time.Hour)
	count := func() (int, int) {
		a, _ := s.CallerActivity(ctx, "caller", hour)
		st, err := s.Stats(ctx, hour, time.Now().Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		return a.Calls, st.Total
	}
	if a, b := count(); a != 0 || b != 0 {
		t.Fatalf("before: %d and %d calls", a, b)
	}
	// With -race: a call is scored and a page is open while the file changes.
	busy, stop := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() {
		for busy.Err() == nil {
			if _, err := s.CallerActivity(ctx, "caller", hour); err != nil {
				t.Error(err)
			}
		}
	})
	s.scrubbed.Store(1)
	if err := s.ReplaceFile(src); err != nil {
		t.Fatal(err)
	}
	stop()
	wg.Wait()
	if s.scrubbed.Load() != 0 {
		t.Error("the clean-up skips calls of the new file")
	}
	if a, b := count(); a != 1 || b != 1 {
		t.Errorf("after: call read sees %d calls, report %d, want 1", a, b)
	}
	if err := s.ReplaceFile(src + ".missing"); err == nil {
		t.Error("no error for a file that does not exist")
	}
	addCall(t, s)
	if a, b := count(); a != 2 || b != 2 {
		t.Errorf("after a failure: call read sees %d calls, report %d, want 2", a, b)
	}
}
