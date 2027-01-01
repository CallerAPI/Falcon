package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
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
	for _, q := range []string{sums, last} {
		rows, err := s.calls.Query("EXPLAIN QUERY PLAN "+q, "caller", 0)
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

func TestReadsUseTheFileAfterReplaceFile(t *testing.T) {
	s, _ := openTest(t)
	other, src := openTest(t)
	addCall(t, other)
	if err := other.Close(); err != nil {
		t.Fatal(err)
	}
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
