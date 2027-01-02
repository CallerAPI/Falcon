package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/callerapi/falcon/internal/score"
)

func call(id string) Event {
	return Event{Action: score.ActionAllow, From: "caller", To: "callee", CallID: id}
}

func walSize(t *testing.T, path string) int64 {
	t.Helper()
	st, err := os.Stat(path + "-wal")
	if err != nil {
		t.Fatal(err)
	}
	return st.Size()
}

// Calls that arrive while a long write has the database are stored after
// it, each with its own id. None gives up.
func TestQueuedCallsWaitForABusyDatabase(t *testing.T) {
	s, _ := openTest(t)
	busy, err := s.db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	const calls = 200
	var mu sync.Mutex
	ids := map[string]int64{}
	var wg sync.WaitGroup
	wg.Add(calls)
	for i := range calls {
		// SQLite takes any text. An odd caller must not cost the others.
		ev := call(fmt.Sprint("busy-", i))
		ev.From = "a\x00b\xff"
		s.Queue(ev, func(ev Event, err error) {
			defer wg.Done()
			mu.Lock()
			defer mu.Unlock()
			if _, twice := ids[ev.CallID]; err != nil || twice {
				t.Errorf("%s: %v, stored twice %v", ev.CallID, err, twice)
			}
			ids[ev.CallID] = ev.ID
		})
		if i%50 == 0 {
			time.Sleep(batchWait + 20*time.Millisecond) // more than one batch
		}
	}
	mu.Lock()
	if len(ids) != 0 {
		t.Errorf("%d calls stored while the connection was taken", len(ids))
	}
	mu.Unlock()
	if err := busy.Close(); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	for callID, id := range ids {
		if ev, err := s.Get(context.Background(), id); err != nil || ev.CallID != callID {
			t.Errorf("id %d is call %q (%v), want %q", id, ev.CallID, err, callID)
		}
	}
}

// The dashboard asks for the calls after the last id it got. A later batch
// that is told first would hide the rest of this one.
func TestQueuedCallsAreToldInOrder(t *testing.T) {
	s, _ := openTest(t)
	var order []string
	late := make(chan struct{})
	s.Queue(call("first"), func(Event, error) {
		order = append(order, "first")
		s.Queue(call("late"), func(Event, error) { order = append(order, "late"); close(late) })
		go s.flush()
		select {
		case <-late:
		case <-time.After(300 * time.Millisecond):
		}
	})
	s.Queue(call("second"), func(Event, error) { order = append(order, "second") })
	s.flush()
	<-late
	if got := strings.Join(order, " "); got != "first second late" {
		t.Errorf("told in the order %s", got)
	}
}

func TestQueuedCallIsFoundByCallID(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	s.Queue(call("read"), func(Event, error) {})
	if _, ok, err := s.EventByCallID(ctx, "read"); !ok || err != nil {
		t.Errorf("EventByCallID: found %v, %v", ok, err)
	}
	s.Queue(call("ended"), func(Event, error) {})
	if ev, err := s.SetOutcome(ctx, "ended", Outcome{Answered: true, DurationS: 7}); err != nil || ev.DurationS == nil || *ev.DurationS != 7 {
		t.Errorf("SetOutcome: %+v, %v", ev, err)
	}
	if _, err := s.SetOutcome(ctx, "unknown", Outcome{}); err == nil {
		t.Error("SetOutcome found a call that does not exist")
	}
}

func TestCloseStoresQueuedCalls(t *testing.T) {
	s, path := openTest(t)
	s.Queue(call("last"), func(_ Event, err error) {
		if err != nil {
			t.Error(err)
		}
	})
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if _, ok, err := again.EventByCallID(context.Background(), "last"); !ok || err != nil {
		t.Errorf("found %v, %v", ok, err)
	}
}

func TestQueueIsBounded(t *testing.T) {
	s, _ := openTest(t)
	s.flushMu.Lock() // the disk does not answer
	for range maxQueue {
		s.Queue(Event{}, func(_ Event, err error) { t.Errorf("a call that fits: %v", err) })
	}
	var got error
	s.Queue(Event{}, func(_ Event, err error) { got = err })
	if !errors.Is(got, errQueueFull) || len(s.queue) != maxQueue {
		t.Errorf("one call too many: %v, %d queued", got, len(s.queue))
	}
	s.queue = nil
	s.flushMu.Unlock()
}

// SQLite's own checkpoint would run inside a commit, so it is off. Falcon's
// must run without being asked, or the WAL grows until the disk is full.
func TestTheWALIsEmptiedInTheBackground(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, path := openTest(t)
		var pages int
		if err := s.db.QueryRow(`PRAGMA wal_autocheckpoint`).Scan(&pages); err != nil || pages != 0 {
			t.Errorf("a commit runs a checkpoint after %d pages, %v", pages, err)
		}
		time.Sleep(time.Second) // the first checkpoint, at the start
		addCall(t, s)
		if walSize(t, path) == 0 {
			t.Fatal("the insert is not in the WAL")
		}
		time.Sleep(checkpointEvery)
		synctest.Wait()
		if n := walSize(t, path); n != 0 {
			t.Errorf("WAL has %d bytes after %s", n, checkpointEvery)
		}
	})
}

// A long write has the connection for one second around every round. The WAL
// must still be emptied, or it grows as long as that goes on. When it can
// not be emptied, the log says why the disk fills.
func TestTheWALIsEmptiedUnderLongWrites(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var out strings.Builder
		log.SetOutput(&out)
		defer log.SetOutput(os.Stderr)
		s, path := openTest(t)
		write := func(d time.Duration) {
			conn, err := s.db.Conn(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			time.Sleep(d)
			_ = conn.Close()
		}
		time.Sleep(time.Second)
		addCall(t, s)
		for range 4 {
			time.Sleep(checkpointEvery - 2*time.Second)
			write(2 * time.Second)
		}
		synctest.Wait()
		if n := walSize(t, path); n != 0 || out.Len() != 0 {
			t.Errorf("WAL has %d bytes after four rounds, log %q", n, out.String())
		}
		write(70 * time.Second)
		synctest.Wait()
		if n := strings.Count(out.String(), "not emptied for a minute"); n != 1 {
			t.Errorf("%d warnings after 70 seconds: %q", n, out.String())
		}
	})
}

// A backup reads the file for minutes, and the WAL can not be emptied then.
// A checkpoint must not keep the connection of the new calls until it ends.
func TestCheckpointDoesNotWaitForAnotherProgram(t *testing.T) {
	s, path := openTest(t)
	s.stopCheckpoints()
	other, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	backup, err := other.Begin()
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err := backup.QueryRow(`SELECT COUNT(*) FROM events`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	addCall(t, s)
	start := time.Now()
	if emptied, err := s.checkpoint(context.Background(), checkpointWait); emptied || err != nil {
		t.Errorf("while the backup reads: emptied %v, %v", emptied, err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("new calls waited %s for the backup", d)
	}
	if err := s.db.QueryRow(`PRAGMA busy_timeout`).Scan(&n); err != nil || n != 5000 {
		t.Errorf("a write now waits %d ms for another program, %v", n, err)
	}
	_ = backup.Rollback()
	if emptied, err := s.checkpoint(context.Background(), checkpointWait); !emptied || err != nil || walSize(t, path) != 0 {
		t.Errorf("after the backup: emptied %v, WAL %d bytes, %v", emptied, walSize(t, path), err)
	}
}

// A caller that gives up gets its answer then, not when the database is
// free again.
func TestReadOfAQueuedCallKeepsTheTimeLimit(t *testing.T) {
	s, _ := openTest(t)
	busy, err := s.db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(3*time.Second, func() { _ = busy.Close() })
	s.Queue(call("queued"), func(Event, error) {})
	start := time.Now()
	err = soon(func(ctx context.Context) error { _, _, err := s.EventByCallID(ctx, "queued"); return err })
	if d := time.Since(start); d > 2*time.Second || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("came back after %s with %v", d, err)
	}
	if err := busy.Close(); err != nil {
		t.Error(err)
	}
}

// The checkpoint has the report connection. While a long write has the
// other one, it must give the reports theirs back.
func TestCheckpointDoesNotWaitForALongWrite(t *testing.T) {
	s, _ := openTest(t)
	s.stopCheckpoints()
	addCall(t, s)
	hold(t, s.db, "BEGIN IMMEDIATE", "UPDATE events SET risk_score = 1")
	start := time.Now()
	if _, err := s.checkpoint(context.Background(), checkpointWait); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("the checkpoint kept the report connection for %s", d)
	}
}
