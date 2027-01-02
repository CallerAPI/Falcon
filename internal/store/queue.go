package store

import (
	"context"
	"errors"
	"log"
	"time"
)

// batchWait is how long a call waits for others before it is stored. The
// indexes make one call write about 20 pages. Twenty calls in one
// transaction share most of them and write about 4 pages each.
const batchWait = 50 * time.Millisecond

// maxQueue bounds the memory while the disk does not answer. It holds 50
// seconds at 400 calls a second.
const maxQueue = 20000

// checkpointEvery is how often the WAL goes into the database.
const checkpointEvery = 5 * time.Second

// checkpointWait is how long a checkpoint first waits for a long write. Each
// round in vain doubles it.
const checkpointWait = 200 * time.Millisecond

var errQueueFull = errors.New("too many calls wait for the database")

type queued struct {
	ev   Event
	done func(Event, error)
}

// Queue stores an event together with the others that arrive within
// batchWait, then calls done with the stored event and its id. Queue itself
// never waits for the database.
func (s *SQLite) Queue(ev Event, done func(Event, error)) {
	s.queueMu.Lock()
	n := len(s.queue)
	if n < maxQueue {
		s.queue = append(s.queue, queued{ev, done})
	}
	s.queueMu.Unlock()
	switch n {
	case 0:
		time.AfterFunc(batchWait, s.flush)
	case maxQueue:
		done(ev, errQueueFull)
	}
}

// flush stores what is queued and returns when it is stored. Only one runs
// at a time, so all calls that arrive while the database is busy go into
// the next transaction together, and done runs in the order of the ids. The
// dashboard takes the last id it got for the newest one.
func (s *SQLite) flush() {
	s.flushMu.Lock()
	defer s.flushMu.Unlock()
	s.queueMu.Lock()
	batch := s.queue
	s.queue = nil
	s.queueMu.Unlock()
	err := s.insertBatch(batch)
	for _, q := range batch {
		if err != nil {
			q.ev.ID = 0
		}
		q.done(q.ev, err)
	}
}

// flushFor is flush for a caller that waits no longer than its ctx.
func (s *SQLite) flushFor(ctx context.Context) error {
	stored := make(chan struct{})
	go func() { s.flush(); close(stored) }()
	select {
	case <-stored:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *SQLite) insertBatch(batch []queued) error {
	if len(batch) == 0 {
		return nil
	}
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for i := range batch {
		if batch[i].ev.ID, err = s.insertEvent(ctx, tx, batch[i].ev); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// checkpoints runs until ctx ends. SQLite would do this itself inside a
// commit, but then calls wait for the disk: once a report has let the WAL
// grow, every commit copies it and syncs twice.
func (s *SQLite) checkpoints(ctx context.Context) {
	t := time.NewTicker(checkpointEvery)
	defer t.Stop()
	wait, emptied := checkpointWait, time.Now()
	for {
		ok, err := s.checkpoint(ctx, wait)
		if err != nil && ctx.Err() == nil {
			log.Printf("falcon checkpoint: %v", err)
		}
		// A long write must not win every round, or the WAL grows with it.
		wait = min(2*wait, checkpointEvery)
		if ok {
			wait, emptied = checkpointWait, time.Now()
		} else if time.Since(emptied) > time.Minute {
			log.Printf("falcon checkpoint: the -wal file of the database was not emptied for a minute and grows. Another program, such as a backup, or a long write holds it.")
			emptied = time.Now()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// checkpoint copies the WAL into the database and empties it. That only
// works while no report reads, so it takes the report connection, which a
// long report gives back after each statement. It reports whether the WAL is
// empty.
func (s *SQLite) checkpoint(ctx context.Context, wait time.Duration) (bool, error) {
	reports, err := s.reports.Conn(ctx)
	if err != nil {
		return false, err
	}
	defer reports.Close()
	// Most of the work is here, and calls are stored meanwhile.
	if _, err := reports.ExecContext(ctx, `PRAGMA wal_checkpoint(PASSIVE)`); err != nil {
		return false, err
	}
	// The little that is left needs the write connection. When a long write
	// has it, the next round tries again, so that reports do not wait.
	free, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	db, err := s.db.Conn(free)
	if err != nil {
		return false, nil
	}
	defer db.Close()
	// New calls wait now. Another program that reads the file can take
	// minutes, so SQLite waits for it only a moment.
	if _, err := db.ExecContext(ctx, `PRAGMA busy_timeout(200)`); err != nil {
		return false, err
	}
	defer db.ExecContext(context.WithoutCancel(ctx), `PRAGMA busy_timeout(5000)`)
	var busy, pages, copied int
	err = db.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &pages, &copied)
	return err == nil && busy == 0, err
}
