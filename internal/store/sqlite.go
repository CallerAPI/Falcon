package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/callerapi/falcon/internal/lists"
	"github.com/callerapi/falcon/internal/score"
	"github.com/callerapi/falcon/internal/sipmsg"

	"modernc.org/sqlite"
)

// SQLite is the one store. One file, WAL mode, one writer. Reads have
// connections of their own, so a new call waits neither for an insert nor
// for a report.
type SQLite struct {
	db *sql.DB
	// calls is for the short reads that a call waits for.
	calls *sql.DB
	// counts is for the counts of callers with many calls, see CallerActivity.
	counts *sql.DB
	// reports is for reads over many calls. It is one connection, so
	// reports use one core at most.
	reports *sql.DB
	// stopCheckpoints ends the checkpoints of the open file.
	stopCheckpoints func()

	// flushMu is held while queued calls are stored, queueMu only for the
	// queue itself.
	flushMu, queueMu sync.Mutex
	queue            []queued

	// busy has the count of each calling number with many calls, see
	// CallerActivity.
	busy sync.Map

	// scrubbed is the time up to which raw SIP is blanked, so that a round
	// does not read those events again. The first round reads all.
	scrubbed atomic.Int64
}

func OpenSQLite(path string) (*SQLite, error) {
	s := &SQLite{}
	if err := s.open(path); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *SQLite) open(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	// NORMAL syncs the disk at a checkpoint and not at every insert. A power
	// loss can cost the newest rows, a crash of Falcon only the calls that
	// are still queued. The checkpoints are in checkpoints, not in the
	// commits.
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=wal_autocheckpoint(0)")
	if err != nil {
		return err
	}
	db.SetMaxOpenConns(1)
	s.db = db
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return err
	}
	for _, r := range []struct {
		pool  **sql.DB
		conns int
	}{{&s.calls, 4}, {&s.counts, 2}, {&s.reports, 1}} {
		if *r.pool, err = sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=query_only(1)"); err != nil {
			s.closeReaders()
			return errors.Join(err, db.Close())
		}
		(*r.pool).SetMaxOpenConns(r.conns)
		// By default two stay open, and each new one reads the schema again.
		(*r.pool).SetMaxIdleConns(r.conns)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() { s.checkpoints(ctx) })
	s.stopCheckpoints = func() { cancel(); wg.Wait() }
	return nil
}

// Checkpoint flushes WAL so a copy of the file is complete.
func (s *SQLite) Checkpoint() error {
	_, err := s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	return err
}

// ReplaceFile puts the content of the database file src in place of what is
// stored. It is one transaction: a reader sees the old calls or the new
// ones, and an error leaves the old ones.
func (s *SQLite) ReplaceFile(src string) error {
	conn, err := s.db.Conn(context.Background())
	if err != nil {
		return err
	}
	err = conn.Raw(func(c any) error {
		restore, err := c.(interface {
			NewRestore(string) (*sqlite.Backup, error)
		}).NewRestore("file:" + (&url.URL{Path: src}).EscapedPath() + "?mode=ro&immutable=1")
		if err != nil {
			return err
		}
		_, err = restore.Step(-1)
		return errors.Join(err, restore.Finish())
	})
	if err := errors.Join(err, conn.Close()); err != nil {
		return err
	}
	s.scrubbed.Store(0)
	s.busy.Clear()
	return s.migrate()
}

const eventColumns = `id, received_at, action, risk_score, source_ip, from_num, to_num, call_id, user_agent, attest,
  reasons, %s, switch, exported, COALESCE(provider, ''), COALESCE(verstat, ''), COALESCE(signer_spc, ''),
  COALESCE(signer_name, ''), COALESCE(shaken, ''), COALESCE(fingerprint, ''), COALESCE(direction, ''), COALESCE(customer, ''),
  answered, duration_s, COALESCE(hangup_cause, ''), COALESCE(honeypot, 0), COALESCE(sampled, 0), COALESCE(peer, ''),
  COALESCE(latency_us, 0), COALESCE(held, 0)`

func selectEvents(withRaw bool) string {
	raw := "''"
	if withRaw {
		raw = "raw_sip"
	}
	return "SELECT " + fmt.Sprintf(eventColumns, raw) + " FROM events"
}

func (s *SQLite) migrate() error {
	_, err := s.db.Exec(`
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  received_at TEXT NOT NULL,
  action TEXT NOT NULL,
  risk_score INTEGER NOT NULL,
  source_ip TEXT,
  from_num TEXT,
  to_num TEXT,
  call_id TEXT,
  user_agent TEXT,
  attest TEXT,
  reasons TEXT,
  raw_sip TEXT,
  switch TEXT,
  exported INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS events_action ON events(action, received_at DESC);
CREATE INDEX IF NOT EXISTS events_exported ON events(exported, id);
CREATE TABLE IF NOT EXISTS kv (
  k TEXT PRIMARY KEY,
  v TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rules (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,
  subject TEXT NOT NULL,
  value TEXT NOT NULL,
  note TEXT,
  created_at TEXT NOT NULL,
  expires_at TEXT,
  UNIQUE(kind, subject, value)
);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at_unix INTEGER NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  subject TEXT NOT NULL,
  detail TEXT
);
CREATE INDEX IF NOT EXISTS audit_at ON audit(at_unix DESC);
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at_unix INTEGER NOT NULL,
  key TEXT NOT NULL,
  severity TEXT NOT NULL,
  title TEXT NOT NULL,
  detail TEXT,
  delivered INTEGER NOT NULL DEFAULT 0,
  error TEXT
);
CREATE INDEX IF NOT EXISTS alerts_at ON alerts(at_unix DESC);
CREATE INDEX IF NOT EXISTS alerts_key ON alerts(key, at_unix DESC);
CREATE TABLE IF NOT EXISTS customers (
  id TEXT PRIMARY KEY,
  name TEXT,
  dids TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS voice_samples (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id INTEGER NOT NULL,
  call_id TEXT NOT NULL,
  at_unix INTEGER NOT NULL,
  seconds REAL NOT NULL DEFAULT 0,
  channels INTEGER NOT NULL DEFAULT 1,
  phash TEXT,
  caller_speech REAL NOT NULL DEFAULT 0,
  callee_speech REAL NOT NULL DEFAULT 0,
  repeat_count INTEGER NOT NULL DEFAULT 0,
  transcript TEXT,
  category TEXT,
  score REAL NOT NULL DEFAULT 0,
  summary TEXT,
  provider TEXT,
  error TEXT,
  customer TEXT,
  from_num TEXT
);
CREATE INDEX IF NOT EXISTS voice_samples_at ON voice_samples(at_unix DESC);
CREATE INDEX IF NOT EXISTS voice_samples_event ON voice_samples(event_id);
CREATE INDEX IF NOT EXISTS voice_samples_call_id ON voice_samples(call_id);
`)
	if err != nil {
		return err
	}
	for _, col := range []struct{ name, typ string }{
		{"provider", "TEXT"},
		{"verstat", "TEXT"},
		{"signer_spc", "TEXT"},
		{"signer_name", "TEXT"},
		{"shaken", "TEXT"},
		{"received_unix", "INTEGER"},
		{"fingerprint", "TEXT"},
		{"direction", "TEXT"},
		{"customer", "TEXT"},
		{"answered", "INTEGER"},
		{"duration_s", "INTEGER"},
		{"hangup_cause", "TEXT"},
		{"ended_unix", "INTEGER"},
		{"honeypot", "INTEGER NOT NULL DEFAULT 0"},
		{"sampled", "INTEGER NOT NULL DEFAULT 0"},
		{"peer", "TEXT"},
		{"fleet_sent", "INTEGER NOT NULL DEFAULT 0"},
		{"latency_us", "INTEGER NOT NULL DEFAULT 0"},
		{"held", "INTEGER NOT NULL DEFAULT 0"},
	} {
		if err := s.addColumnIfMissing("events", col.name, col.typ); err != nil {
			return err
		}
	}
	for _, col := range []struct{ name, typ string }{
		{"audio_path", "TEXT"},
		{"turns", "TEXT"},
	} {
		if err := s.addColumnIfMissing("voice_samples", col.name, col.typ); err != nil {
			return err
		}
	}
	if err := s.migrateMedia(); err != nil {
		return err
	}
	if err := s.migrateCompliance(); err != nil {
		return err
	}
	if err := s.migrateTracebacks(); err != nil {
		return err
	}
	// Older rows get a unix time from the ISO text once.
	if _, err := s.db.Exec(`UPDATE events SET received_unix = CAST(strftime('%s', substr(received_at, 1, 19)) AS INTEGER) WHERE received_unix IS NULL`); err != nil {
		return err
	}
	if err := s.addColumnIfMissing("rules", "origin", "TEXT NOT NULL DEFAULT 'local'"); err != nil {
		return err
	}
	// events_window has every column that the Overview counts, so a read of a
	// window does not touch the calls themselves. A report that needs the
	// calls takes events_received_unix: it gives them in the order in which
	// they lie in the file, and the other order takes 1.6 times as long from
	// a disk.
	_, err = s.db.Exec(`
CREATE INDEX IF NOT EXISTS events_window ON events(received_unix DESC, action, verstat, risk_score, held, latency_us, source_ip, from_num, signer_spc);
CREATE INDEX IF NOT EXISTS events_received_unix ON events(received_unix DESC);
DROP INDEX IF EXISTS events_received_at;
DROP INDEX IF EXISTS events_latency;
CREATE INDEX IF NOT EXISTS events_signer ON events(signer_spc, received_unix DESC);
CREATE INDEX IF NOT EXISTS events_provider ON events(provider, received_unix DESC);
CREATE INDEX IF NOT EXISTS events_source_ip ON events(source_ip, received_unix DESC);
CREATE INDEX IF NOT EXISTS events_fingerprint ON events(fingerprint, received_unix DESC);
CREATE INDEX IF NOT EXISTS events_caller ON events(from_num, received_unix DESC, to_num, action, answered, duration_s, honeypot);
DROP INDEX IF EXISTS events_from_recent;
CREATE INDEX IF NOT EXISTS events_customer ON events(customer, received_unix DESC);
CREATE INDEX IF NOT EXISTS events_call_id ON events(call_id);
CREATE INDEX IF NOT EXISTS events_fleet_pending ON events(fleet_sent, id);
CREATE INDEX IF NOT EXISTS events_sampled ON events(received_unix DESC) WHERE sampled = 1;
CREATE INDEX IF NOT EXISTS events_sampled_customer ON events(customer, received_unix DESC) WHERE sampled = 1;`)
	return err
}

// addColumnIfMissing is the whole migration story: existing installs keep
// their database and gain columns on first start.
func (s *SQLite) addColumnIfMissing(table, column, typ string) error {
	rows, err := s.db.Query(fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return err
		}
		if name == column {
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_, err = s.db.Exec(fmt.Sprintf(`ALTER TABLE %s ADD COLUMN %s %s`, table, column, typ))
	return err
}

// Insert stores one event at once. Queue is cheaper when many arrive.
func (s *SQLite) Insert(ctx context.Context, ev Event) (int64, error) {
	return s.insertEvent(ctx, s.db, ev)
}

func (s *SQLite) insertEvent(ctx context.Context, db interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, ev Event) (int64, error) {
	if ev.ReceivedAt.IsZero() {
		ev.ReceivedAt = time.Now().UTC()
	}
	res, err := db.ExecContext(ctx, `
INSERT INTO events (received_at, received_unix, action, risk_score, source_ip, from_num, to_num, call_id, user_agent, attest,
  reasons, raw_sip, switch, exported, provider, verstat, signer_spc, signer_name, shaken, fingerprint, direction, customer, honeypot, sampled,
  latency_us, held)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.ReceivedAt.UTC().Format(time.RFC3339Nano),
		ev.ReceivedAt.UTC().Unix(),
		string(ev.Action),
		ev.RiskScore,
		ev.SourceIP,
		ev.From,
		ev.To,
		ev.CallID,
		ev.UserAgent,
		ev.Attest,
		ReasonsJSON(ev.Reasons),
		ev.RawSIP,
		ev.Switch,
		ev.Provider,
		ev.Verstat,
		ev.SignerSPC,
		ev.SignerName,
		string(ev.Shaken),
		ev.Fingerprint,
		ev.Direction,
		ev.Customer,
		boolInt(ev.Honeypot),
		boolInt(ev.Sampled),
		ev.LatencyUS,
		boolInt(ev.Held),
	)
	if err != nil {
		return 0, err
	}
	s.scrubFrom(ev.ReceivedAt.Unix())
	return res.LastInsertId()
}

func (s *SQLite) Recent(ctx context.Context, limit int) ([]Event, error) {
	return s.Query(ctx, Filter{Limit: limit})
}

func (s *SQLite) Query(ctx context.Context, f Filter) ([]Event, error) {
	q, args := queryFor(f)
	rows, err := s.reports.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanEvents(rows)
}

func queryFor(f Filter) (string, []any) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	where, args := whereFor(f)
	if f.BeforeID > 0 {
		where = append(where, "id < ?")
		args = append(args, f.BeforeID)
	}
	q := selectEvents(false)
	stopped := f.Action != "" && f.Action != "allow" || f.Verdict == VerdictBlocked || f.Verdict == VerdictFlagged || f.Verdict == VerdictStopped
	if f.AfterID > 0 {
		where = append(where, "id > ?")
		args = append(args, f.AfterID)
		// The newest calls are the end of the table. With an index SQLite
		// reads the whole window to find them.
		q += " NOT INDEXED"
	} else if stopped && !f.From.IsZero() && f.Customer+f.IP+f.SPC+f.Provider+f.Fingerprint == "" {
		// Few calls of a window are blocked or flagged. This index finds
		// them without a look at the others. A customer, an address, a
		// signer, a provider and a fingerprint have an index of their own,
		// which finds fewer.
		q += " INDEXED BY events_window"
	}
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	return q + " ORDER BY id DESC LIMIT ?", append(args, f.Limit)
}

func whereFor(f Filter) ([]string, []any) {
	var where []string
	var args []any
	if !f.From.IsZero() {
		where = append(where, "received_unix >= ?")
		args = append(args, f.From.UTC().Unix())
	}
	if !f.To.IsZero() {
		where = append(where, "received_unix < ?")
		args = append(args, f.To.UTC().Unix())
	}
	// Without the plus, SQLite takes the index on action and reads every such
	// call it ever stored, not only those of the window.
	action := "action"
	if !f.From.IsZero() {
		action = "+action"
	}
	if f.Action != "" {
		where = append(where, action+" = ?")
		args = append(args, f.Action)
	}
	switch f.Verdict {
	case VerdictBlocked:
		where = append(where, action+" = 'reject'")
	case VerdictFlagged:
		where = append(where, action+" IN ('flag', 'challenge')")
	case VerdictAllowed:
		where = append(where, action+" = 'allow'")
	case VerdictStopped:
		where = append(where, action+" <> 'allow'")
	}
	if f.Recorded {
		where = append(where, "EXISTS (SELECT 1 FROM voice_samples vs WHERE (vs.event_id = events.id OR (vs.call_id != '' AND vs.call_id = events.call_id)) AND (COALESCE(vs.audio_path, '') != '' OR COALESCE(vs.transcript, '') != ''))")
	}
	if f.FAS {
		where = append(where, "EXISTS (SELECT 1 FROM media_calls mc WHERE mc.call_id = events.call_id AND COALESCE(mc.fas, '') != '')")
	}
	if f.Bridged {
		where = append(where, "EXISTS (SELECT 1 FROM media_calls mc WHERE mc.call_id = events.call_id)")
	}
	if f.Verstat != "" {
		where = append(where, "verstat = ?")
		args = append(args, f.Verstat)
	}
	if f.IP != "" {
		where = append(where, "source_ip = ?")
		args = append(args, f.IP)
	}
	if f.SPC != "" {
		where = append(where, "signer_spc = ?")
		args = append(args, f.SPC)
	}
	if f.Provider != "" {
		where = append(where, "provider = ?")
		args = append(args, f.Provider)
	}
	if f.Fingerprint != "" {
		where = append(where, "fingerprint = ?")
		args = append(args, f.Fingerprint)
	}
	switch strings.ToLower(strings.TrimSpace(f.Direction)) {
	case "outbound":
		where = append(where, "direction = ?")
		args = append(args, "outbound")
	case "inbound":
		where = append(where, "(direction = ? OR direction = '' OR direction IS NULL)")
		args = append(args, "inbound")
	}
	if f.Customer != "" {
		where = append(where, "customer = ?")
		args = append(args, f.Customer)
	}
	if f.Number != "" {
		// An empty form would find the calls that have no number.
		forms := strings.FieldsFunc(strings.ReplaceAll(f.Number, " ", ""), func(r rune) bool { return r == ',' })
		for _, v := range forms {
			// A plus in a link arrives as a space, and a person types brackets.
			if n := sipmsg.NormalizeE164(v); n != "" && n != v {
				forms = append(forms, n)
			}
		}
		in := " IN (" + placeholders(len(forms)) + ")"
		where = append(where, "(from_num"+in+" OR to_num"+in+")")
		for _, v := range append(forms, forms...) {
			args = append(args, v)
		}
	}
	if q := strings.TrimSpace(f.Q); q != "" {
		like := "%" + q + "%"
		where = append(where, "(from_num LIKE ? OR to_num LIKE ? OR source_ip LIKE ? OR call_id LIKE ? OR user_agent LIKE ? OR provider LIKE ? OR signer_spc LIKE ? OR signer_name LIKE ? OR reasons LIKE ? OR fingerprint LIKE ? OR EXISTS (SELECT 1 FROM voice_samples vs WHERE vs.transcript LIKE ? AND ((vs.event_id != 0 AND vs.event_id = events.id) OR (vs.call_id != '' AND vs.call_id = events.call_id))))")
		for i := 0; i < 11; i++ {
			args = append(args, like)
		}
	}
	return where, args
}

func (s *SQLite) Get(ctx context.Context, id int64) (Event, error) {
	row := s.calls.QueryRowContext(ctx, selectEvents(true)+` WHERE id = ?`, id)
	return scanEvent(row)
}

// Summary counts the calls of a window by action and by verification, with
// the series. The rest of Stats stays empty.
func (s *SQLite) Summary(ctx context.Context, from, to time.Time) (Stats, error) {
	sec := int64(StepFor(from, to).Seconds())
	st := Stats{ByAction: map[string]int{}, ByVerstat: map[string]int{}, Timeseries: []Bucket{}, StepSeconds: int(sec)}
	rows, err := s.reports.QueryContext(ctx, summaryQuery, from.UTC().Unix(), to.UTC().Unix())
	if err != nil {
		return st, err
	}
	defer rows.Close()
	got := map[int64]Bucket{}
	for rows.Next() {
		var at int64
		var action, verstat string
		var n, held int
		var sum float64
		if err := rows.Scan(&at, &action, &verstat, &n, &sum, &held); err != nil {
			return st, err
		}
		st.Total += n
		st.Held += held
		st.AvgScore += sum
		st.ByAction[cmp.Or(action, "none")] += n
		st.ByVerstat[cmp.Or(verstat, "none")] += n
		b := got[at/sec]
		b.Count += n
		b.Avg += sum
		switch action {
		case "allow":
			b.Allow += n
		case "flag":
			b.Flag += n
		case "challenge":
			b.Challenge += n
		case "reject":
			b.Reject += n
		}
		got[at/sec] = b
	}
	if err := rows.Err(); err != nil {
		return st, err
	}
	// The averages were sums until here.
	st.AvgScore /= float64(max(st.Total, 1))
	// Dense series: every bucket in the window, zeros where nothing came in.
	for i := from.UTC().Unix() / sec; i*sec < to.UTC().Unix() && len(st.Timeseries) < 2000; i++ {
		b := got[i]
		b.TS = time.Unix(i*sec, 0).UTC()
		b.Avg /= float64(max(b.Count, 1))
		st.Timeseries = append(st.Timeseries, b)
	}
	return st, nil
}

// The Overview asks for these every 30 seconds and the alert check every
// minute. They read a window from the index events_window alone.
const (
	// The groups are in the order of the index, so SQLite does not sort.
	// That is three times as fast as one group for each bucket.
	summaryQuery = `SELECT received_unix, action, COALESCE(verstat, ''), COUNT(*), SUM(risk_score), SUM(held)
FROM events WHERE received_unix >= ? AND received_unix < ? GROUP BY received_unix, action, verstat`

	latencyQuery = `SELECT latency_us, COUNT(*) FROM events
WHERE received_unix >= ? AND received_unix < ? AND latency_us > 0 GROUP BY latency_us ORDER BY latency_us`

	// The name is the newest one in the window. A certificate can have none,
	// and then the lookup reads all calls of the signer. The LIMIT is inside,
	// so SQLite looks up only the names it returns.
	signersQuery = `SELECT signer_spc,
  COALESCE((SELECT signer_name FROM events n WHERE n.signer_spc = s.signer_spc AND n.received_unix >= ?1 AND n.received_unix < ?2
    AND n.signer_name != '' ORDER BY n.received_unix DESC LIMIT 1), ''), total, rejected, failed, 0
FROM (SELECT signer_spc, COUNT(*) AS total, SUM(action = 'reject') AS rejected, SUM(COALESCE(verstat, '') = 'TN-Validation-Failed') AS failed
  FROM events WHERE received_unix >= ?1 AND received_unix < ?2 AND signer_spc != ''
  GROUP BY signer_spc ORDER BY total DESC, signer_spc LIMIT ?3) s
ORDER BY total DESC, signer_spc`

	rejectedSourcesQuery = `SELECT source_ip, '',
  (SELECT COUNT(*) FROM events a WHERE a.source_ip = r.source_ip AND a.received_unix >= ?1 AND a.received_unix < ?2), n, 0, 0
FROM (SELECT source_ip, COUNT(*) AS n FROM events WHERE received_unix >= ?1 AND received_unix < ?2
  AND +action = 'reject' AND source_ip != '' GROUP BY source_ip) r
ORDER BY 3 DESC, 1 LIMIT ?3`

	// The customer is not in the index, so this one opens the rejected
	// calls, and then all calls of the customers that have enough of them.
	// With fewer than ?4 percent of ?3 calls none can reach the limit.
	rejectedCustomersQuery = `WITH r AS MATERIALIZED (SELECT customer, COUNT(*) AS n FROM events INDEXED BY events_window
  WHERE received_unix >= ?1 AND received_unix < ?2 AND +action = 'reject' AND direction = 'outbound' AND customer != '' GROUP BY customer
  HAVING n * 100 >= ?3 * ?4),
t AS MATERIALIZED (SELECT customer, n, (SELECT COUNT(*) FROM events a
  WHERE a.customer = r.customer AND a.received_unix >= ?1 AND a.received_unix < ?2 AND a.direction = 'outbound') AS total FROM r)
SELECT customer, '', total, n, 0, (SELECT COUNT(DISTINCT NULLIF(to_num, '')) FROM events a
  WHERE a.customer = t.customer AND a.received_unix >= ?1 AND a.received_unix < ?2 AND a.direction = 'outbound')
FROM t WHERE total >= ?3 AND n * 100 / total >= ?4 ORDER BY total DESC, 1`

	// Many numbers can have the same count of flagged calls. The numbers they
	// reached decide between the first 1,000, because that count takes one
	// more read for each.
	flaggedCallersQuery = `SELECT from_num, n,
  (SELECT COUNT(DISTINCT NULLIF(to_num, '')) FROM events c WHERE c.from_num = f.from_num AND c.received_unix >= ?1 AND c.received_unix < ?2)
FROM (SELECT from_num, COUNT(*) AS n, MAX(risk_score) AS risk FROM events WHERE received_unix >= ?1 AND received_unix < ?2
  AND +action IN ('flag', 'challenge') AND from_num != '' GROUP BY from_num ORDER BY n DESC, risk DESC, from_num LIMIT 1000) f
ORDER BY n DESC, risk DESC, 3 DESC, from_num LIMIT ?3`
)

func (s *SQLite) Stats(ctx context.Context, from, to time.Time) (Stats, error) {
	st, err := s.Summary(ctx, from, to)
	if err != nil {
		return st, err
	}
	st.ByAttest = map[string]int{}
	rows, err := s.reports.QueryContext(ctx, `SELECT COALESCE(attest, ''), COUNT(*) FROM events WHERE received_unix >= ? AND received_unix < ? GROUP BY 1`, from.UTC().Unix(), to.UTC().Unix())
	if err != nil {
		return st, err
	}
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			rows.Close()
			return st, err
		}
		st.ByAttest[cmp.Or(k, "none")] = n
	}
	rows.Close()
	if st.TopIPs, err = s.top(ctx, "source_ip", from, to, 8); err != nil {
		return st, err
	}
	if st.TopUAs, err = s.top(ctx, "user_agent", from, to, 8); err != nil {
		return st, err
	}
	if st.TopProviders, err = s.top(ctx, "provider", from, to, 8); err != nil {
		return st, err
	}
	if st.TopSigners, err = s.top(ctx, "signer_spc", from, to, 8); err != nil {
		return st, err
	}
	if st.TopReasons, err = s.topReasons(ctx, from, to, 10); err != nil {
		return st, err
	}
	// Empty lists serialise as [] so clients never branch on null.
	for _, p := range []*[]NameCount{&st.TopIPs, &st.TopUAs, &st.TopProviders, &st.TopSigners, &st.TopReasons} {
		if *p == nil {
			*p = []NameCount{}
		}
	}
	return st, nil
}

func (s *SQLite) top(ctx context.Context, col string, from, to time.Time, limit int) ([]NameCount, error) {
	switch col {
	case "source_ip", "user_agent", "provider", "signer_spc":
	default:
		return nil, fmt.Errorf("unsupported column")
	}
	q := fmt.Sprintf(`SELECT COALESCE(%s, '') AS name, COUNT(*) AS c FROM events
WHERE received_unix >= ? AND received_unix < ? AND COALESCE(%s, '') != ''
GROUP BY name ORDER BY c DESC LIMIT ?`, col, col)
	rows, err := s.reports.QueryContext(ctx, q, from.UTC().Unix(), to.UTC().Unix(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NameCount
	for rows.Next() {
		var nc NameCount
		if err := rows.Scan(&nc.Name, &nc.Count); err != nil {
			return nil, err
		}
		out = append(out, nc)
	}
	return out, rows.Err()
}

// topReasons counts reason codes from the JSON column. It reads at most a
// few thousand recent rows in the window, which is enough for a ranking.
func (s *SQLite) topReasons(ctx context.Context, from, to time.Time, limit int) ([]NameCount, error) {
	rows, err := s.reports.QueryContext(ctx, `SELECT reasons FROM events WHERE received_unix >= ? AND received_unix < ? AND action != 'allow' ORDER BY id DESC LIMIT 5000`, from.UTC().Unix(), to.UTC().Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	counts := map[string]int{}
	weights := map[string]int{}
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		for _, r := range ParseReasons(raw) {
			counts[r.Code]++
			weights[r.Code] += r.Weight
		}
	}
	out := make([]NameCount, 0, len(counts))
	for k, v := range counts {
		out = append(out, NameCount{Name: k, Count: v})
	}
	// Most frequent first. Equal counts rank by the weight they carried, so
	// the reasons that decide calls sit above the ones that only colour them.
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		if weights[out[i].Name] != weights[out[j].Name] {
			return weights[out[i].Name] > weights[out[j].Name]
		}
		return out[i].Name < out[j].Name
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, rows.Err()
}

// Histogram returns ten buckets of risk score: 0-9, 10-19, ... 90-100.
func (s *SQLite) Histogram(ctx context.Context, from, to time.Time) ([]int, error) {
	rows, err := s.reports.QueryContext(ctx, `SELECT MIN(risk_score / 10, 9), COUNT(*) FROM events WHERE received_unix >= ? AND received_unix < ? GROUP BY 1`, from.UTC().Unix(), to.UTC().Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]int, 10)
	for rows.Next() {
		var b, n int
		if err := rows.Scan(&b, &n); err != nil {
			return nil, err
		}
		if b >= 0 && b < 10 {
			out[b] = n
		}
	}
	return out, rows.Err()
}

// Parties aggregates by "provider", "signer", or "ip".
func (s *SQLite) Parties(ctx context.Context, by string, from, to time.Time, limit int) ([]Party, error) {
	var col, label string
	switch by {
	case "provider":
		col, label = "provider", "''"
	case "signer":
		col, label = "signer_spc", "MAX(COALESCE(signer_name, ''))"
	case "ip":
		col, label = "source_ip", "MAX(COALESCE(provider, ''))"
	case "fingerprint":
		col, label = "fingerprint", "MAX(COALESCE(user_agent, ''))"
	case "customer":
		col, label = "customer", "''"
	case "caller":
		col, label = "from_num", "MAX(COALESCE(signer_name, ''))"
	default:
		return nil, fmt.Errorf("unsupported grouping %q", by)
	}
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	// A customer's calls are the ones it sends. Calls to its DIDs carry its
	// name too, and spam to a customer must not read as fraud from it.
	only := ""
	if by == "customer" {
		only = " AND direction = 'outbound'"
	}
	q := fmt.Sprintf(`
SELECT COALESCE(%s, ''), %s, COUNT(*),
  SUM(CASE WHEN action = 'reject' THEN 1 ELSE 0 END),
  SUM(CASE WHEN action = 'flag' OR action = 'challenge' THEN 1 ELSE 0 END),
  AVG(risk_score),
  SUM(CASE WHEN attest = 'A' THEN 1 ELSE 0 END),
  SUM(CASE WHEN attest = 'B' THEN 1 ELSE 0 END),
  SUM(CASE WHEN attest = 'C' THEN 1 ELSE 0 END),
  SUM(CASE WHEN verstat = 'TN-Validation-Passed' THEN 1 ELSE 0 END),
  SUM(CASE WHEN verstat = 'TN-Validation-Failed' THEN 1 ELSE 0 END),
  COUNT(DISTINCT from_num),
  MIN(received_unix), MAX(received_unix)
FROM events
WHERE received_unix >= ? AND received_unix < ? AND COALESCE(%s, '') != ''%s
GROUP BY 1 ORDER BY 3 DESC LIMIT ?`, col, label, col, only)
	rows, err := s.reports.QueryContext(ctx, q, from.UTC().Unix(), to.UTC().Unix(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Party
	for rows.Next() {
		var p Party
		var first, last int64
		if err := rows.Scan(&p.Name, &p.Label, &p.Total, &p.Reject, &p.Flag, &p.AvgScore, &p.AttestA, &p.AttestB, &p.AttestC, &p.Passed, &p.Failed, &p.Distinct, &first, &last); err != nil {
			return nil, err
		}
		p.FirstSeen = time.Unix(first, 0).UTC()
		p.LastSeen = time.Unix(last, 0).UTC()
		out = append(out, p)
	}
	return out, rows.Err()
}

// Signers counts the calls of the busiest signers. Parties knows more and
// reads every call for it.
func (s *SQLite) Signers(ctx context.Context, from, to time.Time, limit int) ([]Party, error) {
	return s.partyCounts(ctx, signersQuery, from, to, limit)
}

// RejectedSources counts the calls of the addresses that sent a call Falcon
// rejected, the busiest first.
func (s *SQLite) RejectedSources(ctx context.Context, from, to time.Time, limit int) ([]Party, error) {
	return s.partyCounts(ctx, rejectedSourcesQuery, from, to, limit)
}

// RejectedCustomers lists the customers with at least minCalls outbound
// calls of which Falcon rejected at least pct percent. It starts from the
// rejected calls, and Parties counts every call of every customer.
func (s *SQLite) RejectedCustomers(ctx context.Context, from, to time.Time, minCalls, pct int) ([]Party, error) {
	return s.partyCounts(ctx, rejectedCustomersQuery, from, to, minCalls, pct)
}

func (s *SQLite) partyCounts(ctx context.Context, q string, from, to time.Time, more ...any) ([]Party, error) {
	rows, err := s.reports.QueryContext(ctx, q, append([]any{from.UTC().Unix(), to.UTC().Unix()}, more...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Party
	for rows.Next() {
		var p Party
		if err := rows.Scan(&p.Name, &p.Label, &p.Total, &p.Reject, &p.Failed, &p.Destinations); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// FlaggedCallers ranks calling numbers by the calls that Falcon flagged and
// let through. It is Suspects for the Overview: it sets Number, Held,
// Destinations, and the Reasons of the newest 50 flagged calls, because a
// dialer can have thousands.
func (s *SQLite) FlaggedCallers(ctx context.Context, from, to time.Time, limit int) ([]Suspect, error) {
	rows, err := s.reports.QueryContext(ctx, flaggedCallersQuery, from.UTC().Unix(), to.UTC().Unix(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Suspect
	for rows.Next() {
		var row Suspect
		if err := rows.Scan(&row.Number, &row.Held, &row.Destinations); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, s.attachReasons(ctx, from, to, " AND +action IN ('flag', 'challenge') ORDER BY received_unix DESC LIMIT 50", out)
}

// Suspects ranks calling numbers by rejects, flags, score, and how many
// numbers they reached. A quiet allow stays off the list.
func (s *SQLite) Suspects(ctx context.Context, from, to time.Time, direction string, limit int) ([]Suspect, error) {
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	sent := ""
	switch strings.ToLower(strings.TrimSpace(direction)) {
	case "outbound":
		sent = " AND direction = 'outbound'"
	case "inbound":
		sent = " AND (direction = 'inbound' OR direction = '' OR direction IS NULL)"
	}
	q := `
SELECT from_num, COUNT(*),
  SUM(CASE WHEN action = 'reject' THEN 1 ELSE 0 END),
  SUM(CASE WHEN action = 'flag' OR action = 'challenge' THEN 1 ELSE 0 END),
  AVG(risk_score), MAX(risk_score),
  COUNT(DISTINCT NULLIF(to_num, '')) AS reached,
  SUM(CASE WHEN direction = 'outbound' THEN 1 ELSE 0 END),
  SUM(CASE WHEN direction != 'outbound' THEN 1 ELSE 0 END),
  MAX(received_unix)
FROM events
WHERE received_unix >= ? AND received_unix < ? AND from_num != ''` + sent + `
GROUP BY from_num
HAVING SUM(CASE WHEN action IN ('flag', 'challenge', 'reject') THEN 1 ELSE 0 END) > 0
  OR MAX(risk_score) >= 40
  OR reached >= 8
ORDER BY SUM(CASE WHEN action = 'flag' OR action = 'challenge' THEN 1 ELSE 0 END) DESC, MAX(risk_score) DESC, reached DESC
LIMIT ?`
	rows, err := s.reports.QueryContext(ctx, q, from.UTC().Unix(), to.UTC().Unix(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Suspect
	for rows.Next() {
		var row Suspect
		var last int64
		if err := rows.Scan(&row.Number, &row.Calls, &row.Reject, &row.Held, &row.AvgScore, &row.MaxScore, &row.Destinations, &row.Outbound, &row.Inbound, &last); err != nil {
			return nil, err
		}
		row.LastSeen = time.Unix(last, 0).UTC()
		row.Reasons = []ReasonHit{}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.attachReasons(ctx, from, to, sent, out); err != nil {
		return nil, err
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Held != out[j].Held {
			return out[i].Held > out[j].Held
		}
		if out[i].MaxScore != out[j].MaxScore {
			return out[i].MaxScore > out[j].MaxScore
		}
		return reasonWeight(out[i]) > reasonWeight(out[j])
	})
	if out == nil {
		out = []Suspect{}
	}
	return out, nil
}

func reasonWeight(row Suspect) int {
	n := 0
	for _, hit := range row.Reasons {
		n += hit.Weight
	}
	return n
}

// attachReasons sums the reasons over the calls of each number. more is the
// end of the query: which calls, and how many.
func (s *SQLite) attachReasons(ctx context.Context, from, to time.Time, more string, rows []Suspect) error {
	for i := range rows {
		hits, err := s.reasonsOf(ctx, rows[i].Number, from, to, more)
		if err != nil {
			return err
		}
		rows[i].Reasons = hits
	}
	return nil
}

func (s *SQLite) reasonsOf(ctx context.Context, number string, from, to time.Time, more string) ([]ReasonHit, error) {
	rows, err := s.reports.QueryContext(ctx, `SELECT COALESCE(reasons, '') FROM events WHERE from_num = ? AND received_unix >= ? AND received_unix < ?`+more,
		number, from.UTC().Unix(), to.UTC().Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byCode := map[string]ReasonHit{}
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		for _, reason := range ParseReasons(raw) {
			if reason.Code == "" || reason.Weight <= 0 {
				continue
			}
			hit := byCode[reason.Code]
			byCode[reason.Code] = ReasonHit{Code: reason.Code, Weight: hit.Weight + reason.Weight, Calls: hit.Calls + 1}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	hits := slices.SortedFunc(maps.Values(byCode), func(a, b ReasonHit) int {
		return cmp.Or(b.Weight-a.Weight, b.Calls-a.Calls, strings.Compare(a.Code, b.Code))
	})
	return append([]ReasonHit{}, hits[:min(len(hits), 5)]...), nil
}

func (s *SQLite) Unexported(ctx context.Context, limit int) ([]Event, error) {
	return s.toExport(ctx, 0, limit)
}

func (s *SQLite) InBucket(ctx context.Context, limit int) ([]Event, error) {
	return s.toExport(ctx, 2, limit)
}

// toExport reads the calls with one value of exported: 0 is not exported, 2 is
// in the bucket and waits for CallerAPI, and 1 is done.
func (s *SQLite) toExport(ctx context.Context, state, limit int) ([]Event, error) {
	if limit <= 0 {
		limit = 50
	}
	// A call the bridge still carries waits, so its row leaves with the
	// outcome, the FAS verdict, and, three minutes after a recorded call
	// ends, the voice verdict.
	nowMS := time.Now().UnixMilli()
	rows, err := s.reports.QueryContext(ctx, selectEvents(true)+` WHERE exported = ?
 AND NOT EXISTS (SELECT 1 FROM media_calls mc WHERE mc.call_id = events.call_id AND events.call_id != ''
  AND ((mc.end_ms = 0 AND mc.started_unix > ?) OR (COALESCE(mc.recording, '') != '' AND mc.started_unix + mc.end_ms > ?)))
 ORDER BY id ASC LIMIT ?`, state, nowMS-int64(4*time.Hour/time.Millisecond), nowMS-180000, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanEvents(rows)
}

func (s *SQLite) MarkInBucket(ctx context.Context, ids []int64) error {
	return s.setExported(ctx, 2, ids)
}

func (s *SQLite) MarkExported(ctx context.Context, ids []int64) error {
	return s.setExported(ctx, 1, ids)
}

func (s *SQLite) setExported(ctx context.Context, state int, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	args := []any{state}
	for _, id := range ids {
		args = append(args, id)
	}
	_, err := s.db.ExecContext(ctx, `UPDATE events SET exported = ? WHERE id IN (`+placeholders(len(ids))+`)`, args...)
	return err
}

// cleanupBatch is how many events the clean-up changes in one transaction.
// New calls wait in the queue meanwhile, so it is short.
const cleanupBatch = 1000

// cleanup runs one batch. The time limit is for the batch and not for the
// round, so a round ends when nothing is left, however much there was.
func (s *SQLite) cleanup(ctx context.Context, stmt string, args ...any) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	res, err := s.db.ExecContext(ctx, stmt, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Prune deletes events older than before, the oldest first, and returns the
// count, also when an error ends it early.
func (s *SQLite) Prune(ctx context.Context, before time.Time) (int64, error) {
	var total int64
	for {
		n, err := s.cleanup(ctx, `DELETE FROM events WHERE id IN (SELECT id FROM events WHERE received_unix < ? ORDER BY received_unix LIMIT ?)`,
			before.UTC().Unix(), cleanupBatch)
		total += n
		if err != nil || n < cleanupBatch {
			return total, err
		}
	}
}

// ScrubRawSIP blanks the raw message on events older than before and returns
// the count, also when an error ends it early. The decision, the score, and
// the reasons stay. Raw SIP carries subscriber numbers in the clear and
// should not outlive its use.
func (s *SQLite) ScrubRawSIP(ctx context.Context, before time.Time) (int64, error) {
	var total int64
	end := before.UTC().Unix()
	for from := s.scrubbed.Swap(end); from < end; {
		// A batch ends with a whole second, so the next one starts after it.
		var next, n int64
		err := s.db.QueryRowContext(ctx, `SELECT COALESCE((SELECT received_unix + 1 FROM events
WHERE received_unix >= ? AND received_unix < ? ORDER BY received_unix LIMIT 1 OFFSET ?), ?)`, from, end, cleanupBatch-1, end).Scan(&next)
		if err == nil {
			n, err = s.cleanup(ctx, `UPDATE events SET raw_sip = '' WHERE received_unix >= ? AND received_unix < ? AND raw_sip != ''`, from, next)
		}
		if err != nil {
			s.scrubFrom(from)
			return total, err
		}
		total, from = total+n, next
	}
	return total, nil
}

// scrubFrom makes the next ScrubRawSIP start at this time or earlier. Every
// stored event calls it, because a fleet member that was away sends events
// that are older than the last round.
func (s *SQLite) scrubFrom(unix int64) {
	for old := s.scrubbed.Load(); unix < old && !s.scrubbed.CompareAndSwap(old, unix); {
		old = s.scrubbed.Load()
	}
}

func (s *SQLite) Rules(ctx context.Context) ([]lists.Rule, error) {
	rows, err := s.calls.QueryContext(ctx, `SELECT id, kind, subject, value, COALESCE(note, ''), created_at, COALESCE(expires_at, ''), COALESCE(origin, 'local') FROM rules ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []lists.Rule
	for rows.Next() {
		var r lists.Rule
		var kind, subject, created, expires string
		if err := rows.Scan(&r.ID, &kind, &subject, &r.Value, &r.Note, &created, &expires, &r.Origin); err != nil {
			return nil, err
		}
		r.Kind, r.Subject = lists.Kind(kind), lists.Subject(subject)
		r.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		if expires != "" {
			r.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expires)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLite) AddRule(ctx context.Context, r lists.Rule) (lists.Rule, error) {
	r, err := lists.Normalize(r)
	if err != nil {
		return r, err
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now().UTC()
	}
	var expires any
	if !r.ExpiresAt.IsZero() {
		expires = r.ExpiresAt.UTC().Format(time.RFC3339Nano)
	}
	origin := r.Origin
	if origin == "" {
		origin = "local"
	}
	res, err := s.db.ExecContext(ctx, `
INSERT INTO rules (kind, subject, value, note, created_at, expires_at, origin) VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(kind, subject, value) DO UPDATE SET note = excluded.note, expires_at = excluded.expires_at`,
		string(r.Kind), string(r.Subject), r.Value, r.Note, r.CreatedAt.UTC().Format(time.RFC3339Nano), expires, origin)
	if err != nil {
		return r, err
	}
	if id, err := res.LastInsertId(); err == nil && id > 0 {
		r.ID = id
	}
	if r.ID == 0 {
		_ = s.db.QueryRowContext(ctx, `SELECT id FROM rules WHERE kind = ? AND subject = ? AND value = ?`, string(r.Kind), string(r.Subject), r.Value).Scan(&r.ID)
	}
	return r, nil
}

// ReplaceFleetRules swaps the fleet copy of the shared list. Local rules stay.
// An empty list removes every fleet rule.
func (s *SQLite) ReplaceFleetRules(ctx context.Context, rules []lists.Rule) error {
	return s.ReplaceOriginRules(ctx, "fleet", rules)
}

// FleetPending returns local events not yet copied to the fleet hub.
func (s *SQLite) FleetPending(ctx context.Context, limit int) ([]Event, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.reports.QueryContext(ctx, `
SELECT id, received_at, action, risk_score, COALESCE(source_ip, ''), COALESCE(from_num, ''), COALESCE(to_num, ''),
  COALESCE(call_id, ''), COALESCE(user_agent, ''), COALESCE(attest, ''), COALESCE(reasons, ''), COALESCE(raw_sip, ''),
  COALESCE(switch, ''), COALESCE(provider, ''), COALESCE(verstat, ''), COALESCE(signer_spc, ''), COALESCE(signer_name, ''),
  COALESCE(fingerprint, ''), COALESCE(direction, ''), COALESCE(customer, ''), COALESCE(honeypot, 0)
FROM events
WHERE fleet_sent = 0 AND (peer IS NULL OR peer = '')
ORDER BY id
LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var ev Event
		var received, action, reasons string
		var honeypot int
		if err := rows.Scan(&ev.ID, &received, &action, &ev.RiskScore, &ev.SourceIP, &ev.From, &ev.To,
			&ev.CallID, &ev.UserAgent, &ev.Attest, &reasons, &ev.RawSIP, &ev.Switch, &ev.Provider, &ev.Verstat,
			&ev.SignerSPC, &ev.SignerName, &ev.Fingerprint, &ev.Direction, &ev.Customer, &honeypot); err != nil {
			return nil, err
		}
		ev.ReceivedAt, _ = time.Parse(time.RFC3339Nano, received)
		ev.Action = score.Action(action)
		ev.Honeypot = honeypot == 1
		ev.Reasons = ParseReasons(reasons)
		out = append(out, ev)
	}
	return out, rows.Err()
}

// MarkFleetSent records that the hub accepted these events.
func (s *SQLite) MarkFleetSent(ctx context.Context, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	q := `UPDATE events SET fleet_sent = 1 WHERE id IN (` + placeholders(len(ids)) + `)`
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	_, err := s.db.ExecContext(ctx, q, args...)
	return err
}

// InsertPeer stores a copy of another Falcon's event. It is not exported
// again and it is not pushed back to a hub.
func (s *SQLite) InsertPeer(ctx context.Context, ev Event) (int64, error) {
	if ev.Peer == "" {
		return 0, errors.New("peer install id is required")
	}
	if ev.ReceivedAt.IsZero() {
		ev.ReceivedAt = time.Now().UTC()
	}
	res, err := s.db.ExecContext(ctx, `
INSERT INTO events (received_at, received_unix, action, risk_score, source_ip, from_num, to_num, call_id, user_agent, attest,
  reasons, raw_sip, switch, exported, provider, verstat, signer_spc, signer_name, shaken, fingerprint, direction, customer, honeypot, sampled, peer, fleet_sent)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 1)`,
		ev.ReceivedAt.UTC().Format(time.RFC3339Nano),
		ev.ReceivedAt.UTC().Unix(),
		string(ev.Action),
		ev.RiskScore,
		ev.SourceIP,
		ev.From,
		ev.To,
		ev.CallID,
		ev.UserAgent,
		ev.Attest,
		ReasonsJSON(ev.Reasons),
		ev.RawSIP,
		ev.Switch,
		ev.Provider,
		ev.Verstat,
		ev.SignerSPC,
		ev.SignerName,
		string(ev.Shaken),
		ev.Fingerprint,
		ev.Direction,
		ev.Customer,
		boolInt(ev.Honeypot),
		ev.Peer,
	)
	if err != nil {
		return 0, err
	}
	s.scrubFrom(ev.ReceivedAt.Unix())
	return res.LastInsertId()
}

// FleetActivity sums caller behaviour since a time, excluding one peer so
// that peer can add its own local counts without counting twice. Hidden
// callers share one word and are not one caller, so they get no row.
func (s *SQLite) FleetActivity(ctx context.Context, since time.Time, excludePeer string, limit int) (map[string]Activity, error) {
	if limit <= 0 {
		limit = 5000
	}
	q := `
SELECT from_num, COUNT(*), COUNT(DISTINCT NULLIF(to_num, '')),
  COUNT(answered), COALESCE(SUM(answered), 0),
  COALESCE(SUM(CASE WHEN answered = 1 THEN duration_s ELSE 0 END), 0),
  COALESCE(SUM(honeypot), 0)
FROM events
WHERE received_unix >= ? AND from_num <> ''`
	args := []any{since.UTC().Unix()}
	if excludePeer != "" {
		q += ` AND COALESCE(peer, '') != ?`
		args = append(args, excludePeer)
	}
	q += ` GROUP BY from_num ORDER BY COUNT(*) DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.reports.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]Activity{}
	for rows.Next() {
		var from string
		var a Activity
		if err := rows.Scan(&from, &a.Calls, &a.DistinctCallees, &a.Completed, &a.Answered, &a.TalkSeconds, &a.HoneypotHits); err != nil {
			return nil, err
		}
		if !score.IsAnonymous(from) {
			out[from] = a
		}
	}
	return out, rows.Err()
}

func placeholders(n int) string {
	b := make([]byte, 0, n*2)
	for i := 0; i < n; i++ {
		if i > 0 {
			b = append(b, ',')
		}
		b = append(b, '?')
	}
	return string(b)
}

func (s *SQLite) DeleteRule(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM rules WHERE id = ?`, id)
	return err
}

func (s *SQLite) KVGet(ctx context.Context, key string) (string, error) {
	var v string
	err := s.calls.QueryRowContext(ctx, `SELECT v FROM kv WHERE k = ?`, key).Scan(&v)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return v, err
}

func (s *SQLite) KVSet(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO kv(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v`, key, value)
	return err
}

// KVSetAll saves all the values, or none of them when it fails.
func (s *SQLite) KVSetAll(ctx context.Context, values map[string]string) error {
	b, err := json.Marshal(values)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO kv(k, v) SELECT key, value FROM json_each(?) WHERE true ON CONFLICT(k) DO UPDATE SET v = excluded.v`, string(b))
	return err
}

func (s *SQLite) Close() error {
	s.flush()
	s.closeReaders()
	return s.db.Close()
}

func (s *SQLite) closeReaders() {
	if s.stopCheckpoints != nil {
		s.stopCheckpoints()
	}
	for _, pool := range []*sql.DB{s.calls, s.counts, s.reports} {
		if pool != nil {
			_ = pool.Close()
		}
	}
}

func scanEvents(rows *sql.Rows) ([]Event, error) {
	var out []Event
	for rows.Next() {
		ev, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanEvent(row rowScanner) (Event, error) {
	var ev Event
	var received, action, reasons, raw, shaken string
	var exported, honeypot, sampled, held int
	var answered, duration sql.NullInt64
	err := row.Scan(
		&ev.ID, &received, &action, &ev.RiskScore, &ev.SourceIP, &ev.From, &ev.To,
		&ev.CallID, &ev.UserAgent, &ev.Attest, &reasons, &raw, &ev.Switch, &exported,
		&ev.Provider, &ev.Verstat, &ev.SignerSPC, &ev.SignerName, &shaken, &ev.Fingerprint, &ev.Direction, &ev.Customer,
		&answered, &duration, &ev.HangupCause, &honeypot, &sampled, &ev.Peer,
		&ev.LatencyUS, &held,
	)
	if err != nil {
		return ev, err
	}
	ev.Held = held == 1
	if answered.Valid {
		b := answered.Int64 == 1
		ev.Answered = &b
	}
	if duration.Valid {
		d := int(duration.Int64)
		ev.DurationS = &d
	}
	ev.Honeypot = honeypot == 1
	ev.Sampled = sampled == 1
	if t, err := time.Parse(time.RFC3339Nano, received); err == nil {
		ev.ReceivedAt = t
	} else if t, err := time.Parse(time.RFC3339, received); err == nil {
		ev.ReceivedAt = t
	}
	ev.Action = scoreAction(action)
	ev.Reasons = ParseReasons(reasons)
	ev.RawSIP = raw
	if strings.HasPrefix(strings.TrimSpace(shaken), "{") {
		ev.Shaken = json.RawMessage(shaken)
	}
	ev.Exported = exported == 1
	return ev, nil
}

func scoreAction(s string) score.Action {
	switch s {
	case "reject":
		return score.ActionReject
	case "challenge":
		return score.ActionChallenge
	case "flag":
		return score.ActionFlag
	default:
		return score.ActionAllow
	}
}

// Audit appends one entry. Failures are logged by the caller, never fatal.
func (s *SQLite) Audit(ctx context.Context, e AuditEntry) error {
	if e.At.IsZero() {
		e.At = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO audit (at_unix, actor, action, subject, detail) VALUES (?, ?, ?, ?, ?)`,
		e.At.Unix(), e.Actor, e.Action, e.Subject, e.Detail)
	return err
}

// AuditLog returns the newest entries.
func (s *SQLite) AuditLog(ctx context.Context, limit int) ([]AuditEntry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := s.reports.QueryContext(ctx, `SELECT id, at_unix, actor, action, subject, COALESCE(detail, '') FROM audit ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		var at int64
		if err := rows.Scan(&e.ID, &at, &e.Actor, &e.Action, &e.Subject, &e.Detail); err != nil {
			return nil, err
		}
		e.At = time.Unix(at, 0).UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}

// AddAlert stores a fired alert.
func (s *SQLite) AddAlert(ctx context.Context, a Alert) (int64, error) {
	if a.At.IsZero() {
		a.At = time.Now().UTC()
	}
	delivered := 0
	if a.Delivered {
		delivered = 1
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO alerts (at_unix, key, severity, title, detail, delivered, error) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		a.At.Unix(), a.Key, a.Severity, a.Title, a.Detail, delivered, a.Error)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// Alerts returns the newest alerts.
func (s *SQLite) Alerts(ctx context.Context, limit int) ([]Alert, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := s.reports.QueryContext(ctx, `SELECT id, at_unix, key, severity, title, COALESCE(detail, ''), delivered, COALESCE(error, '') FROM alerts ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Alert{}
	for rows.Next() {
		var a Alert
		var at int64
		var delivered int
		if err := rows.Scan(&a.ID, &at, &a.Key, &a.Severity, &a.Title, &a.Detail, &delivered, &a.Error); err != nil {
			return nil, err
		}
		a.At = time.Unix(at, 0).UTC()
		a.Delivered = delivered == 1
		out = append(out, a)
	}
	return out, rows.Err()
}

// LastAlert is when a key last fired, for cooldowns.
func (s *SQLite) LastAlert(ctx context.Context, key string) (time.Time, bool, error) {
	var at int64
	err := s.calls.QueryRowContext(ctx, `SELECT at_unix FROM alerts WHERE key = ? ORDER BY id DESC LIMIT 1`, key).Scan(&at)
	if err == sql.ErrNoRows {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	return time.Unix(at, 0).UTC(), true, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
