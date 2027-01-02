package store

import (
	"cmp"
	"context"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/callerapi/falcon/internal/score"
)

func planOf(t *testing.T, s *SQLite, q string, args ...any) string {
	t.Helper()
	rows, err := s.reports.Query("EXPLAIN QUERY PLAN "+q, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan strings.Builder
	for rows.Next() {
		var id, parent, unused int
		var step string
		if err := rows.Scan(&id, &parent, &unused, &step); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(step + "\n")
	}
	return plan.String()
}

// With 200 calls a second a window of 15 minutes has 180,000 calls. A read
// that needs a column outside the index opens every one of them.
func TestOverviewReadsOnlyTheIndex(t *testing.T) {
	s, _ := openTest(t)
	for name, c := range map[string]struct {
		q    string
		args []any
	}{
		"summary":          {summaryQuery, []any{1, 2}},
		"latency":          {latencyQuery, []any{1, 2}},
		"signers":          {signersQuery, []any{1, 2, 50}},
		"rejected sources": {rejectedSourcesQuery, []any{1, 2, 50}},
		"flagged callers":  {flaggedCallersQuery, []any{1, 2, 25}},
	} {
		plan := planOf(t, s, c.q, c.args...)
		if !strings.Contains(plan, "SEARCH events USING COVERING INDEX events_window (received_unix>? AND received_unix<?)") {
			t.Errorf("%s:\n%s", name, plan)
		}
		if name == "summary" && strings.Contains(plan, "TEMP B-TREE") {
			t.Errorf("%s sorts:\n%s", name, plan)
		}
	}
}

// A report that needs the calls themselves reads them in the order of the
// file. From a disk the order of events_window takes 1.6 times as long.
func TestReportsReadTheCallsInOrder(t *testing.T) {
	s, _ := openTest(t)
	for _, col := range []string{"user_agent", "attest", "provider", "customer", "to_num", "reasons"} {
		plan := planOf(t, s, "SELECT "+col+", COUNT(*) FROM events WHERE received_unix >= ? AND received_unix < ? GROUP BY 1", 1, 2)
		if !strings.Contains(plan, "USING INDEX events_received_unix (received_unix>? AND received_unix<?)") {
			t.Errorf("%s:\n%s", col, plan)
		}
	}
}

// The index on action has no usable time. A read of a window that takes it
// goes through every blocked or every allowed call ever stored.
func TestWindowsDoNotUseTheIndexOnAction(t *testing.T) {
	s, _ := openTest(t)
	window := "SEARCH events USING INDEX events_window (received_unix>? AND received_unix<?)"
	inOrder := "SEARCH events USING INDEX events_received_unix (received_unix>? AND received_unix<?)"
	for _, c := range []struct {
		f    Filter
		want string
	}{
		{Filter{Action: "reject"}, window},
		{Filter{Verdict: VerdictBlocked}, window},
		{Filter{Verdict: VerdictFlagged}, window},
		{Filter{Verdict: VerdictStopped}, window},
		{Filter{Verdict: VerdictBlocked, Q: "caller_id_not_owned", Direction: "outbound"}, window},
		{Filter{Verdict: VerdictBlocked, Customer: "c"}, "USING INDEX events_customer (customer=? AND received_unix>? AND received_unix<?)"},
		{Filter{Verdict: VerdictBlocked, IP: "c"}, "USING INDEX events_source_ip (source_ip=? AND received_unix>? AND received_unix<?)"},
		{Filter{Verdict: VerdictFlagged, SPC: "c"}, "USING INDEX events_signer (signer_spc=? AND received_unix>? AND received_unix<?)"},
		{Filter{Verdict: VerdictStopped, Provider: "c"}, "USING INDEX events_provider (provider=? AND received_unix>? AND received_unix<?)"},
		{Filter{Action: "reject", Fingerprint: "c"}, "USING INDEX events_fingerprint (fingerprint=? AND received_unix>? AND received_unix<?)"},
		{Filter{Verdict: "all"}, inOrder},
		{Filter{Action: "allow"}, inOrder},
		{Filter{Verdict: VerdictAllowed}, inOrder},
		{Filter{}, inOrder},
		{Filter{AfterID: 3}, "SEARCH events USING INTEGER PRIMARY KEY (rowid>?)"},
		{Filter{AfterID: 3, Verdict: VerdictStopped}, "SEARCH events USING INTEGER PRIMARY KEY (rowid>?)"},
	} {
		c.f.From, c.f.To = time.Unix(1, 0), time.Unix(2, 0)
		q, args := queryFor(c.f)
		if plan := planOf(t, s, q, args...); !strings.Contains(plan, c.want) {
			t.Errorf("%+v:\n%s", c.f, plan)
		}
	}
	if plan := planOf(t, s, "SELECT COUNT(*) FROM events WHERE "+cleanWhere, 1, 2, 3); !strings.Contains(plan, inOrder) {
		t.Errorf("rollup:\n%s", plan)
	}
	if plan := planOf(t, s, rejectedCustomersQuery, 1, 2, 50, 30); !strings.Contains(plan, window) {
		t.Errorf("rejected customers:\n%s", plan)
	}
	// Without a window that index is the right one.
	q, args := queryFor(Filter{Verdict: VerdictBlocked})
	if plan := planOf(t, s, q, args...); !strings.Contains(plan, "SEARCH events USING INDEX events_action (action=?)") {
		t.Errorf("no window:\n%s", plan)
	}
}

func TestOldIndexesGo(t *testing.T) {
	path := filepath.Join(t.TempDir(), "falcon.db")
	s, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`DROP INDEX events_window;
CREATE INDEX events_received_at ON events(received_at DESC);
CREATE INDEX events_latency ON events(received_unix, latency_us);`); err != nil {
		t.Fatal(err)
	}
	addCall(t, s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if s, err = OpenSQLite(path); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var old, window int
	if err := s.db.QueryRow(`SELECT SUM(name IN ('events_received_at', 'events_latency')), SUM(name = 'events_window') FROM sqlite_master WHERE type = 'index'`).Scan(&old, &window); err != nil {
		t.Fatal(err)
	}
	if old != 0 || window != 1 {
		t.Errorf("%d old indexes, %d new", old, window)
	}
	if st, err := s.Summary(context.Background(), time.Now().Add(-time.Hour), time.Now().Add(time.Minute)); err != nil || st.Total != 1 {
		t.Errorf("%d calls, want 1, %v", st.Total, err)
	}
}

// The Overview reads give the same numbers as a count over the calls and as
// the reports that open every call.
func TestOverviewReadsMatchTheCalls(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	rnd := rand.New(rand.NewPCG(1, 2))
	pick := func(v ...string) string { return v[rnd.IntN(len(v))] }
	start := time.Unix(1_800_000_000, 0).UTC()
	from, to := start.Add(90*time.Second), start.Add(10*time.Minute)
	var in []Event
	for i := range 800 {
		ev := Event{
			ReceivedAt: start.Add(time.Duration(rnd.IntN(720)) * time.Second), Action: score.Action(pick("allow", "allow", "flag", "challenge", "reject")),
			RiskScore: rnd.IntN(101), SourceIP: pick("", "10.0.0.1", "10.0.0.2", "10.0.0.3"), From: pick("", "+1", "+2", "+3", "+4", "+5"), To: fmt.Sprint("+9", rnd.IntN(40)),
			Verstat: pick("", "TN-Validation-Passed", "TN-Validation-Failed"), SignerSPC: pick("", "901A", "902B"), CallID: fmt.Sprint(i),
			LatencyUS: int64(rnd.IntN(60)) * 100, Held: rnd.IntN(9) == 0, Reasons: []score.Reason{{Code: pick("a", "b"), Weight: 1 + rnd.IntN(9)}},
		}
		if ev.SignerSPC != "" {
			ev.SignerName = "Signer " + ev.SignerSPC
		}
		if _, err := s.Insert(ctx, ev); err != nil {
			t.Fatal(err)
		}
		if !ev.ReceivedAt.Before(from) && ev.ReceivedAt.Before(to) {
			in = append(in, ev)
		}
	}

	// A row of a fleet member that runs an old version can have no value.
	if _, err := s.db.Exec(`INSERT INTO events (received_at, received_unix, action, risk_score) VALUES ('', ?, 'allow', 7)`, from.Unix()); err != nil {
		t.Fatal(err)
	}
	in = append(in, Event{ReceivedAt: from, Action: score.ActionAllow, RiskScore: 7})

	want := Stats{Total: len(in), ByAction: map[string]int{}, ByVerstat: map[string]int{}, StepSeconds: 60}
	for m := from.Truncate(time.Minute); m.Before(to); m = m.Add(time.Minute) {
		want.Timeseries = append(want.Timeseries, Bucket{TS: m})
	}
	var lat []int64
	sum, latSum := 0, int64(0)
	for _, ev := range in {
		b := &want.Timeseries[int(ev.ReceivedAt.Truncate(time.Minute).Sub(from.Truncate(time.Minute))/time.Minute)]
		b.Count++
		b.Avg += float64(ev.RiskScore)
		*map[score.Action]*int{"allow": &b.Allow, "flag": &b.Flag, "challenge": &b.Challenge, "reject": &b.Reject}[ev.Action]++
		want.ByAction[string(ev.Action)]++
		want.Held += boolInt(ev.Held)
		verstat := ev.Verstat
		if verstat == "" {
			verstat = "none"
		}
		want.ByVerstat[verstat]++
		sum += ev.RiskScore
		if ev.LatencyUS > 0 {
			lat, latSum = append(lat, ev.LatencyUS), latSum+ev.LatencyUS
		}
	}
	want.AvgScore = float64(sum) / float64(len(in))
	for i := range want.Timeseries {
		want.Timeseries[i].Avg /= float64(want.Timeseries[i].Count)
	}
	if got, err := s.Summary(ctx, from, to); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("summary %+v\nwant    %+v\n%v", got, want, err)
	}

	slices.Sort(lat)
	n := float64(len(lat) - 1)
	wantLat := LatencyStats{Count: len(lat), AvgMS: float64(latSum) / float64(len(lat)) / 1000,
		P50MS: float64(lat[int(n*0.5)]) / 1000, P95MS: float64(lat[int(n*0.95)]) / 1000}
	if got, err := s.Latency(ctx, from, to); err != nil || got != wantLat {
		t.Errorf("latency %+v, want %+v, %v", got, wantLat, err)
	}

	for by, read := range map[string]func(context.Context, time.Time, time.Time, int) ([]Party, error){"signer": s.Signers, "ip": s.RejectedSources} {
		all, err := s.Parties(ctx, by, from, to, 50)
		if err != nil || len(all) < 2 {
			t.Fatal(by, all, err)
		}
		for i, p := range all {
			all[i] = Party{Name: p.Name, Label: p.Label, Total: p.Total, Reject: p.Reject, Failed: p.Failed}
			if by == "ip" {
				all[i].Failed = 0
			}
		}
		if got, err := read(ctx, from, to, 50); err != nil || !reflect.DeepEqual(got, all) {
			t.Errorf("%s: %+v\nwant %+v\n%v", by, got, all, err)
		}
	}

	// Every third call is one that a customer sent.
	if _, err := s.db.Exec(`UPDATE events SET customer = 'c' || (id % 4), direction = CASE WHEN id % 3 = 0 THEN 'outbound' ELSE 'inbound' END`); err != nil {
		t.Fatal(err)
	}
	customers, err := s.Parties(ctx, "customer", from, to, 50)
	if err != nil || len(customers) != 4 {
		t.Fatal(customers, err)
	}
	slices.SortFunc(customers, func(a, b Party) int { return cmp.Or(b.Total-a.Total, strings.Compare(a.Name, b.Name)) })
	for i, p := range customers {
		if err := s.db.QueryRow(`SELECT COUNT(DISTINCT to_num) FROM events WHERE customer = ? AND direction = 'outbound' AND received_unix >= ? AND received_unix < ?`,
			p.Name, from.Unix(), to.Unix()).Scan(&customers[i].Destinations); err != nil {
			t.Fatal(err)
		}
	}
	for pct := range 40 {
		var want []Party
		for _, p := range customers {
			if p.Reject > 0 && p.Total >= 45 && p.Reject*100/p.Total >= pct {
				want = append(want, Party{Name: p.Name, Total: p.Total, Reject: p.Reject, Destinations: p.Destinations})
			}
		}
		if got, err := s.RejectedCustomers(ctx, from, to, 45, pct); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("customers at %d percent: %+v\nwant %+v\n%v", pct, got, want, err)
		}
	}

	// Suspects opens every call. These are the fields that both have.
	flagged, err := s.Suspects(ctx, from, to, "", 100)
	if err != nil || len(flagged) != 5 {
		t.Fatal(flagged, err)
	}
	for i, c := range flagged {
		flagged[i] = Suspect{Number: c.Number, Held: c.Held, Destinations: c.Destinations}
	}
	got, err := s.FlaggedCallers(ctx, from, to, 25)
	for i := range got {
		if len(got[i].Reasons) != 2 {
			t.Errorf("%s has the reasons %+v, want a and b", got[i].Number, got[i].Reasons)
		}
		got[i].Reasons = nil
	}
	if err != nil || !reflect.DeepEqual(got, flagged) {
		t.Errorf("flagged callers %+v\nwant %+v\n%v", got, flagged, err)
	}

	empty := start.Add(-time.Hour)
	if got, err := s.Summary(ctx, empty, start); err != nil || got.Total != 0 || got.AvgScore != 0 || len(got.Timeseries) != 60 {
		t.Errorf("no calls: %+v, %v", got, err)
	}
	if got, err := s.Latency(ctx, empty, start); err != nil || got != (LatencyStats{}) {
		t.Errorf("no calls: %+v, %v", got, err)
	}
}

// A number that Falcon only rejects or only allows is no flagged caller. The
// most flagged number comes first, also when others call more, and its
// reasons come from its newest flagged calls.
func TestFlaggedCallersRanksByFlaggedCalls(t *testing.T) {
	s, _ := openTest(t)
	ctx, now := context.Background(), time.Now()
	add := func(from string, action score.Action, risk, n int, code string) {
		for i := range n {
			if _, err := s.Insert(ctx, Event{ReceivedAt: now, From: from, To: fmt.Sprint(from, code, i), Action: action, RiskScore: risk, Reasons: []score.Reason{{Code: code, Weight: 1}}}); err != nil {
				t.Fatal(err)
			}
		}
		now = now.Add(time.Second)
	}
	from := now.Add(-time.Minute)
	add("rejected", score.ActionReject, 100, 90, "spam_feed_hit")
	add("busy", score.ActionAllow, 10, 90, "missing_identity")
	add("dialer", score.ActionFlag, 50, 20, "too_old")
	add("dialer", score.ActionFlag, 50, 30, "sequential_dialing")
	add("dialer", score.ActionChallenge, 50, 20, "caller_fanout")
	add("dialer", score.ActionAllow, 10, 70, "missing_identity")
	for i := range 30 {
		add(fmt.Sprintf("once%02d", i), score.ActionFlag, 50, 1, "caller_fanout")
	}
	add("worse", score.ActionChallenge, 70, 1, "caller_fanout")
	add("reached", score.ActionAllow, 10, 40, "missing_identity")
	add("reached", score.ActionFlag, 50, 1, "caller_fanout")
	add("wide", score.ActionFlag, 50, 2, "caller_fanout")
	add("narrow", score.ActionFlag, 50, 1, "caller_fanout")
	add("narrow", score.ActionFlag, 50, 1, "caller_fanout")
	got, err := s.FlaggedCallers(ctx, from, now, 25)
	if err != nil || len(got) != 25 {
		t.Fatalf("%d callers, %v", len(got), err)
	}
	want := []Suspect{
		{Number: "dialer", Held: 70, Destinations: 140, Reasons: []ReasonHit{{"sequential_dialing", 30, 30}, {"caller_fanout", 20, 20}}},
		{Number: "wide", Held: 2, Destinations: 2, Reasons: []ReasonHit{{"caller_fanout", 2, 2}}},
		{Number: "narrow", Held: 2, Destinations: 1, Reasons: []ReasonHit{{"caller_fanout", 2, 2}}},
		{Number: "worse", Held: 1, Destinations: 1, Reasons: []ReasonHit{{"caller_fanout", 1, 1}}},
		{Number: "reached", Held: 1, Destinations: 41, Reasons: []ReasonHit{{"caller_fanout", 1, 1}}},
		{Number: "once00", Held: 1, Destinations: 1, Reasons: []ReasonHit{{"caller_fanout", 1, 1}}},
	}
	if !reflect.DeepEqual(got[:len(want)], want) {
		t.Errorf("%+v\nwant %+v", got[:len(want)], want)
	}
}

// The FCC line and the signer alert go by the name. A certificate without one
// must not take it away, and a call outside the window has no say.
func TestSignersNameTheNewestCertificateWithAName(t *testing.T) {
	s, _ := openTest(t)
	ctx, now := context.Background(), time.Now()
	for i, name := range []string{"Zulu Telecom", "Acme Telecom", "", "After the window"} {
		if _, err := s.Insert(ctx, Event{ReceivedAt: now.Add(time.Duration(i) * time.Minute), SignerSPC: "901A", SignerName: name, Action: score.ActionAllow}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.Signers(ctx, now, now.Add(3*time.Minute), 5)
	if err != nil || !reflect.DeepEqual(got, []Party{{Name: "901A", Label: "Acme Telecom", Total: 3}}) {
		t.Errorf("%+v, %v", got, err)
	}
}

// The signers come in the order of their code. When the count rises with it,
// each one pushes an earlier one out of the first rows. The names must be
// looked up after that, or SQLite looks up one for every signer.
func TestSignersLooksUpTheNamesItReturns(t *testing.T) {
	s, _ := openTest(t)
	ctx, now := context.Background(), time.Now()
	for i := range 6 {
		name := fmt.Sprint("Signer ", i)
		if i == 4 {
			name = ""
		}
		for range i + 1 {
			if _, err := s.Insert(ctx, Event{ReceivedAt: now, SignerSPC: fmt.Sprint("90", i), SignerName: name, Action: score.ActionAllow}); err != nil {
				t.Fatal(err)
			}
		}
	}
	want := []Party{{Name: "905", Label: "Signer 5", Total: 6}, {Name: "904", Total: 5}, {Name: "903", Label: "Signer 3", Total: 4}}
	if got, err := s.Signers(ctx, now, now.Add(time.Minute), 3); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%+v, %v\nwant %+v", got, err, want)
	}
	plan := planOf(t, s, signersQuery, 1, 2, 3)
	if first, _, ok := strings.Cut(plan, "SCAN s\n"); !ok || !strings.Contains(first, "FOR ORDER BY") || strings.Contains(first, "events_signer") {
		t.Errorf("names are looked up before the signers are sorted:\n%s", plan)
	}
}

// An INVITE can come without a called number, such as one to urn:service:sos.
func TestNoCalledNumberIsNoCallee(t *testing.T) {
	s, _ := openTest(t)
	ctx, now := context.Background(), time.Now()
	add := func(from, to string, action score.Action) {
		if _, err := s.Insert(ctx, Event{ReceivedAt: now, From: from, To: to, Action: action, Direction: "outbound", Customer: from}); err != nil {
			t.Fatal(err)
		}
	}
	for i, to := range []string{"+1", "+2", "+2", "", ""} {
		add("bad", to, []score.Action{score.ActionReject, score.ActionFlag}[i%2])
	}
	// Eight called numbers put a caller on the list of suspects.
	for i := range 8 {
		add("seven", strings.Repeat("9", i), score.ActionAllow)
	}
	to := now.Add(time.Minute)
	if got, err := s.RejectedCustomers(ctx, now, to, 5, 1); err != nil || len(got) != 1 || got[0].Destinations != 2 {
		t.Errorf("rejected customers: %+v, %v", got, err)
	}
	if got, err := s.FlaggedCallers(ctx, now, to, 5); err != nil || len(got) != 1 || got[0].Destinations != 2 {
		t.Errorf("flagged callers: %+v, %v", got, err)
	}
	if got, err := s.Suspects(ctx, now, to, "", 5); err != nil || len(got) != 1 || got[0].Destinations != 2 {
		t.Errorf("suspects: %+v, %v", got, err)
	}
	if got, err := s.CallerActivity(ctx, "bad", now); err != nil || got.Calls != 5 || got.DistinctCallees != 2 {
		t.Errorf("caller: %+v, %v", got, err)
	}
	if got, err := s.CustomerActivity(ctx, "bad", now); err != nil || got.Calls != 5 || got.DistinctCallees != 2 {
		t.Errorf("customer: %+v, %v", got, err)
	}
	// A switch adds this count to its own.
	if got, err := s.FleetActivity(ctx, now, "", 0); err != nil || got["bad"].Calls != 5 || got["bad"].DistinctCallees != 2 {
		t.Errorf("fleet: %+v, %v", got, err)
	}
	if got, err := s.WindowActivity(ctx, now); err != nil || got.Calls != 13 || got.DistinctCallees != 9 {
		t.Errorf("all calls: %+v, %v", got, err)
	}
}

func TestSuspectReasonsKeepTheDirection(t *testing.T) {
	s, _ := openTest(t)
	ctx, now := context.Background(), time.Now()
	for direction, code := range map[string]string{"outbound": "sent", "inbound": "received", "": "unnamed"} {
		if _, err := s.Insert(ctx, Event{ReceivedAt: now, From: "+1", Direction: direction, Action: score.ActionFlag, Reasons: []score.Reason{{Code: code, Weight: 1}}}); err != nil {
			t.Fatal(err)
		}
	}
	for direction, want := range map[string]string{"outbound": "sent", "inbound": "received unnamed", "": "received sent unnamed"} {
		got, err := s.Suspects(ctx, now.Add(-time.Minute), now.Add(time.Minute), direction, 5)
		if err != nil || len(got) != 1 {
			t.Fatal(got, err)
		}
		var codes []string
		for _, r := range got[0].Reasons {
			codes = append(codes, r.Code)
		}
		if strings.Join(codes, " ") != want {
			t.Errorf("%q: %v, want %s", direction, codes, want)
		}
	}
}
