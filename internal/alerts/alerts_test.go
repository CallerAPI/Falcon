package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/callerapi/falcon/internal/score"
	"github.com/callerapi/falcon/internal/store"
)

func seed(t *testing.T, db store.Store, n int, action score.Action, spc, verstat string) {
	t.Helper()
	for i := 0; i < n; i++ {
		_, err := db.Insert(context.Background(), store.Event{
			ReceivedAt: time.Now().UTC(), Action: action, RiskScore: 50,
			From: "+1312555" + itoa(1000+i), To: "+14155550100", SourceIP: "203.0.113.9",
			SignerSPC: spc, SignerName: "Kestrel Gateway", Verstat: verstat, Attest: "A",
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

func TestAlertsFireOnceWithinCooldownAndDeliver(t *testing.T) {
	db, err := store.OpenSQLite(t.TempDir() + "/a.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	seed(t, db, 60, score.ActionReject, "8080", "TN-Validation-Failed")
	seed(t, db, 20, score.ActionAllow, "7421", "TN-Validation-Passed")

	var got []map[string]any
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		got = append(got, m)
	}))
	defer hook.Close()

	th := Defaults()
	th.WebhookURL = hook.URL
	w := &Watcher{Sources: Sources{
		Store:      db,
		Thresholds: func(context.Context) (Thresholds, error) { return th, nil },
		TrustAge:   func() (time.Duration, bool) { return 30 * time.Hour, true },
		Version:    "test",
	}}

	fired := w.Evaluate(context.Background())
	keys := map[string]bool{}
	for _, f := range fired {
		keys[f.Key] = true
	}
	for _, want := range []string{"reject_rate", "verify_fail_rate", "signer_reject:8080", "trust_stale"} {
		if !keys[want] {
			t.Fatalf("missing %s in %v", want, keys)
		}
	}
	if keys["signer_reject:7421"] {
		t.Fatal("clean signer alerted")
	}

	w.Tick(context.Background())
	w.Tick(context.Background())
	if len(got) != len(fired) {
		t.Fatalf("webhook calls = %d, want %d (cooldown must suppress the second tick)", len(got), len(fired))
	}
	if txt, _ := got[0]["text"].(string); !strings.HasPrefix(txt, "[falcon ") {
		t.Fatalf("slack text: %q", txt)
	}
	stored, _ := db.Alerts(context.Background(), 10)
	if len(stored) != len(fired) || !stored[0].Delivered {
		t.Fatalf("stored alerts: %+v", stored)
	}
}

// silentStore is a database that does not answer in time.
type silentStore struct{ store.Store }

func (silentStore) LastAlert(context.Context, string) (time.Time, bool, error) {
	return time.Time{}, false, context.DeadlineExceeded
}

func (silentStore) AddAlert(context.Context, store.Alert) (int64, error) {
	return 0, context.DeadlineExceeded
}

// Every spoofed call brings the same alert. The operator gets one an hour,
// also while the webhook is slow, after a restart, and when the database
// does not answer and has used up the time of the caller.
func TestOneAlertAnHourForManyCalls(t *testing.T) {
	db, err := store.OpenSQLite(t.TempDir() + "/c.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var sent atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		sent.Add(1)
		time.Sleep(50 * time.Millisecond)
	}))
	defer hook.Close()
	now := time.Now().UTC()
	watch := func(s store.Store) *Watcher {
		return &Watcher{
			Sources: Sources{Store: s, Thresholds: func(context.Context) (Thresholds, error) { return Thresholds{WebhookURL: hook.URL}, nil }},
			Now:     func() time.Time { return now },
		}
	}
	burst := func(ctx context.Context, w *Watcher, want int32) {
		t.Helper()
		sent.Store(0)
		var wg sync.WaitGroup
		for range 20 {
			wg.Go(func() { w.FireNow(ctx, Fired{Key: "spoof:acme", Severity: "critical"}) })
		}
		wg.Wait()
		if n := sent.Load(); n != want {
			t.Errorf("%d webhooks for 20 calls, want %d", n, want)
		}
	}
	expired, cancel := context.WithCancel(context.Background())
	cancel()

	first := watch(db)
	burst(context.Background(), first, 1)
	burst(context.Background(), watch(db), 0) // a restart
	burst(expired, watch(silentStore{db}), 1)
	now = now.Add(61 * time.Minute)
	burst(context.Background(), first, 1)
}

// flakyStore is a database that stops answering when told to.
type flakyStore struct {
	store.Store
	silent atomic.Bool
}

func (f *flakyStore) LastAlert(ctx context.Context, key string) (time.Time, bool, error) {
	if f.silent.Load() {
		return time.Time{}, false, context.DeadlineExceeded
	}
	return f.Store.LastAlert(ctx, key)
}

// After a restart the store knows the alert of this hour. When the store
// stops answering later in that hour, no second alert goes out.
func TestNoSecondAlertWhenTheStoreFailsAfterARestart(t *testing.T) {
	db, err := store.OpenSQLite(t.TempDir() + "/d.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var sent atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { sent.Add(1) }))
	defer hook.Close()
	now := time.Now().UTC()
	watch := func(s store.Store) *Watcher {
		return &Watcher{
			Sources: Sources{Store: s, Thresholds: func(context.Context) (Thresholds, error) { return Thresholds{WebhookURL: hook.URL}, nil }},
			Now:     func() time.Time { return now },
		}
	}
	fire := func(w *Watcher, step string, want int32) {
		t.Helper()
		w.FireNow(context.Background(), Fired{Key: "spoof:acme", Severity: "critical"})
		if n := sent.Load(); n != want {
			t.Errorf("%s: %d webhooks, want %d", step, n, want)
		}
	}
	fire(watch(db), "first call", 1)

	flaky := &flakyStore{Store: db}
	restarted := watch(flaky)
	now = now.Add(10 * time.Minute)
	fire(restarted, "after a restart", 1)
	flaky.silent.Store(true)
	fire(restarted, "store silent, same hour", 1)
	now = now.Add(51 * time.Minute)
	fire(restarted, "store silent, next hour", 2)

	now = now.Add(61 * time.Minute)
	restarted.FireNow(context.Background(), Fired{Key: "spoof:other", Severity: "critical"})
	if len(restarted.fired) != 1 {
		t.Errorf("keys of the last hour stay in memory: %v", restarted.fired)
	}
}

// The alert is about calls that a customer sends. Spam to its numbers is not
// its fault, and one rejected call in a hundred is not a case.
func TestCustomerRejectAlert(t *testing.T) {
	db, err := store.OpenSQLite(t.TempDir() + "/c.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	add := func(customer, direction string, action score.Action, n int) {
		for i := range n {
			if _, err := db.Insert(context.Background(), store.Event{ReceivedAt: time.Now().UTC(), Action: action, Customer: customer, Direction: direction, From: "+1" + itoa(i%7), To: direction + itoa(i%11)}); err != nil {
				t.Fatal(err)
			}
		}
	}
	add("bad", "outbound", score.ActionReject, 40)
	add("bad", "outbound", score.ActionAllow, 60)
	add("bad", "inbound", score.ActionAllow, 90)
	add("called", "inbound", score.ActionReject, 100)
	add("called", "outbound", score.ActionAllow, 50)
	add("good", "outbound", score.ActionReject, 1)
	add("good", "outbound", score.ActionAllow, 99)
	add("small", "outbound", score.ActionReject, 49)
	add("edge", "outbound", score.ActionReject, 15) // exactly 30 percent of 50
	add("edge", "outbound", score.ActionAllow, 35)
	th := Defaults()
	th.RejectPct = 0
	w := &Watcher{Sources: Sources{Store: db, Thresholds: func(context.Context) (Thresholds, error) { return th, nil }}}
	fired := w.Evaluate(context.Background())
	if len(fired) != 2 || fired[0].Key != "customer_reject:bad" || fired[1].Key != "customer_reject:edge" {
		t.Fatalf("fired %+v", fired)
	}
	d := fired[0].Data
	if d["calls"] != 100 || d["rejects"] != 40 || d["reject_pct"] != 40 || d["distinct_callees"] != 11 {
		t.Errorf("data %+v", d)
	}
}

// The start values must not page for a rule that the operator turned off, and
// an alert whose webhook can not be read says so.
func TestNoStartValuesWhenTheSettingsCanNotBeRead(t *testing.T) {
	db, err := store.OpenSQLite(t.TempDir() + "/e.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	seed(t, db, 60, score.ActionReject, "8080", "TN-Validation-Failed")
	w := &Watcher{Sources: Sources{Store: db, Thresholds: func(context.Context) (Thresholds, error) { return Defaults(), errors.New("no time left") }}}
	if fired := w.Evaluate(t.Context()); len(fired) != 0 {
		t.Errorf("fired %+v", fired)
	}
	w.FireNow(t.Context(), Fired{Key: "spoof:acme"})
	w.Thresholds = func(context.Context) (Thresholds, error) { return Thresholds{WebhookURL: "http://127.0.0.1:1"}, nil }
	w.FireNow(t.Context(), Fired{Key: "spoof:other"})
	list, err := db.Alerts(t.Context(), 10)
	if err != nil || len(list) != 2 || list[1].Error != "no time left" {
		t.Fatalf("stored %+v, %v", list, err)
	}
	for _, a := range list {
		if a.Delivered || a.Error == "" {
			t.Errorf("%s was not sent, stored as %+v", a.Key, a)
		}
	}
}

func TestAlertsRespectMinCalls(t *testing.T) {
	db, _ := store.OpenSQLite(t.TempDir() + "/b.db")
	defer db.Close()
	seed(t, db, 10, score.ActionReject, "8080", "TN-Validation-Failed")
	w := &Watcher{Sources: Sources{Store: db, Thresholds: func(context.Context) (Thresholds, error) { return Defaults(), nil }}}
	if fired := w.Evaluate(context.Background()); len(fired) != 0 {
		t.Fatalf("fired below min calls: %+v", fired)
	}
}
