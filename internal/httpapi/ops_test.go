package httpapi

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/callerapi/falcon/internal/alerts"
	"github.com/callerapi/falcon/internal/score"
	"github.com/callerapi/falcon/internal/store"
)

func TestAuditRecordsMutationsWithActor(t *testing.T) {
	srv, _ := newTestServer(t)
	if w := do(t, srv, http.MethodPost, "/v1/rules", map[string]any{"kind": "deny", "subject": "spc", "value": "8080", "note": "test"}); w.Code != http.StatusCreated {
		t.Fatalf("add rule: %d %s", w.Code, w.Body.String())
	}
	if w := do(t, srv, http.MethodPut, "/v1/settings", map[string]int{"retention_days": 45}); w.Code != 200 {
		t.Fatalf("settings: %d", w.Code)
	}
	w := do(t, srv, http.MethodGet, "/v1/audit", nil)
	var got struct {
		Data []store.AuditEntry `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &got)
	if len(got.Data) != 2 {
		t.Fatalf("audit entries = %d: %+v", len(got.Data), got.Data)
	}
	if got.Data[0].Action != "settings" || got.Data[1].Action != "rule.add" {
		t.Fatalf("order/actions: %+v", got.Data)
	}
	if !strings.HasPrefix(got.Data[1].Actor, "token@") || !strings.Contains(got.Data[1].Subject, "deny spc 8080") {
		t.Fatalf("actor/subject: %+v", got.Data[1])
	}
}

func TestAlertSettingsRoundTripAndTest(t *testing.T) {
	srv, _ := newTestServer(t)
	var hits atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer hook.Close()
	srv.Alerts = &alerts.Watcher{Sources: alerts.Sources{Store: srv.Store, Thresholds: srv.AlertThresholds}}

	w := do(t, srv, http.MethodPut, "/v1/alerts/settings", map[string]any{"alert_webhook_url": hook.URL, "alert_signer_reject_pct": 40})
	if w.Code != 200 {
		t.Fatalf("put: %d %s", w.Code, w.Body.String())
	}
	th, _ := srv.AlertThresholds(context.Background())
	if th.WebhookURL != hook.URL || th.SignerRejectPct != 40 || th.MinCalls != alerts.Defaults().MinCalls {
		t.Fatalf("thresholds: %+v", th)
	}
	if w := do(t, srv, http.MethodPost, "/v1/alerts/test", nil); w.Code != 200 || hits.Load() != 1 {
		t.Fatalf("test alert: %d hits=%d %s", w.Code, hits.Load(), w.Body.String())
	}
	if w := do(t, srv, http.MethodPut, "/v1/alerts/settings", map[string]any{"alert_webhook_url": "ftp://x"}); w.Code != http.StatusBadRequest {
		t.Fatalf("bad scheme accepted: %d", w.Code)
	}
	for v, want := range map[int]int{-1: 400, 0: 200, 100000: 200, 100001: 400} {
		if w := do(t, srv, http.MethodPut, "/v1/alerts/settings", map[string]any{"alert_customer_reject_pct": v}); w.Code != want {
			t.Errorf("alert_customer_reject_pct %d: %d, want %d", v, w.Code, want)
		}
	}
	w = do(t, srv, http.MethodGet, "/v1/audit", nil)
	if !strings.Contains(w.Body.String(), `\"alert_webhook_url\":\"set\"`) {
		t.Fatalf("audit must not carry the webhook url: %s", w.Body.String())
	}
}

// The page saves all alert settings at once. Start values in place of the saved
// ones would be written with the next save.
func TestAlertSettingsStayWhenTheyCanNotBeRead(t *testing.T) {
	srv, db := newTestServer(t)
	srv.Alerts = &alerts.Watcher{Sources: alerts.Sources{Store: db, Thresholds: srv.AlertThresholds}}
	const path = "/v1/alerts/settings"
	if w := do(t, srv, http.MethodPut, path, map[string]any{"alert_webhook_url": "https://hooks.example/x", "alert_signer_reject_pct": 40}); w.Code != http.StatusOK {
		t.Fatalf("save: %d %s", w.Code, w.Body)
	}
	saved := do(t, srv, http.MethodGet, path, nil).Body.String()

	for _, c := range []struct {
		method, path string
		body         any
	}{
		{http.MethodPut, path, map[string]any{"alert_reject_pct": 20}},
		{http.MethodGet, path, nil},
		{http.MethodGet, "/v1/alerts", nil},
		{http.MethodPost, "/v1/alerts/test", nil},
	} {
		srv.Store = &oneBadRead{db, 0}
		if w := do(t, srv, c.method, c.path, c.body); w.Code != http.StatusInternalServerError {
			t.Errorf("%s %s without the saved values: %d %s", c.method, c.path, w.Code, w.Body)
		}
	}
	srv.Store = db
	if got := do(t, srv, http.MethodGet, path, nil).Body.String(); got != saved {
		t.Errorf("saved %s\nnow   %s", saved, got)
	}
}

// Each save sends one field. The second one starts while the first has read and
// not written.
func TestTwoAlertSavesAtOnceBothStay(t *testing.T) {
	srv, db := newTestServer(t)
	save := func(body any) {
		if w := do(t, srv, http.MethodPut, "/v1/alerts/settings", body); w.Code != http.StatusOK {
			t.Errorf("save %v: %d %s", body, w.Code, w.Body)
		}
	}
	done := make(chan struct{})
	srv.Store = &duringRead{db, func() {
		go func() {
			defer close(done)
			save(map[string]any{"alert_webhook_url": "https://hooks.example/x"})
		}()
		select {
		case <-done:
		case <-time.After(200 * time.Millisecond):
		}
	}}
	save(map[string]any{"alert_reject_pct": 20})
	<-done
	if th, err := srv.AlertThresholds(t.Context()); err != nil || th.WebhookURL != "https://hooks.example/x" || th.RejectPct != 20 {
		t.Errorf("after two saves at once: %+v, %v", th, err)
	}
}

// A client that sends its body slowly does not hold up the save of another.
func TestASlowAlertSaveHoldsUpNoOther(t *testing.T) {
	srv, _ := newTestServer(t)
	save := func(body io.ReadCloser) {
		defer body.Close()
		req := httptest.NewRequest(http.MethodPut, "/v1/alerts/settings", body)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Falcon-Token", "secret")
		w := httptest.NewRecorder()
		if srv.Handler().ServeHTTP(w, req); w.Code != http.StatusOK {
			t.Errorf("save: %d %s", w.Code, w.Body)
		}
	}
	body, client := io.Pipe()
	slow, quick := make(chan struct{}), make(chan struct{})
	go func() { defer close(slow); save(body) }()
	_, _ = io.WriteString(client, `{"alert_reject_pct":`) // returns when the save reads it
	go func() { defer close(quick); save(io.NopCloser(strings.NewReader(`{"alert_min_calls":7}`))) }()
	select {
	case <-quick:
	case <-time.After(5 * time.Second):
		t.Error("a save waits for the body of another")
	}
	_, _ = io.WriteString(client, `20}`)
	<-slow
	<-quick
	if th, err := srv.AlertThresholds(t.Context()); err != nil || th.MinCalls != 7 || th.RejectPct != 20 {
		t.Errorf("after both saves: %+v, %v", th, err)
	}
}

func TestTracebackPackCarriesEventsAndRawSIP(t *testing.T) {
	srv, db := newTestServer(t)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		_, err := db.Insert(ctx, store.Event{
			ReceivedAt: time.Now().UTC(), Action: score.ActionReject, RiskScore: 90,
			From: "+13125550188", To: "+14155550100", SourceIP: "203.0.113.9",
			SignerSPC: "8080", SignerName: "Kestrel Gateway", Verstat: "TN-Validation-Failed",
			RawSIP: "INVITE sip:+14155550100@x SIP/2.0\r\nFrom: <sip:+13125550188@y>\r\n\r\n",
			Shaken: json.RawMessage(`{"x5u":"https://cert.example/k.pem"}`),
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if w := do(t, srv, http.MethodGet, "/v1/traceback.zip", nil); w.Code != http.StatusBadRequest {
		t.Fatalf("no filter accepted: %d", w.Code)
	}
	w := do(t, srv, http.MethodGet, "/v1/traceback.zip?spc=8080", nil)
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/zip" {
		t.Fatalf("zip: %d %s", w.Code, w.Header().Get("Content-Type"))
	}
	zr, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]string{}
	for _, f := range zr.File {
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		rc.Close()
		names[f.Name] = string(b)
	}
	for _, want := range []string{"summary.json", "events.csv", "events.json", "README.txt"} {
		if _, ok := names[want]; !ok {
			t.Fatalf("missing %s in %v", want, keys(names))
		}
	}
	sipFiles := 0
	for n := range names {
		if strings.HasPrefix(n, "sip/") {
			sipFiles++
		}
	}
	if sipFiles != 3 {
		t.Fatalf("sip files = %d", sipFiles)
	}
	if !strings.Contains(names["events.csv"], "+13125550188") || !strings.Contains(names["events.csv"], "https://cert.example/k.pem") {
		t.Fatalf("csv: %s", names["events.csv"])
	}
	var summary map[string]any
	_ = json.Unmarshal([]byte(names["summary.json"]), &summary)
	if summary["events"].(float64) != 3 {
		t.Fatalf("summary: %v", summary)
	}
}

func TestThresholdsPersistAndApply(t *testing.T) {
	srv, _ := newTestServer(t)
	w := do(t, srv, http.MethodPut, "/v1/settings", map[string]int{"flag_score": 20, "challenge_score": 45, "reject_score": 70})
	if w.Code != http.StatusOK {
		t.Fatalf("save: %d %s", w.Code, w.Body.String())
	}
	got := srv.Engine.Thresholds()
	if got.Flag != 20 || got.Challenge != 45 || got.Reject != 70 {
		t.Fatalf("live = %+v", got)
	}
	srv.Engine.SetThresholds(score.Thresholds{Flag: 40, Challenge: 60, Reject: 80})
	if err := srv.LoadThresholds(context.Background()); err != nil {
		t.Fatal(err)
	}
	got = srv.Engine.Thresholds()
	if got.Flag != 20 || got.Challenge != 45 || got.Reject != 70 {
		t.Fatalf("reloaded = %+v", got)
	}
	if w := do(t, srv, http.MethodPut, "/v1/settings", map[string]int{"flag_score": 90, "challenge_score": 10, "reject_score": 80}); w.Code != http.StatusBadRequest {
		t.Fatalf("order: %d %s", w.Code, w.Body.String())
	}
	if got = srv.Engine.Thresholds(); got.Challenge != 45 {
		t.Fatalf("rejected write changed live set: %+v", got)
	}
	srv.Store = &oneBadRead{srv.Store, 0}
	if err := srv.LoadThresholds(context.Background()); err == nil {
		t.Fatal("a start without the saved values must fail")
	}
}

func keys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
