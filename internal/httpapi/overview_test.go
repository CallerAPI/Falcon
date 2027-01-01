package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/callerapi/falcon/internal/numbercheck"
	"github.com/callerapi/falcon/internal/score"
	"github.com/callerapi/falcon/internal/store"
)

func seedCalls(t *testing.T, db *store.SQLite) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	for i := 0; i < 30; i++ {
		_, _ = db.Insert(ctx, store.Event{ReceivedAt: now.Add(-time.Duration(i) * time.Minute), Action: score.ActionFlag, RiskScore: 50,
			From: "+13125550188", To: fmt.Sprintf("+1415555%04d", i), CallID: fmt.Sprintf("fan-%d", i), LatencyUS: int64(1000 + i*100),
			Reasons: []score.Reason{{Code: "caller_fanout", Weight: 25}}})
	}
	_, _ = db.Insert(ctx, store.Event{ReceivedAt: now, Action: score.ActionReject, RiskScore: 100, From: "+18005550199", To: "+14155550100",
		CallID: "spam-1", LatencyUS: 3000, Reasons: []score.Reason{{Code: "spam_feed_hit", Weight: 100}}})
	_, _ = db.Insert(ctx, store.Event{ReceivedAt: now, Action: score.ActionAllow, RiskScore: 5, From: "+12125550111", To: "+14155550100", CallID: "ok-1", LatencyUS: 900})
}

func TestOverviewHasNumbersLatencyAndActions(t *testing.T) {
	srv, db := newTestServer(t)
	seedCalls(t, db)
	w := do(t, srv, http.MethodGet, "/v1/overview?range=24h", nil)
	if w.Code != 200 {
		t.Fatalf("overview %d %s", w.Code, w.Body.String())
	}
	var ov Overview
	if err := json.Unmarshal(w.Body.Bytes(), &ov); err != nil {
		t.Fatal(err)
	}
	if ov.Totals.Screened != 32 || ov.Totals.Blocked != 1 || ov.Totals.Flagged != 30 || ov.Totals.Allowed != 1 {
		t.Fatalf("totals %+v", ov.Totals)
	}
	if ov.Latency.Count != 32 || ov.Latency.AvgMS <= 0 || ov.Latency.P95MS < ov.Latency.P50MS {
		t.Fatalf("latency %+v", ov.Latency)
	}
	// One row per caller: the dialer's 30 calls fold into one row.
	if len(ov.Recent) != 2 {
		t.Fatalf("recent %+v", ov.Recent)
	}
	for _, r := range ov.Recent {
		if r.Why == "" || r.Code == "" {
			t.Fatalf("recent row without a reason %+v", r)
		}
		if r.From == "+13125550188" && r.Calls != 30 {
			t.Fatalf("dialer calls %d", r.Calls)
		}
	}
	var block *Insight
	for i := range ov.Insights {
		switch ov.Insights[i].Key {
		case "number:+13125550188":
			block = &ov.Insights[i]
		case "number:+18005550199":
			t.Fatal("a number Falcon already blocks on every call is an insight")
		}
	}
	if block == nil || block.Action == nil || block.Action.Rule == nil || block.Action.Rule.Value != "+13125550188" {
		t.Fatalf("no block action for the fan-out number: %+v", ov.Insights)
	}

	// Blocking the number takes the insight away.
	if w := do(t, srv, http.MethodPost, "/v1/rules", block.Action.Rule); w.Code != http.StatusCreated {
		t.Fatalf("rule %d %s", w.Code, w.Body.String())
	}
	w = do(t, srv, http.MethodGet, "/v1/overview?range=24h", nil)
	_ = json.Unmarshal(w.Body.Bytes(), &ov)
	for _, in := range ov.Insights {
		if in.Key == "number:+13125550188" {
			t.Fatal("a blocked number is still an insight")
		}
	}
}

func TestOverviewNamesSpoofersSignersAndSources(t *testing.T) {
	srv, db := newTestServer(t)
	now := time.Now().UTC()
	for i := range 20 {
		for _, ev := range []store.Event{
			{From: fmt.Sprint("+1212555", 1000+i%2), Customer: "acme", Direction: "outbound", Action: score.ActionReject, Reasons: []score.Reason{{Code: "caller_id_not_owned", Weight: 100}}},
			{From: "+18005550123", Customer: "good", Direction: "outbound", Action: score.ActionReject, Reasons: []score.Reason{{Code: "spam_feed_hit", Weight: 100}}},
			{SourceIP: "203.0.113.9", Action: score.ActionReject},
			{SourceIP: "203.0.113.10", Action: score.ActionAllow},
			{SignerSPC: "901A", SignerName: "Bad Telecom", Verstat: "TN-Validation-Failed", Action: score.ActionAllow},
			{SignerSPC: "902B", SignerName: "Good Telecom", Verstat: "TN-Validation-Passed", Action: score.ActionAllow},
		} {
			ev.ReceivedAt = now
			if _, err := db.Insert(context.Background(), ev); err != nil {
				t.Fatal(err)
			}
		}
	}
	var ov Overview
	_ = json.Unmarshal(do(t, srv, http.MethodGet, "/v1/overview?range=1h", nil).Body.Bytes(), &ov)
	got := map[string]string{}
	for _, in := range ov.Insights {
		got[in.Key] = in.Title + ": " + in.Detail
	}
	for key, want := range map[string]string{
		"spoof:acme":      "It sent 2 caller IDs it does not own.",
		"signer:901A":     "Signer 901A (Bad Telecom) sends bad calls: 100% of its 20 calls failed",
		"ip:203.0.113.9":  "Falcon rejected 20 of its 20 calls.",
		"spoof:good":      "",
		"signer:902B":     "",
		"ip:203.0.113.10": "",
	} {
		if (want == "") != (got[key] == "") || !strings.Contains(got[key], want) {
			t.Errorf("%s: %q, want %q", key, got[key], want)
		}
	}
}

// The page shows eight lines. The customers with the most numbers stay on it.
func TestOverviewRanksSpoofers(t *testing.T) {
	srv, db := newTestServer(t)
	for i, customer := range strings.Split("a b c d e f g h i j", " ") {
		for n := range 1 + i/2 {
			if _, err := db.Insert(context.Background(), store.Event{ReceivedAt: time.Now().UTC(), From: fmt.Sprint("+1****55010", n), Customer: customer, Direction: "outbound",
				Action: score.ActionReject, Reasons: []score.Reason{{Code: "caller_id_not_owned", Weight: 100}}}); err != nil {
				t.Fatal(err)
			}
		}
	}
	var ov Overview
	_ = json.Unmarshal(do(t, srv, http.MethodGet, "/v1/overview?range=1h", nil).Body.Bytes(), &ov)
	got := ""
	for _, in := range ov.Insights {
		got += strings.TrimPrefix(in.Key, "spoof:")
	}
	if got != "ijghefcd" {
		t.Errorf("order %s, want ijghefcd", got)
	}
}

// Monitor mode lets the spoofed call through and stores what Falcon would
// have done, so the Overview still names the customer.
func TestOverviewNamesSpoofersInMonitorMode(t *testing.T) {
	srv, _ := newTestServer(t)
	do(t, srv, http.MethodPut, "/v1/settings", map[string]string{"mode": "monitor"})
	do(t, srv, http.MethodPut, "/v1/customers", map[string]any{"id": "acme", "name": "Acme", "dids": []string{"+13125550100"}})
	if res := screenJSON(t, srv, outboundInvite("+18005551234", "+14155550100", "spoof-1")); res.Action != score.ActionAllow {
		t.Fatalf("monitor mode answered %s", res.Action)
	}
	var ov Overview
	for deadline := time.Now().Add(5 * time.Second); ov.Totals.Screened == 0 && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		_ = json.Unmarshal(do(t, srv, http.MethodGet, "/v1/overview?range=1h", nil).Body.Bytes(), &ov)
	}
	if ov.Totals.Blocked != 1 || ov.Totals.Held != 1 || !slices.ContainsFunc(ov.Insights, func(in Insight) bool { return in.Key == "spoof:acme" }) {
		t.Errorf("totals %+v, insights %+v", ov.Totals, ov.Insights)
	}
}

func TestOneInsightPerProposedRule(t *testing.T) {
	srv, db := newTestServer(t)
	seedCalls(t, db)
	if _, err := db.AddVoiceSample(context.Background(), store.VoiceSample{CallID: "fan-0", At: time.Now().UTC(), From: "+13125550188",
		Category: "Tax Collection", Score: 0.95}); err != nil {
		t.Fatal(err)
	}
	var ov Overview
	_ = json.Unmarshal(do(t, srv, http.MethodGet, "/v1/overview?range=24h", nil).Body.Bytes(), &ov)
	keys := map[string]bool{}
	for _, in := range ov.Insights {
		keys[in.Key] = true
	}
	if !keys["voice:+13125550188"] || keys["number:+13125550188"] {
		t.Fatalf("want the scam insight only: %v", keys)
	}
}

func TestFalseAnswersAreOneInsight(t *testing.T) {
	srv, db := newTestServer(t)
	srv.Cfg.FASMode = "monitor"
	ctx := context.Background()
	now := time.Now().UTC()
	for i, route := range []string{"Vendor X", "Vendor X", "Vendor Y"} {
		m := store.MediaCall{CallID: fmt.Sprintf("b-%d", i), Route: route, Carry: "route", StartedAt: now}
		id, err := db.InsertMediaCall(ctx, m)
		if err != nil {
			t.Fatal(err)
		}
		m.ID, m.AnswerMS, m.EndMS, m.Status, m.FAS, m.FASMS, m.FASAction = id, 2000, 9000, 200, "ringback", 4000, "observed"
		if err := db.UpdateMediaCall(ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	var ov Overview
	_ = json.Unmarshal(do(t, srv, http.MethodGet, "/v1/overview?range=24h", nil).Body.Bytes(), &ov)
	var fas []Insight
	for _, in := range ov.Insights {
		if strings.HasPrefix(in.Key, "fas:") {
			fas = append(fas, in)
		}
	}
	if len(fas) != 1 || fas[0].Title != "3 false answers from 2 vendors" || !strings.HasPrefix(fas[0].Detail, "Vendor X 2, Vendor Y 1.") {
		t.Fatalf("fas insights %+v", fas)
	}
	if fas[0].Action == nil || fas[0].Action.Setting["fas_mode"] != "enforce" {
		t.Fatalf("no hold action %+v", fas[0].Action)
	}
}

func TestDismissHidesAnInsight(t *testing.T) {
	srv, db := newTestServer(t)
	seedCalls(t, db)
	if w := do(t, srv, http.MethodPost, "/v1/insights/dismiss", map[string]any{"key": "number:+13125550188", "hours": 1}); w.Code != 200 {
		t.Fatalf("dismiss %d", w.Code)
	}
	var ov Overview
	_ = json.Unmarshal(do(t, srv, http.MethodGet, "/v1/overview?range=24h", nil).Body.Bytes(), &ov)
	for _, in := range ov.Insights {
		if in.Key == "number:+13125550188" {
			t.Fatal("dismissed insight is back")
		}
	}
}

func TestMonitorModeOffersToStartBlocking(t *testing.T) {
	srv, db := newTestServer(t)
	srv.Cfg.Mode = "monitor"
	_, _ = db.Insert(context.Background(), store.Event{ReceivedAt: time.Now().UTC(), Action: score.ActionReject, Held: true, From: "+18005550199", CallID: "h1"})
	var ov Overview
	_ = json.Unmarshal(do(t, srv, http.MethodGet, "/v1/overview?range=24h", nil).Body.Bytes(), &ov)
	if ov.Totals.Held != 1 {
		t.Fatalf("held %d", ov.Totals.Held)
	}
	for _, in := range ov.Insights {
		if in.Key == "mode:monitor" && in.Action != nil && in.Action.Setting["mode"] == "enforce" {
			return
		}
	}
	t.Fatalf("no start blocking action: %+v", ov.Insights)
}

func TestEventFiltersByVerdictAndExplains(t *testing.T) {
	srv, db := newTestServer(t)
	seedCalls(t, db)
	var list struct {
		Data []store.Event `json:"data"`
	}
	_ = json.Unmarshal(do(t, srv, http.MethodGet, "/v1/events?range=24h&verdict=blocked", nil).Body.Bytes(), &list)
	if len(list.Data) != 1 || list.Data[0].CallID != "spam-1" {
		t.Fatalf("blocked filter %+v", list.Data)
	}
	var ev map[string]any
	_ = json.Unmarshal(do(t, srv, http.MethodGet, fmt.Sprintf("/v1/events/%d", list.Data[0].ID), nil).Body.Bytes(), &ev)
	why, _ := ev["why"].([]any)
	if len(why) == 0 || why[0].(map[string]any)["text"] != "The number is on the CallerAPI spam list." {
		t.Fatalf("why %+v", ev["why"])
	}
}

func TestRecordingIsServedWithRangeAndRefusesEscapes(t *testing.T) {
	srv, db := newTestServer(t)
	dir := t.TempDir()
	srv.Cfg.RecordingsDir = dir
	rel := filepath.Join("2026", "10", "20", "x.wav")
	_ = os.MkdirAll(filepath.Join(dir, "2026", "10", "20"), 0o750)
	_ = os.WriteFile(filepath.Join(dir, rel), []byte("RIFF....WAVEdata0123456789"), 0o640)
	id, _ := db.AddVoiceSample(context.Background(), store.VoiceSample{CallID: "c", AudioPath: rel, Channels: 2})
	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/v1/recordings/%d.wav?token=secret", id), nil)
	req.Header.Set("Range", "bytes=0-3")
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusPartialContent || w.Body.String() != "RIFF" || w.Header().Get("Content-Type") != "audio/wav" {
		t.Fatalf("range %d %q %s", w.Code, w.Body.String(), w.Header().Get("Content-Type"))
	}
	bad, _ := db.AddVoiceSample(context.Background(), store.VoiceSample{CallID: "d", AudioPath: "../../etc/passwd"})
	if w := do(t, srv, http.MethodGet, fmt.Sprintf("/v1/recordings/%d.wav", bad), nil); w.Code != http.StatusNotFound {
		t.Fatalf("escape served %d", w.Code)
	}
}

func TestRoutesSaveAndValidate(t *testing.T) {
	srv, _ := newTestServer(t)
	if w := do(t, srv, http.MethodPost, "/v1/routes", map[string]any{"prefix": "9901#", "label": "Vendor X", "carry": "all"}); w.Code != 200 {
		t.Fatalf("save %d %s", w.Code, w.Body.String())
	}
	for _, bad := range []map[string]any{{"prefix": "abc", "label": "x"}, {"prefix": "99", "label": ""}, {"prefix": "98", "label": "y", "target": "nohost"}, {"prefix": "97", "label": "z", "carry": "some"}} {
		if w := do(t, srv, http.MethodPost, "/v1/routes", bad); w.Code != http.StatusBadRequest {
			t.Fatalf("%v accepted: %d", bad, w.Code)
		}
	}
	var list struct {
		Data []store.Route `json:"data"`
	}
	_ = json.Unmarshal(do(t, srv, http.MethodGet, "/v1/routes", nil).Body.Bytes(), &list)
	if len(list.Data) != 1 || list.Data[0].Label != "Vendor X" {
		t.Fatalf("routes %+v", list.Data)
	}
	if w := do(t, srv, http.MethodDelete, fmt.Sprintf("/v1/routes/%d", list.Data[0].ID), nil); w.Code != 200 {
		t.Fatalf("delete %d", w.Code)
	}
}

func TestModulesListTheBuiltIns(t *testing.T) {
	srv, _ := newTestServer(t)
	var out struct {
		Data []Module `json:"data"`
	}
	_ = json.Unmarshal(do(t, srv, http.MethodGet, "/v1/modules", nil).Body.Bytes(), &out)
	ids := map[string]string{}
	for _, m := range out.Data {
		ids[m.ID] = m.State
	}
	for _, id := range []string{"shaken", "spam_list", "live_reputation", "ip_intel", "bcid", "network", "bridge", "fas", "voice_ai", "number_check"} {
		if _, ok := ids[id]; !ok {
			t.Fatalf("module %s missing: %v", id, ids)
		}
	}
	if ids["spam_list"] != "needs_key" || ids["number_check"] != "needs_key" {
		t.Fatalf("paid modules without a key: %v", ids)
	}
	if w := do(t, srv, http.MethodGet, "/v1/numbercheck/view", nil); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("number check without a key: %d", w.Code)
	}
}

// The server gives a request a short time to arrive. A big file on a slow line
// needs longer.
func TestNumberCheckImportMayArriveSlowly(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, `{}`)
	}))
	defer api.Close()
	srv, _ := newTestServer(t)
	srv.NumberCheck = numbercheck.New(api.URL, "key-1")
	falcon := httptest.NewUnstartedServer(srv.Handler())
	falcon.Config.ReadHeaderTimeout, falcon.Config.ReadTimeout = 5*time.Second, 200*time.Millisecond
	falcon.Start()
	defer falcon.Close()

	body, file := io.Pipe()
	go func() {
		_, _ = io.WriteString(file, "1")
		time.Sleep(600 * time.Millisecond)
		_, _ = io.WriteString(file, "2")
		_ = file.Close()
	}()
	req, err := http.NewRequest(http.MethodPost, falcon.URL+"/v1/numbercheck/import", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Falcon-Token", "secret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(resp.Body)
		t.Fatalf("a file that arrives slowly: %d %s", resp.StatusCode, msg)
	}
}

// The page shows the reason to the person who chose the file.
func TestNumberCheckImportSaysWhyAFileIsRefused(t *testing.T) {
	defer func(d time.Duration) { uploadTime = d }(uploadTime)
	srv, _ := newTestServer(t)
	srv.NumberCheck = numbercheck.New("http://127.0.0.1:1", "key-1") // a file that goes on ends in a 502
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "none"))           // Falcon may have no place for a temporary file

	const form, start, end = "multipart/form-data; boundary=b", "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"n\"\r\n\r\n", "\r\n--b--\r\n"
	big := strings.Repeat("1", maxUpload)
	for _, tc := range []struct {
		name, kind, body string
		hang             bool
		code             int
		reason           string
	}{
		{"slow", "text/plain", "1", true, http.StatusBadRequest, "longer than two minutes"},
		{"slow form", form, start + "1", true, http.StatusBadRequest, "longer than two minutes"},
		{"too large", "text/plain", big + "1", false, http.StatusRequestEntityTooLarge, "larger than 32 MB"},
		{"too large form", form, start + big + "1" + end, false, http.StatusRequestEntityTooLarge, "larger than 32 MB"},
		{"the largest form", form, start + big + end, false, http.StatusBadGateway, "refused"},
		{"empty", "text/plain", "", false, http.StatusBadRequest, "choose a file"},
		{"form without a file", form, "--b--\r\n", false, http.StatusBadRequest, "choose a file"},
	} {
		uploadTime = time.Minute
		if tc.hang {
			uploadTime = 300 * time.Millisecond
		}
		falcon := httptest.NewServer(srv.Handler())
		body, file := io.Pipe()
		go func() {
			_, _ = io.WriteString(file, tc.body)
			if !tc.hang {
				_ = file.Close()
			}
		}()
		req, _ := http.NewRequest(http.MethodPost, falcon.URL+"/v1/numbercheck/import", body)
		req.Header.Set("X-Falcon-Token", "secret")
		req.Header.Set("Content-Type", tc.kind)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		msg, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		_ = file.Close()
		falcon.Close()
		if resp.StatusCode != tc.code || !strings.Contains(string(msg), tc.reason) {
			t.Errorf("%s: %d %s, want %d and %q", tc.name, resp.StatusCode, msg, tc.code, tc.reason)
		}
	}
}

type outOfTime struct{}

func (outOfTime) Read([]byte) (int, error) { return 0, os.ErrDeadlineExceeded }

// A file over 32 MB that also runs out of time is too large. That is the reason
// the person can do something about.
func TestNumberCheckImportTooLargeComesBeforeTooSlow(t *testing.T) {
	const start = "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"n\"\r\n\r\n"
	for kind, head := range map[string]string{"text/plain": "", "multipart/form-data; boundary=b": start} {
		r := httptest.NewRequest(http.MethodPost, "/v1/numbercheck/import", io.MultiReader(strings.NewReader(head+strings.Repeat("1", maxUpload+1)), outOfTime{}))
		r.Header.Set("Content-Type", kind)
		if code, reason := uploadFault(readUpload(r)); code != http.StatusRequestEntityTooLarge {
			t.Errorf("%s: %d %s, want 413", kind, code, reason)
		}
	}
}

// An error page of a proxy is not JSON. The page reads each answer as text
// first, and takes only an object for an answer of Falcon. So each call of the
// page must get an object, also when it is refused.
func TestPageTakesOnlyAnObjectForAnAnswer(t *testing.T) {
	raw, err := fs.ReadFile(WebFS(), "web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	js := string(raw)
	if strings.Contains(js, ".json()") {
		t.Error("app.js reads an answer with .json(), use answer()")
	}
	_, answer, _ := strings.Cut(js, "async function answer(res) {")
	answer, _, _ = strings.Cut(answer, "return data;")
	if !strings.Contains(answer, `if (!data || typeof data !== "object" || Array.isArray(data)) throw`) {
		t.Error("answer() takes a page of a proxy with a 200 for an answer of Falcon")
	}

	srv, _ := newTestServer(t)
	calls := regexp.MustCompile(`\b(get|post|put|del)\("(/v1/[^"]+)"`).FindAllStringSubmatch(js, -1)
	if len(calls) < 30 {
		t.Fatalf("found %d calls in app.js, the page has more", len(calls))
	}
	method := map[string]string{"get": http.MethodGet, "post": http.MethodPost, "put": http.MethodPut, "del": http.MethodDelete}
	for _, c := range calls {
		w := do(t, srv, method[c[1]], c[2], "{}")
		var data map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil || data == nil {
			t.Errorf("%s %s: %d %q, want an object", method[c[1]], c[2], w.Code, w.Body)
		}
	}
}

func TestDisplayTextSaysAbuseNotFraud(t *testing.T) {
	srv, _ := newTestServer(t)
	var out struct {
		Data []Module `json:"data"`
	}
	_ = json.Unmarshal(do(t, srv, http.MethodGet, "/v1/modules", nil).Body.Bytes(), &out)
	title := ""
	for _, m := range out.Data {
		if m.ID == "ip_intel" {
			title = m.Title
		}
		for _, text := range []string{m.Title, m.Summary, m.Detail, m.Enable} {
			if strings.Contains(strings.ToLower(text), "fraud") {
				t.Errorf("module %s: %q", m.ID, text)
			}
		}
	}
	if title != "Telecom IP abuse list" {
		t.Errorf("ip_intel title = %q", title)
	}
	for code, text := range plainReasons {
		if strings.Contains(strings.ToLower(text), "fraud") {
			t.Errorf("reason %s: %q", code, text)
		}
	}
	err := fs.WalkDir(WebFS(), "web", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !(strings.HasSuffix(name, ".js") || strings.HasSuffix(name, ".html") || strings.HasSuffix(name, ".css")) {
			return err
		}
		b, err := fs.ReadFile(WebFS(), name)
		if err != nil {
			return err
		}
		for n, line := range strings.Split(strings.ToLower(string(b)), "\n") {
			if i := strings.Index(line, "fraud"); i >= 0 {
				t.Errorf("%s:%d: %q", name, n+1, line[max(0, i-40):min(len(line), i+45)])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// An import checks every number in the file, also one that is saved already.
func TestNumberCheckPriceIsPerImport(t *testing.T) {
	const price = "1 credit per number on each import and each recheck"
	js, err := fs.ReadFile(WebFS(), "web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	srv, _ := newTestServer(t)
	for name, text := range map[string]string{
		"app.js":      string(js),
		"/v1/modules": do(t, srv, http.MethodGet, "/v1/modules", nil).Body.String(),
	} {
		if !strings.Contains(text, price) || strings.Contains(text, "new number") {
			t.Errorf("%s: want %q, and no price for a \"new number\"", name, price)
		}
	}
}

// A rule needs a number, so the Overview offers none for a hidden caller. A
// recorded scam call is still named. Calls with no caller ID share one row.
func TestOverviewOffersNoRuleForAHiddenCaller(t *testing.T) {
	srv, db := newTestServer(t)
	seedCalls(t, db)
	ctx, now := context.Background(), time.Now().UTC()
	for i := range 35 {
		for _, from := range []string{"anonymous", ""} {
			if _, err := db.Insert(ctx, store.Event{ReceivedAt: now, Action: score.ActionFlag, RiskScore: 55, From: from, To: fmt.Sprintf("+1415555%04d", i),
				CallID: fmt.Sprintf("hidden-%s-%d", from, i), Reasons: []score.Reason{{Code: "anonymous_from_no_pai", Weight: 25}}}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := db.AddVoiceSample(ctx, store.VoiceSample{CallID: "hidden-anonymous-0", At: now, From: "anonymous", Category: "Tax Collection", Score: 0.95}); err != nil {
		t.Fatal(err)
	}
	var ov Overview
	_ = json.Unmarshal(do(t, srv, http.MethodGet, "/v1/overview?range=24h", nil).Body.Bytes(), &ov)
	got := map[string]bool{}
	for _, in := range ov.Insights {
		got[in.Key] = in.Action != nil
		if in.Action != nil && in.Action.Rule != nil {
			if w := do(t, srv, http.MethodPost, "/v1/rules", in.Action.Rule); w.Code != http.StatusCreated {
				t.Errorf("%s offers a rule that can not be saved: %s", in.Key, w.Body.String())
			}
		}
	}
	if offer, ok := got["voice:anonymous"]; !ok || offer {
		t.Errorf("the scam call of a hidden caller: named %v, rule %v", ok, offer)
	}
	if _, ok := got["number:anonymous"]; ok || !got["number:+13125550188"] {
		t.Errorf("insights %v", got)
	}
	calls := map[string]int{}
	for _, r := range ov.Recent {
		calls[r.From] += r.Calls
	}
	if len(ov.Recent) != 4 || calls[""] != 35 || calls["anonymous"] != 35 {
		t.Errorf("recent %+v", ov.Recent)
	}
}
