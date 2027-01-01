package httpapi

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/callerapi/falcon/internal/compliance"
	"github.com/callerapi/falcon/internal/sipmsg"
	"github.com/callerapi/falcon/internal/store"
	"github.com/callerapi/falcon/internal/traceback"
)

func inviteTo(from, to, callID string) string {
	return "INVITE sip:" + to + "@ex SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP 203.0.113.40;branch=z9hG4bK1\r\n" +
		"From: <sip:" + from + "@ex>;tag=1\r\n" +
		"To: <sip:" + to + "@ex>\r\n" +
		"Call-ID: " + callID + "\r\nCSeq: 1 INVITE\r\nUser-Agent: Graystone-SBC/1.0\r\nContent-Length: 0\r\n\r\n"
}

// A request names a call. Falcon finds it, names the upstream, writes the
// answer, shows the clock on the home screen, and counts it in the report.
func TestTracebackFindsTheCallAndNamesTheUpstream(t *testing.T) {
	srv, db := newTestServer(t)
	srv.Compliance = &compliance.Autopilot{Store: db, Mode: srv.FCCMode, Reload: srv.ReloadRules}
	srv.Compliance.Apply(fccList())
	w := do(t, srv, http.MethodPost, "/v1/upstreams", map[string]any{"name": "Graystone", "rmd": "RMD0000002", "ips": []string{"203.0.113.0/24"}, "contact": "noc@graystone.example"})
	if w.Code != http.StatusCreated {
		t.Fatalf("upstream: %d %s", w.Code, w.Body.String())
	}
	callAt := time.Now().UTC().Truncate(time.Second)
	if w := do(t, srv, http.MethodPost, "/v1/screen", map[string]string{"switch": "t", "source_ip": "203.0.113.40", "raw_sip": inviteTo("+13125550100", "+14155550123", "tb-call-1")}); w.Code != http.StatusOK {
		t.Fatalf("screen: %d %s", w.Code, w.Body.String())
	}
	waitEvents(t, db, 1)

	for _, bad := range []map[string]any{{"call_at": callAt.Format(time.RFC3339)}, {"from": "+13125550100", "call_at": "yesterday"}, {"from": "+13125550100", "call_at": callAt.Format(time.RFC3339), "window_minutes": 500}} {
		if w := do(t, srv, http.MethodPost, "/v1/tracebacks", bad); w.Code != http.StatusBadRequest {
			t.Fatalf("%v accepted: %d", bad, w.Code)
		}
	}
	w = do(t, srv, http.MethodPost, "/v1/tracebacks", map[string]any{
		"reference": "TB-2041", "from": "(312) 555-0100", "to": "4155550123", "call_at": callAt.Add(90 * time.Second).Format("2006-01-02 15:04:05"),
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("open: %d %s", w.Code, w.Body.String())
	}
	var c tracebackView
	_ = json.Unmarshal(w.Body.Bytes(), &c)
	if c.Upstream != "Graystone" || len(c.Calls) != 1 || c.Calls[0].CallID != "tb-call-1" || c.Status != store.TracebackOpen {
		t.Fatalf("case %+v", c)
	}
	if !strings.Contains(c.Answer, "We received this call from Graystone (RMD0000002)") || !strings.Contains(c.Answer, "noc@graystone.example") || !strings.Contains(c.Answer, "under FCC block order DA-26-1073") {
		t.Fatalf("answer:\n%s", c.Answer)
	}
	if got := c.DueAt.Sub(c.RequestedAt); got != 24*time.Hour {
		t.Fatalf("clock %s", got)
	}
	if c.PackURL != "/v1/traceback.zip?case="+jsonID(c.ID) {
		t.Fatalf("pack url %q", c.PackURL)
	}

	w = do(t, srv, http.MethodGet, "/v1/overview?range=24h", nil)
	var ov struct {
		Insights []Insight `json:"insights"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &ov)
	seen := false
	for _, in := range ov.Insights {
		if strings.HasPrefix(in.Key, "traceback:") {
			seen = strings.Contains(in.Title, "TB-2041") && strings.Contains(in.Detail, "It came from Graystone. The answer is ready to send.")
		}
	}
	if !seen {
		t.Fatalf("no traceback item on the overview: %+v", ov.Insights)
	}

	w = do(t, srv, http.MethodPost, "/v1/tracebacks/"+jsonID(c.ID), map[string]any{"status": "answered", "answer": c.Answer + "Sent through the portal.\n"})
	if w.Code != http.StatusOK {
		t.Fatalf("answer: %d %s", w.Code, w.Body.String())
	}
	var done tracebackView
	_ = json.Unmarshal(w.Body.Bytes(), &done)
	if done.Status != store.TracebackAnswered || done.AnsweredAt == nil || !strings.HasSuffix(done.Answer, "Sent through the portal.") {
		t.Fatalf("answered case %+v", done.TracebackCase)
	}

	month := callAt.Format("2006-01")
	w = do(t, srv, http.MethodGet, "/v1/upstreams/report?month="+month, nil)
	var rep struct {
		Data []struct {
			Name       string `json:"name"`
			Calls      int    `json:"calls"`
			Tracebacks int    `json:"tracebacks"`
			Standing   string `json:"standing"`
		} `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &rep)
	if len(rep.Data) != 1 || rep.Data[0].Name != "Graystone" || rep.Data[0].Calls != 1 || rep.Data[0].Tracebacks != 1 || rep.Data[0].Standing == "" {
		t.Fatalf("report %+v", rep.Data)
	}
	w = do(t, srv, http.MethodGet, "/v1/upstreams/report.csv?month="+month, nil)
	if w.Code != http.StatusOK || !strings.HasPrefix(w.Body.String(), "upstream,rmd_number,frn,fcc_standing,calls") || !strings.Contains(w.Body.String(), "Graystone,RMD0000002") {
		t.Fatalf("csv %d:\n%s", w.Code, w.Body.String())
	}
}

// A switch can leave out the 1 or put 011 in front. The request still finds
// the call, the answer shows the number as the log has it, and the pack holds
// the calls from and to each form.
func TestTracebackFindsEachFormOfANumber(t *testing.T) {
	const from, to = "+13125550188", "+14155550123"
	for _, c := range []struct{ from, to, ask, logged string }{
		{"13125550188", to, from, ""},
		{"3125550188", to, from, "the calling number as +3125550188."},
		{from, "4155550123", from, "the called number as +4155550123."},
		{"3125550188", "4155550123", "312-555-0188", "the calling number as +3125550188 and the called number as +4155550123."},
		{"01113125550188", to, from, "the calling number as +01113125550188."},
		{"+4791234567", to, "+4791234567", ""},
		{"+14791234567", to, "+4791234567", "the calling number as +14791234567."},
	} {
		srv, db := newTestServer(t)
		screen(t, srv, "203.0.113.40", inviteTo(c.from, c.to, "named"))
		screen(t, srv, "203.0.113.40", inviteTo(c.ask, "+14155550199", "same caller"))
		screen(t, srv, "203.0.113.40", inviteTo("+12125550100", c.ask, "call back"))
		screen(t, srv, "203.0.113.40", inviteTo("+12125550100", c.to, "other caller"))
		waitEvents(t, db, 4)
		w := do(t, srv, http.MethodPost, "/v1/tracebacks", map[string]any{"from": c.ask, "to": to, "call_at": time.Now().UTC().Format(time.RFC3339)})
		var got tracebackView
		_ = json.Unmarshal(w.Body.Bytes(), &got)
		if len(got.Calls) != 1 || got.Calls[0].CallID != "named" {
			t.Errorf("%s to %s, asked as %s: calls %+v", c.from, c.to, c.ask, got.Calls)
		}
		if _, logged, _ := strings.Cut(got.Answer, "Our call log shows "); !strings.HasPrefix(logged, c.logged) || c.logged == "" && logged != "" {
			t.Errorf("%s to %s, asked as %s, want the log to show %q:\n%s", c.from, c.to, c.ask, c.logged, got.Answer)
		}
		overview := do(t, srv, http.MethodGet, "/v1/overview?range=24h", nil).Body.String()
		if strings.Contains(overview, "Look at the INVITE before you send the answer.") != (c.logged != "") {
			t.Errorf("%s to %s, asked as %s: the Overview is wrong about the INVITE", c.from, c.to, c.ask)
		}
		if calls := packCalls(t, srv, got.ID); len(calls) != 3 {
			t.Errorf("%s to %s, asked as %s: %d calls in the pack, want 3", c.from, c.to, c.ask, len(calls))
		}
	}
}

// packCalls opens the link of a case in the list and returns the ids of the
// INVITEs in the pack.
func packCalls(t *testing.T, srv *Server, id int64) map[string]bool {
	t.Helper()
	var list struct {
		Data []tracebackView `json:"data"`
	}
	_ = json.Unmarshal(do(t, srv, http.MethodGet, "/v1/tracebacks", nil).Body.Bytes(), &list)
	i := slices.IndexFunc(list.Data, func(c tracebackView) bool { return c.ID == id })
	w := do(t, srv, http.MethodGet, list.Data[i].PackURL, nil)
	zr, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	calls := map[string]bool{}
	for _, f := range zr.File {
		if name, ok := strings.CutPrefix(f.Name, "sip/"); ok {
			if calls[name] {
				t.Errorf("%s is in the pack twice", name)
			}
			calls[name] = true
		}
	}
	return calls
}

// A pack stops at the newest calls of the window. The calls that the case
// found are in it too, also when they came in the last second of the window.
func TestTracebackPackHoldsTheCallsOfTheCase(t *testing.T) {
	const from = "+13125550188"
	srv, db := newTestServer(t)
	defer func(n int) { packLimit = n }(packLimit)
	packLimit = 1000
	first := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	for i := range 1100 {
		if _, err := db.Insert(t.Context(), store.Event{ReceivedAt: first.Add(time.Duration(i) * 100 * time.Millisecond), From: from, RawSIP: "INVITE"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		at          time.Time
		found, pack int
	}{{first, 50, 1050}, {first.Add(-traceback.DefaultWindow), 10, 10}} {
		w := do(t, srv, http.MethodPost, "/v1/tracebacks", map[string]any{"from": from, "call_at": c.at.Format(time.RFC3339)})
		var got tracebackView
		_ = json.Unmarshal(w.Body.Bytes(), &got)
		calls := packCalls(t, srv, got.ID)
		if len(got.Calls) != c.found || len(calls) != c.pack {
			t.Errorf("%d calls found and %d in the pack, want %d and %d", len(got.Calls), len(calls), c.found, c.pack)
		}
		for _, ev := range got.Calls {
			if !calls[jsonID(ev.ID)+".sip"] {
				t.Errorf("call %d of the case is not in the pack", ev.ID)
			}
		}
	}
	if w := do(t, srv, http.MethodGet, "/v1/traceback.zip?case=99", nil); w.Code != http.StatusNotFound {
		t.Errorf("no such case: %d", w.Code)
	}
}

// A caller can make more calls in the window than Falcon lists. The answer
// still names the call nearest to the time of the request.
func TestTracebackNamesTheNearestOfManyCalls(t *testing.T) {
	const from, to = "+13125550188", "+14155550123"
	srv, db := newTestServer(t)
	first := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	for i := range 121 {
		ev := store.Event{ReceivedAt: first.Add(time.Duration(i) * 4 * time.Second), From: from, To: to, SourceIP: fmt.Sprintf("198.51.100.%d", i), CallID: fmt.Sprintf("call-%d", i)}
		if _, err := db.Insert(t.Context(), ev); err != nil {
			t.Fatal(err)
		}
	}
	for _, i := range []int{0, 60, 120} {
		for _, asked := range []string{"", to} {
			for _, late := range []time.Duration{0, time.Second} {
				at := first.Add(time.Duration(i)*4*time.Second + late)
				w := do(t, srv, http.MethodPost, "/v1/tracebacks", map[string]any{"from": from, "to": asked, "call_at": at.Format(time.RFC3339)})
				var got tracebackView
				_ = json.Unmarshal(w.Body.Bytes(), &got)
				if len(got.Calls) != 50 || got.Calls[0].CallID != fmt.Sprintf("call-%d", i) || !strings.Contains(got.Answer, fmt.Sprintf("from address 198.51.100.%d.", i)) {
					t.Errorf("request %s after call %d, called number %q, %d calls listed:\n%s", late, i, asked, len(got.Calls), got.Answer)
				}
			}
		}
	}
}

// FreeSWITCH and Asterisk write the prefix of a vendor route in To. The request
// has the number without it. The answer and the Overview say that the log has
// another form, and a call to the number itself comes first.
func TestTracebackFindsACalledNumberBehindAVendorPrefix(t *testing.T) {
	const from, us, uk = "+13125550188", "+14155550123", "+442079460100"
	for _, c := range []struct{ to, also, ask, logged string }{
		{"990114155550123", "", us, "+990114155550123"},
		{"99014155550123", "", us, "+99014155550123"},
		{"99001114155550123", "", us, "99001114155550123"},
		{"9901442079460100", "", uk, "9901442079460100"},
		{"990114155550123", "4155550123", us, "+4155550123"},
		{"990114155550124", "", us, ""},
		{"990141555501234", "", us, ""},
		{"990114155550123", "", "0123", ""},
	} {
		srv, db := newTestServer(t)
		at := time.Now().UTC().Add(-time.Hour)
		logCall := func(to, callID string, at time.Time) {
			if _, err := db.Insert(t.Context(), store.Event{ReceivedAt: at, From: from, To: sipmsg.NormalizeE164(to), SourceIP: "203.0.113.40", CallID: callID}); err != nil {
				t.Fatal(err)
			}
		}
		logCall(c.to, "prefix", at)
		if c.also != "" {
			logCall(c.also, "no prefix", at.Add(5*time.Minute))
		}
		w := do(t, srv, http.MethodPost, "/v1/tracebacks", map[string]any{"from": from, "to": c.ask, "call_at": at.Format(time.RFC3339)})
		var got tracebackView
		_ = json.Unmarshal(w.Body.Bytes(), &got)
		overview := do(t, srv, http.MethodGet, "/v1/overview?range=24h", nil).Body.String()
		if c.logged == "" {
			if len(got.Calls) != 0 || !strings.Contains(got.Answer, "We have no record of this call") {
				t.Errorf("to %s, asked for %s, found:\n%s", c.to, c.ask, got.Answer)
			}
			continue
		}
		if len(got.Calls) != 1 || !strings.Contains(got.Answer, "Our call log shows the called number as "+c.logged+".\n") {
			t.Errorf("to %s, asked for %s, want %s in the log:\n%s", c.to, c.ask, c.logged, got.Answer)
		}
		if !strings.Contains(overview, "Look at the INVITE before you send the answer.") || strings.Contains(overview, "The answer is ready to send.") {
			t.Errorf("to %s, asked for %s: the Overview does not say to look at the INVITE", c.to, c.ask)
		}
	}
}

// An empty pack would read as no calls.
func TestTracebackPackReportsAFailedQuery(t *testing.T) {
	srv, _ := newTestServer(t)
	if w := do(t, srv, http.MethodGet, "/v1/traceback.zip?number="+strings.Repeat("1,", 40000), nil); w.Code != http.StatusInternalServerError {
		t.Fatalf("status %d, %s", w.Code, w.Header().Get("Content-Type"))
	}
}

func TestTracebackWithNoMatchingCall(t *testing.T) {
	srv, _ := newTestServer(t)
	w := do(t, srv, http.MethodPost, "/v1/tracebacks", map[string]any{"from": "+13125550199", "call_at": time.Now().UTC().Format(time.RFC3339)})
	if w.Code != http.StatusCreated {
		t.Fatalf("open: %d %s", w.Code, w.Body.String())
	}
	var c tracebackView
	_ = json.Unmarshal(w.Body.Bytes(), &c)
	if len(c.EventIDs) != 0 || !strings.Contains(c.Answer, "We have no record of this call") {
		t.Fatalf("case %+v", c)
	}
}
