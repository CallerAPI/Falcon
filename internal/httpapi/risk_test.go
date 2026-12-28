package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/callerapi/falcon/internal/feed"
	"github.com/callerapi/falcon/internal/risk"
)

// spoofingCalls is a recording sent from caller IDs next to each person called.
func spoofingCalls(customer string, n int) []map[string]any {
	out := make([]map[string]any, 0, n)
	for i := range n {
		line := (i * 7919) % 5_000_000
		to := fmt.Sprintf("+1415%07d", 2_220_000+line)
		c := map[string]any{"customer": customer, "from": fmt.Sprintf("%s%04d", to[:8], (i*31)%10_000), "to": to, "ended_at": time.Now().Add(-10 * time.Minute), "seconds": 0, "sip_code": 486}
		switch i % 10 {
		case 0, 1:
			c["sip_code"] = 404
		case 2:
			c["sip_code"], c["sip_reason"] = 603, "Network Blocked"
		case 3, 4:
			c["seconds"] = 3
		case 5, 6:
			c["seconds"] = 24
		}
		out = append(out, c)
	}
	return out
}

func TestPostedCallsScoreAndAlertOnce(t *testing.T) {
	srv, _ := newTestServer(t)
	sink := withHook(t, srv)
	good := make([]map[string]any, 0, 1000)
	for i := range 1000 {
		good = append(good, map[string]any{"customer": "office", "from": fmt.Sprintf("+1212555%04d", i%40), "to": fmt.Sprintf("+1312%07d", 2_220_000+i*7919%5_000_000), "ended_at": time.Now(), "seconds": i % 300})
	}
	for _, body := range [][]map[string]any{spoofingCalls("acme", 2000), good} {
		if w := do(t, srv, http.MethodPost, "/v1/calls", body); w.Code != http.StatusOK {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	}
	var got struct {
		Data []risk.Result `json:"data"`
	}
	w := do(t, srv, http.MethodGet, "/v1/risk", nil)
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || len(got.Data) != 2 {
		t.Fatalf("%v %s", err, w.Body)
	}
	if a, o := got.Data[0], got.Data[1]; a.Customer != "acme" || a.Level != risk.LevelAct || o.Customer != "office" || o.Level != risk.LevelOK {
		t.Errorf("%+v", got.Data)
	}
	for range 3 {
		srv.riskAlerts(context.Background(), srv.Risk.Results(time.Now()))
	}
	sent := sink.snapshot()
	if len(sent) != 1 {
		t.Fatalf("%d alerts: %v", len(sent), sent)
	}
	data := sent[0]["falcon"].(map[string]any)["data"].(map[string]any)
	if data["kind"] != "customer_risk" || data["customer_id"] != "acme" || data["suggested_action"] != "suspend_outbound_and_review" {
		t.Errorf("%v", data)
	}
	var ov Overview
	w = do(t, srv, http.MethodGet, "/v1/overview", nil)
	if err := json.Unmarshal(w.Body.Bytes(), &ov); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, in := range ov.Insights {
		if in.Key == "customer_risk:acme:" && in.Severity == sevCritical {
			n++
		}
	}
	if n != 1 {
		t.Errorf("overview: %+v", ov.Insights)
	}
}

// Refusals and listed numbers alone are one kind of evidence, so 50 points
// stay at watch. The review with fewer points below it must still show.
func TestOverviewShowsAReviewBelowAWatch(t *testing.T) {
	srv, _ := newTestServer(t)
	at := time.Now().Add(-10 * time.Minute)
	for i := range 1000 {
		to := 2_220_000 + i*7919%5_000_000
		srv.Risk.Add(risk.Call{Customer: "refused", At: at, From: "+13125550100", To: fmt.Sprintf("+1312%07d", to), Blocked: i%5 == 0, Listed: i%4 == 0, Answered: i%5 > 1, Seconds: 60 + i%300})
		walk := risk.Call{Customer: "walker", At: at, From: "+13125550101", To: fmt.Sprintf("+1415%07d", 2_220_000+i), Answered: i%5 == 0, Seconds: 60 + i%300}
		if i%20 == 0 {
			walk.Seconds = 2
		}
		srv.Risk.Add(walk)
	}
	res := srv.Risk.Results(time.Now())
	if res[0].Customer != "refused" || res[0].Level != risk.LevelWatch || res[1].Level != risk.LevelReview {
		t.Fatalf("not the case to test: %+v", res)
	}
	var got []string
	srv.riskInsights(func(in Insight) bool { got = append(got, in.Key); return true })
	if len(got) != 1 || got[0] != "customer_risk:walker:" {
		t.Errorf("%v", got)
	}
}

// The feed and the trap list hold +1 and ten digits. Switches do not.
func TestListsKnowTenDigits(t *testing.T) {
	srv, _ := newTestServer(t)
	srv.Feed, srv.Cfg.SpamFeed, srv.Cfg.CallerAPIKey = &feed.Spam{}, true, "key"
	srv.Feed.LoadNumbers([]string{"+12125550100"})
	if w := do(t, srv, http.MethodPost, "/v1/rules", map[string]any{"kind": "honeypot", "subject": "number", "value": "+12125550177"}); w.Code >= 300 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	for _, n := range []string{"+12125550100", "12125550100", "2125550100"} {
		if !srv.ListedNumber(n) {
			t.Errorf("%s is not listed", n)
		}
	}
	if !srv.TrapNumber("2125550177") || srv.ListedNumber("2125550101") || srv.ListedNumber("") {
		t.Error("trap or clean number")
	}
}

// The feed holds a Mexican mobile without the 1 after 52. The call keeps the
// number as the switch sent it.
func TestFeedFindsAnOldMexicanMobile(t *testing.T) {
	const old = "+521" + "5512345678"
	srv, db := newTestServer(t)
	srv.Feed, srv.Cfg.SpamFeed, srv.Cfg.CallerAPIKey = &feed.Spam{}, true, "key"
	srv.Feed.LoadNumbers([]string{"+52" + "5512345678"})
	if res := screen(t, srv, "198.51.100.20", cleanInvite(old, "Acme-SBC/1.0")); res.Action != "reject" || !hasReason(res, "spam_feed_hit") {
		t.Errorf("%s %+v", res.Action, res.Reasons)
	}
	if from := waitEvents(t, db, 1)[0].From; from != old {
		t.Errorf("stored caller %s", from)
	}
	if !srv.ListedNumber(old) {
		t.Error("not listed")
	}
}

func TestPostedCallsRefusesWhatItCanNotRead(t *testing.T) {
	srv, _ := newTestServer(t)
	if w := do(t, srv, http.MethodPost, "/v1/calls", map[string]any{"customer": "x"}); w.Code != http.StatusBadRequest {
		t.Errorf("object: %d", w.Code)
	}
	w := do(t, srv, http.MethodPost, "/v1/calls", []map[string]any{
		{"from": "1", "to": "2", "ended_at": time.Now()},
		{"customer": "x", "from": "1", "to": "2", "ended_at": time.Now().Add(time.Hour)},
		{"customer": "x", "from": "1", "to": "2", "ended_at": "1969-12-31T23:00:00Z"},
		// Nanoseconds in place of seconds.
		{"customer": "x", "from": "1", "to": "2", "seconds": 60_000_000_000},
		// Yesterday's calls are outside the hour the score looks at.
		{"customer": "x", "from": "1", "to": "2", "ended_at": time.Now().Add(-risk.Window - time.Minute)},
		{"customer": "x", "from": "1", "to": "2", "ended_at": time.Now().Add(-risk.Window + 11*time.Minute)},
		{"customer": "x", "from": "1", "to": "2"},
	})
	var got map[string]int
	_ = json.Unmarshal(w.Body.Bytes(), &got)
	if got["taken"] != 2 || got["skipped"] != 5 {
		t.Errorf("%v", got)
	}
	// Taken means counted.
	if res := srv.Risk.Results(time.Now()); len(res) != 1 || res[0].Calls != 2 {
		t.Errorf("%+v", res)
	}
}

// A switch can pass on the Reason header in place of the phrase.
func TestPostedReasonOfARefusal(t *testing.T) {
	srv, _ := newTestServer(t)
	var calls []map[string]any
	for i, reason := range []string{"Network Blocked", `SIP;cause=603;text="v=analytics1;url=https://x"`, "Decline", ""} {
		for range risk.MinCalls {
			calls = append(calls, map[string]any{"customer": fmt.Sprint(i), "from": "1", "to": "2", "sip_code": 603, "sip_reason": reason})
		}
	}
	do(t, srv, http.MethodPost, "/v1/calls", calls)
	for _, r := range srv.Risk.Results(time.Now()) {
		blocked := len(r.Reasons) > 0 && r.Reasons[len(r.Reasons)-1].Code == "blocked_downstream"
		if want := r.Customer < "2"; blocked != want {
			t.Errorf("reason %s: %+v", r.Customer, r.Reasons)
		}
	}
}

// From finished calls to the rows that telemetry sends: numbers of the bad
// customer only, and no called number in any field.
func TestFlaggedNumbersForTelemetry(t *testing.T) {
	srv, _ := newTestServer(t)
	if got := srv.FlaggedNumbers(time.Now()); len(got) != 0 {
		t.Fatalf("an install that does not share has %d rows", len(got))
	}
	srv.Risk.Numbers = &risk.Numbers{}
	calls := spoofingCalls("acme", 2000)
	called := map[string]bool{}
	for i, c := range calls {
		c["from"] = fmt.Sprintf("+1646%07d", 2_220_000+i%400) // rented, not beside the called number
		called[c["to"].(string)] = true
	}
	post := func() {
		if w := do(t, srv, http.MethodPost, "/v1/calls", calls); w.Code != http.StatusOK {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	}
	post()
	srv.Risk.Mark(srv.Risk.Results(time.Now()))
	post()
	rows := append(srv.FlaggedNumbers(time.Now()), srv.FlaggedNumbers(time.Now().Add(-time.Hour))...)
	if len(rows) != 400 {
		t.Fatalf("%d rows", len(rows))
	}
	for _, r := range rows {
		if called[r.Key] || r.Dim != "caller" || r.Label != "" || r.Calls != 5 || r.Flagged != 5 || r.Answered > r.Completed {
			t.Fatalf("%+v", r)
		}
	}
}
