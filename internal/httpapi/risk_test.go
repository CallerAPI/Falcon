package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/callerapi/falcon/internal/alerts"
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

// rentedCalls is the same recording from 40 rented numbers with 50 calls each.
func rentedCalls(customer string) []map[string]any {
	out := spoofingCalls(customer, 2000)
	for i, c := range out {
		c["from"] = fmt.Sprintf("+1646%07d", 2_220_000+i/50)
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
		// Milliseconds. CallerAPI refuses a count with more than a day per call.
		{"customer": "x", "from": "1", "to": "2", "seconds": 86_401},
		// Yesterday's calls are outside the hour the score looks at.
		{"customer": "x", "from": "1", "to": "2", "ended_at": time.Now().Add(-risk.Window - time.Minute)},
		{"customer": "x", "from": "1", "to": "2", "ended_at": time.Now().Add(-risk.Window + 11*time.Minute)},
		{"customer": "x", "from": "1", "to": "2"},
	})
	var got map[string]int
	_ = json.Unmarshal(w.Body.Bytes(), &got)
	if got["taken"] != 2 || got["skipped"] != 6 {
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
	calls := rentedCalls("acme")
	called := map[string]bool{}
	for _, c := range calls {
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
	if len(rows) != 40 {
		t.Fatalf("%d rows", len(rows))
	}
	for _, r := range rows {
		if called[r.Key] || r.Dim != "caller" || r.Label != "" || r.Calls != 50 || r.Flagged != 50 || r.Answered > r.Completed {
			t.Fatalf("%+v", r)
		}
	}
}

// watchWithDeadHook runs WatchRisk with a webhook that does not answer before
// stop. sent has one entry for each alert that reached it. stop waits for
// WatchRisk, because the last alert is stored after its webhook.
func watchWithDeadHook(t *testing.T, srv *Server) (sent chan struct{}, stop func()) {
	t.Helper()
	sent = make(chan struct{}, 100)
	answer := make(chan struct{})
	hook := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { sent <- struct{}{}; <-answer }))
	t.Cleanup(hook.Close)
	th := alerts.Defaults()
	th.WebhookURL = hook.URL
	b, _ := json.Marshal(th)
	_ = srv.Store.KVSet(context.Background(), kvAlertSettings, string(b))
	srv.Alerts = &alerts.Watcher{Sources: alerts.Sources{Store: srv.Store, Thresholds: srv.AlertThresholds}}
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan struct{})
	go func() { srv.WatchRisk(ctx, 5*time.Millisecond); close(ended) }()
	stop = sync.OnceFunc(func() { cancel(); close(answer); <-ended })
	t.Cleanup(stop)
	return sent, stop
}

// The minute of the score must not wait for a webhook that does not answer. A
// customer that turns bad after that alert is found while it still hangs.
func TestADeadWebhookDoesNotHoldUpTheScore(t *testing.T) {
	srv, _ := newTestServer(t)
	srv.Risk.Numbers = &risk.Numbers{}
	do(t, srv, http.MethodPost, "/v1/calls", rentedCalls("acme"))
	sent, _ := watchWithDeadHook(t, srv)
	<-sent
	calls := rentedCalls("later")
	for end := time.Now().Add(5 * time.Second); len(srv.FlaggedNumbers(time.Now()))+len(srv.FlaggedNumbers(time.Now().Add(-time.Hour))) == 0; {
		if time.Now().After(end) {
			t.Fatal("no number was counted while the webhook hangs")
		}
		do(t, srv, http.MethodPost, "/v1/calls", calls)
	}
}

// A stop ends the alerts after the one that is being sent. With a dead webhook
// each of the others would take ten seconds.
func TestAStopEndsTheAlerts(t *testing.T) {
	srv, _ := newTestServer(t)
	for i := range 3 {
		do(t, srv, http.MethodPost, "/v1/calls", rentedCalls(fmt.Sprint("bad-", i)))
	}
	sent, stop := watchWithDeadHook(t, srv)
	<-sent
	stop()
	if n := len(sent); n != 0 {
		t.Errorf("%d more alerts after the stop", n)
	}
	if list, err := srv.Store.Alerts(context.Background(), 10); err != nil || len(list) != 1 {
		t.Errorf("%d alerts stored, %v", len(list), err)
	}
}

// A call to a number of a saved customer came from a carrier, unless a customer
// made it. The list or the switch can leave the country code out.
func TestACallToACustomersNumberIsInbound(t *testing.T) {
	srv, _ := newTestServer(t)
	stranger, acme, blue := "+1646"+"2220100", "+1415"+"2220100", "+1312"+"2220177"
	if srv.Inbound(stranger, acme) {
		t.Error("no customer is saved")
	}
	for id, dids := range map[string][]string{"acme": {acme, "415" + "2220101"}, "blue": {blue[:9] + "*"}, "uk": {"020" + "79460123"},
		"abroad": {"+47" + "91234567", "+4144" + "222*"}, "local": {"415333*"}} {
		if w := do(t, srv, http.MethodPut, "/v1/customers", map[string]any{"id": id, "dids": dids}); w.Code != http.StatusOK {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	}
	for _, x := range []struct {
		from, to string
		want     bool
	}{
		{stranger, acme, true},
		{stranger, acme[2:], true},
		{stranger, "415" + "2220101", true},
		{stranger, "+1415" + "2220101", true},
		{"+1415" + "2220101", blue, false},
		{stranger, "020" + "79460123", true},
		{stranger, "+47" + "91234567", true},
		{stranger, "+1479" + "1234567", false}, // Arkansas, not the number in Norway
		{"+1479" + "1234567", blue, true},
		{stranger, "+1414" + "4222100", false}, // Milwaukee, not Zurich
		{stranger, "+1415" + "3330100", true},
		{stranger, blue, true},
		{"anonymous", blue, true},
		{acme, blue, false}, // from one customer to another
		{acme, stranger, false},
		{stranger, "+1646" + "2220101", false},
		{stranger, "", false},
	} {
		if got := srv.Inbound(x.from, x.to); got != x.want {
			t.Errorf("from %q to %q: inbound %v", x.from, x.to, got)
		}
	}
}
