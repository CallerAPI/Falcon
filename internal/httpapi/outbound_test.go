package httpapi

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/callerapi/falcon/internal/alerts"
	"github.com/callerapi/falcon/internal/fleet"
	"github.com/callerapi/falcon/internal/score"
	"github.com/callerapi/falcon/internal/share"
	"github.com/callerapi/falcon/internal/sipmsg"
	"github.com/callerapi/falcon/internal/store"
	"github.com/callerapi/falcon/internal/voice"
)

func outboundInvite(from, to, callID string) map[string]any {
	return map[string]any{
		"direction": "outbound", "customer": "acme", "source_ip": "10.0.0.5", "switch": "fs-1",
		"method": "INVITE", "request_uri": "sip:" + to + "@carrier.example",
		"headers": map[string]string{
			"From": "<sip:" + from + "@10.0.0.5>;tag=1", "To": "<sip:" + to + "@carrier.example>",
			"Call-ID": callID, "CSeq": "1 INVITE", "User-Agent": "Asterisk PBX 20", "Max-Forwards": "70",
			"Contact": "<sip:" + from + "@10.0.0.5>", "Content-Type": "application/sdp",
		},
		"body": "v=0\r\no=- 1 1 IN IP4 10.0.0.5\r\ns=-\r\nc=IN IP4 10.0.0.5\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0 8 101\r\na=rtpmap:0 PCMU/8000\r\n",
	}
}

func screenJSON(t *testing.T, srv *Server, body map[string]any) score.Result {
	t.Helper()
	w := do(t, srv, http.MethodPost, "/v1/screen", body)
	if w.Code != 200 {
		t.Fatalf("screen: %d %s", w.Code, w.Body.String())
	}
	var res score.Result
	_ = json.Unmarshal(w.Body.Bytes(), &res)
	// The next call is scored on the stored ones. A read of an unknown
	// Call-ID stores what is queued first.
	if _, _, err := srv.Store.EventByCallID(context.Background(), "unknown"); err != nil {
		t.Fatal(err)
	}
	return res
}

// hookSink records webhook bodies from FireNow, which runs on a goroutine
// after /v1/screen returns. Tests must read through these methods.
type hookSink struct {
	mu sync.Mutex
	v  []map[string]any
}

func (h *hookSink) add(m map[string]any) {
	h.mu.Lock()
	h.v = append(h.v, m)
	h.mu.Unlock()
}

func (h *hookSink) len() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.v)
}

func (h *hookSink) snapshot() []map[string]any {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]map[string]any, len(h.v))
	copy(out, h.v)
	return out
}

func withHook(t *testing.T, srv *Server) *hookSink {
	t.Helper()
	hooks := &hookSink{}
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		hooks.add(m)
	}))
	t.Cleanup(hook.Close)
	th := alerts.Defaults()
	th.WebhookURL = hook.URL
	b, _ := json.Marshal(th)
	_ = srv.Store.KVSet(context.Background(), kvAlertSettings, string(b))
	srv.Alerts = &alerts.Watcher{Sources: alerts.Sources{Store: srv.Store, Thresholds: srv.AlertThresholds}}
	// The watcher stores an alert after its webhook. Wait for that write, or
	// it meets the closed database and the removal of its folder.
	db := srv.Store
	t.Cleanup(func() {
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			if list, err := db.Alerts(context.Background(), 100); err != nil || len(list) >= hooks.len() {
				return
			}
		}
		t.Error("an alert was sent and not stored")
	})
	return hooks
}

func TestOutboundSpoofIsRejectedAndPaged(t *testing.T) {
	srv, _ := newTestServer(t)
	hooks := withHook(t, srv)
	if w := do(t, srv, http.MethodPut, "/v1/customers", map[string]any{"id": "acme", "name": "Acme Dialer", "dids": []string{"+13125550100", "+1312555*"}}); w.Code != 200 {
		t.Fatalf("put customer: %d %s", w.Code, w.Body.String())
	}
	ok := screenJSON(t, srv, outboundInvite("+13125550177", "+14155550100", "own-1"))
	if ok.Action == score.ActionReject || hasReason(ok, "caller_id_not_owned") {
		t.Fatalf("owned prefix rejected: %+v", ok.Reasons)
	}
	spoof := screenJSON(t, srv, outboundInvite("+18005551234", "+14155550100", "spoof-1"))
	if spoof.Action != score.ActionReject || spoof.Headers["X-Falcon-Block"] != "caller_id" || spoof.Signals.Direction != "outbound" || spoof.Signals.Customer != "acme" {
		t.Fatalf("spoof: %+v %v", spoof.Action, spoof.Headers)
	}
	deadline := time.Now().Add(2 * time.Second)
	for hooks.len() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	got := hooks.snapshot()
	if len(got) != 1 {
		t.Fatalf("spoof alert webhooks = %d", len(got))
	}
	data := got[0]["falcon"].(map[string]any)["data"].(map[string]any)
	if data["kind"] != "outbound_spoof" || data["customer_id"] != "acme" || data["calling_number"] != "+18005551234" || data["suggested_action"] == "" {
		t.Fatalf("webhook data: %v", data)
	}
	stored, _, err := srv.Store.EventByCallID(context.Background(), "spoof-1")
	if err != nil || stored.ID == 0 || data["event_id"] != float64(stored.ID) {
		t.Fatalf("alert names event %v, stored is %d %v", data["event_id"], stored.ID, err)
	}
	// Telemetry gets a hash of the customer, never its name.
	stored.RawSIP = "INVITE sip:x@carrier.example SIP/2.0\r\nX-Falcon-Customer: acme\r\nProxy-Authorization: Digest username=\"acme\"\r\nauthorization: Digest username=\"acme\"\r\nMax-Forwards: 70\r\n\r\n"
	shared, _ := json.Marshal(share.Redact(stored, []byte("k")))
	if s := string(shared); strings.Contains(s, "acme") || !strings.Contains(s, "customer_hmac") || !strings.Contains(s, "A customer presented +") {
		t.Fatalf("shared: %s", s)
	}
	// Unknown customer: no inventory, no spoof verdict, still screened.
	body := outboundInvite("+18005551234", "+14155550100", "unknown-1")
	body["customer"] = "nobody"
	if res := screenJSON(t, srv, body); hasReason(res, "caller_id_not_owned") {
		t.Fatal("unknown customer treated as spoofing")
	}
}

// fullStore is a database that takes no new events.
type fullStore struct{ store.Store }

func (fullStore) Queue(ev store.Event, done func(store.Event, error)) {
	done(ev, errors.New("disk full"))
}

func TestOutboundSpoofPagesWhenTheEventIsNotStored(t *testing.T) {
	srv, _ := newTestServer(t)
	hooks := withHook(t, srv)
	if w := do(t, srv, http.MethodPut, "/v1/customers", map[string]any{"id": "acme", "dids": []string{"+13125550100"}}); w.Code != 200 {
		t.Fatalf("put customer: %d %s", w.Code, w.Body.String())
	}
	srv.Store = fullStore{srv.Store}
	screenJSON(t, srv, outboundInvite("+18005551234", "+14155550100", "spoof-2"))
	deadline := time.Now().Add(2 * time.Second)
	for hooks.len() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := hooks.len(); n != 1 {
		t.Fatalf("spoof alert webhooks = %d", n)
	}
}

// The call bridge adds a header to the result after Screen has returned.
// Nothing that Screen leaves running may read that map: Go can stop the
// program when a map is read and written at the same moment. This test
// needs -race to fail.
func TestScreenLeavesTheHeadersToTheCaller(t *testing.T) {
	srv, _ := newTestServer(t)
	hooks := withHook(t, srv)
	area, own, other, called := "+1312", "5550100", "5550177", "+1415"+"5550100"
	if w := do(t, srv, http.MethodPut, "/v1/customers", map[string]any{"id": "acme", "dids": []string{area + own}}); w.Code != 200 {
		t.Fatalf("put customer: %d %s", w.Code, w.Body.String())
	}
	for i, from := range []string{area + own, area + other} {
		b, _ := json.Marshal(outboundInvite(from, called, fmt.Sprint("carried-", i)))
		var req ScreenRequest
		if err := json.Unmarshal(b, &req); err != nil {
			t.Fatal(err)
		}
		res, err := srv.Screen(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		res.Headers["X-Falcon-Bridge"] = "full" // as bridge.onInvite does
		// Only sleep here. Any lock this goroutine takes before the insert
		// is done would hide a read of the map from the race detector.
		time.Sleep(150 * time.Millisecond)
		if spoofed := res.Headers["X-Falcon-Block"] == "caller_id"; spoofed != (from == area+other) {
			t.Fatalf("call %d from %s: caller ID block is %v", i, from, spoofed)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for hooks.len() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	got := hooks.snapshot()
	if len(got) != 1 {
		t.Fatalf("spoof alert webhooks = %d", len(got))
	}
	if data := got[0]["falcon"].(map[string]any)["data"].(map[string]any); data["call_id"] != "carried-1" {
		t.Errorf("the alert is for call %v, want the first spoofed one", data["call_id"])
	}
}

func TestOutcomesSequentialDialingAndHoneypot(t *testing.T) {
	srv, _ := newTestServer(t)
	if w := do(t, srv, http.MethodPost, "/v1/rules", map[string]any{"kind": "honeypot", "subject": "number", "value": "+1415555999*", "note": "unassigned block"}); w.Code != http.StatusCreated {
		t.Fatalf("honeypot rule: %d %s", w.Code, w.Body.String())
	}
	if w := do(t, srv, http.MethodPut, "/v1/customers", map[string]any{"id": "acme", "dids": []string{"+1312555*"}}); w.Code != 200 {
		t.Fatalf("put customer: %d", w.Code)
	}
	from := "+13125550188"
	var last score.Result
	for i := 0; i < 6; i++ {
		to := fmt.Sprintf("+1415555%04d", 100+i)
		last = screenJSON(t, srv, outboundInvite(from, to, fmt.Sprintf("seq-%d", i)))
		w := do(t, srv, http.MethodPost, "/v1/outcome", map[string]any{"call_id": fmt.Sprintf("seq-%d", i), "answered": i%3 == 0, "duration_s": 4, "hangup_cause": "NORMAL_CLEARING"})
		if w.Code != 200 {
			t.Fatalf("outcome: %d %s", w.Code, w.Body.String())
		}
	}
	if !hasReason(last, "sequential_dialing") || last.Signals.CallerDistinctCallees < 5 {
		t.Fatalf("sequential dialing not seen: %+v %+v", last.Reasons, last.Signals)
	}
	if !last.Sample || last.Headers["X-Falcon-Sample"] != "1" {
		t.Fatalf("sequential dialer was not sampled: %+v", last.Headers)
	}
	hp := screenJSON(t, srv, outboundInvite(from, "+14155559991", "hp-1"))
	if !hasReason(hp, "honeypot_target") || !hp.Signals.Honeypot {
		t.Fatalf("honeypot: %+v", hp.Reasons)
	}
	w := do(t, srv, http.MethodGet, "/v1/customers/acme", nil)
	var cust struct {
		Last struct {
			Calls, Completed, Answered int
		} `json:"last_24h"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &cust)
	if cust.Last.Calls < 6 || cust.Last.Completed != 6 || cust.Last.Answered != 2 {
		t.Fatalf("customer activity: %+v (%s)", cust.Last, w.Body.String())
	}
	if w := do(t, srv, http.MethodPost, "/v1/outcome", map[string]any{"call_id": "nope", "answered": true}); w.Code != http.StatusNotFound {
		t.Fatalf("unknown call id: %d", w.Code)
	}
}

func testWAV(seed float64) []byte {
	rate, secs := 8000, 12
	n := rate * secs
	data := make([]byte, 0, n*4)
	for i := 0; i < n; i++ {
		tm := float64(i) / float64(rate)
		var caller int16
		if math.Sin(tm*0.8+seed) > -0.3 {
			caller = int16(5000 * math.Sin(2*math.Pi*300*tm))
		}
		data = binary.LittleEndian.AppendUint16(data, uint16(caller))
		data = binary.LittleEndian.AppendUint16(data, uint16(int16(i%7-3)))
	}
	out := make([]byte, 44+len(data))
	copy(out, "RIFF")
	binary.LittleEndian.PutUint32(out[4:], uint32(36+len(data)))
	copy(out[8:], "WAVEfmt ")
	binary.LittleEndian.PutUint32(out[16:], 16)
	binary.LittleEndian.PutUint16(out[20:], 1)
	binary.LittleEndian.PutUint16(out[22:], 2)
	binary.LittleEndian.PutUint32(out[24:], uint32(rate))
	binary.LittleEndian.PutUint32(out[28:], uint32(rate*4))
	binary.LittleEndian.PutUint16(out[32:], 4)
	binary.LittleEndian.PutUint16(out[34:], 16)
	copy(out[36:], "data")
	binary.LittleEndian.PutUint32(out[40:], uint32(len(data)))
	copy(out[44:], data)
	return out
}

type fakeProvider struct{ calls atomic.Int32 } // clips are classified side by side

func (f *fakeProvider) Name() string { return "fake" }
func (f *fakeProvider) Analyse(_ context.Context, _ []byte, _ voice.Meta) (voice.Verdict, error) {
	f.calls.Add(1)
	return voice.Verdict{Transcript: "this is the irs, you owe back taxes, pay now with gift cards", Category: "Tax Collection", Score: 0.93, Summary: "IRS impersonation demanding gift cards"}, nil
}

func TestAudioClipRepeatDetectionAndClassification(t *testing.T) {
	srv, _ := newTestServer(t)
	hooks := withHook(t, srv)
	fp := &fakeProvider{}
	srv.VoiceProvider = fp
	for i := 0; i < 3; i++ {
		id := fmt.Sprintf("robo-%d", i)
		screenJSON(t, srv, outboundInvite("+13125550199", fmt.Sprintf("+1415555%04d", 200+i), id))
		req := httptest.NewRequest(http.MethodPost, "/v1/audio?call_id="+id, bytes.NewReader(testWAV(1.0)))
		req.Header.Set("Content-Type", "audio/wav")
		req.Header.Set("X-Falcon-Token", "secret")
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusAccepted {
			t.Fatalf("audio %d: %d %s", i, w.Code, w.Body.String())
		}
		var out struct {
			Repeat   int `json:"repeat_count"`
			Features voice.Features
		}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		if out.Repeat != i || !out.Features.Monologue {
			t.Fatalf("clip %d: repeat=%d features=%+v", i, out.Repeat, out.Features)
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if list, _ := srv.Store.VoiceSamples(context.Background(), 10); len(list) == 3 && list[0].Category != "" && list[1].Category != "" && list[2].Category != "" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	list, _ := srv.Store.VoiceSamples(context.Background(), 10)
	if len(list) != 3 || list[0].Category != "Tax Collection" || !strings.Contains(list[0].Transcript, "irs") || fp.calls.Load() != 3 {
		t.Fatalf("samples: %+v calls=%d", list, fp.calls.Load())
	}
	// The page goes out after the row is stored.
	kinds := map[string]bool{}
	for !(kinds["voice_scam"] && kinds["repeat_recording"]) && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		for _, h := range hooks.snapshot() {
			d := h["falcon"].(map[string]any)["data"].(map[string]any)
			kinds[d["kind"].(string)] = true
		}
	}
	if !kinds["voice_scam"] || !kinds["repeat_recording"] {
		t.Fatalf("webhook kinds: %v", kinds)
	}
	w := do(t, srv, http.MethodGet, fmt.Sprintf("/v1/events/%d", list[0].EventID), nil)
	if !strings.Contains(w.Body.String(), `"voice"`) || strings.Contains(w.Body.String(), "REDACTED") {
		t.Fatalf("event view lacks voice: %s", w.Body.String()[:200])
	}
	// A clip without a token is refused even when the query token is set.
	req := httptest.NewRequest(http.MethodPost, "/v1/audio?call_id=robo-0&token=secret", bytes.NewReader(testWAV(1.0)))
	req.Header.Set("Content-Type", "audio/wav")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("query token accepted for audio upload: %d", rec.Code)
	}
}

// The open page reads the call when it hears the verdict, and only then.
func TestScamReasonIsStoredBeforeThePageHears(t *testing.T) {
	srv, _ := newTestServer(t)
	srv.VoiceProvider = &fakeProvider{}
	told, unsubscribe := srv.hub.subscribe()
	defer unsubscribe()
	for i := range 10 {
		id := fmt.Sprintf("scam-%d", i)
		screenJSON(t, srv, outboundInvite("+13125550199", "+14155550200", id))
		ev, _, _ := srv.Store.EventByCallID(context.Background(), id)
		if _, _, err := srv.ingestAudio(context.Background(), testWAV(1.0), "", ev, id, ev.From, true); err != nil {
			t.Fatal(err)
		}
		for heard := ""; !strings.Contains(heard, "Tax Collection"); {
			select {
			case msg := <-told:
				heard = string(msg)
			case <-time.After(3 * time.Second):
				t.Fatal("the page hears no verdict")
			}
		}
		if ev, _ = srv.Store.Get(context.Background(), ev.ID); !slices.ContainsFunc(ev.Reasons, func(r score.Reason) bool { return r.Code == "voice_scam" }) {
			t.Fatalf("call %d: the page hears the verdict before its reason is stored", i)
		}
	}
}

func hasReason(res score.Result, code string) bool {
	for _, r := range res.Reasons {
		if r.Code == code {
			return true
		}
	}
	return false
}

var _ = store.Outcome{}

// With no setup, a call from a number one of your customers owns is
// outbound for that customer. Any other call is inbound.
// The bridge sets Usual for a call it sends back to the switch. It
// decides only when no customer owns the caller.
func TestDirectionFallsBackToUsual(t *testing.T) {
	srv, _ := newTestServer(t)
	ctx := context.Background()
	snap := sipmsg.Snapshot{FromUser: "+14155550199"}
	if got, _ := srv.direction(ctx, ScreenRequest{Usual: "outbound"}, snap); got != "outbound" {
		t.Fatalf("usual outbound: %q", got)
	}
	if got, _ := srv.direction(ctx, ScreenRequest{}, snap); got != "inbound" {
		t.Fatalf("no usual: %q", got)
	}
	if got, _ := srv.direction(ctx, ScreenRequest{Usual: "outbound", Direction: "inbound"}, snap); got != "inbound" {
		t.Fatalf("the switch said inbound: %q", got)
	}
}

// A call to a customer's number is inbound for that customer, even when the
// bridge sends it back to the switch. The caller ID check stays outbound.
func TestDirectionCallsToACustomersNumberAreInbound(t *testing.T) {
	srv, db := newTestServer(t)
	if w := do(t, srv, http.MethodPut, "/v1/customers", map[string]any{"id": "acme", "name": "Acme", "dids": []string{"+1281800*"}}); w.Code != 200 {
		t.Fatalf("customer: %d %s", w.Code, w.Body.String())
	}
	ctx := context.Background()
	snap := sipmsg.Snapshot{FromUser: "+18883578668", ToUser: "700112818009832"}
	dir, cc := srv.direction(ctx, ScreenRequest{Usual: "outbound", Called: "12818009832"}, snap)
	if dir != "inbound" || cc == nil || cc.ID != "acme" {
		t.Fatalf("call to a customer's DID: direction %q customer %+v", dir, cc)
	}
	invite := map[string]any{
		"source_ip": "10.0.0.5", "switch": "sip/10.0.0.5", "method": "INVITE", "request_uri": "sip:+12818009832@pbx.example",
		"headers": map[string]string{
			"From": "<sip:+18883578668@10.0.0.5>;tag=1", "To": "<sip:+12818009832@pbx.example>",
			"Call-ID": "did-in", "User-Agent": "switch", "Max-Forwards": "70", "Content-Type": "application/sdp",
		},
	}
	if res := screenJSON(t, srv, invite); hasReason(res, "caller_id_not_owned") {
		t.Fatal("an inbound caller is not the customer's caller ID")
	}
	ev, _, _ := db.EventByCallID(ctx, "did-in")
	if ev.Direction != "inbound" || ev.Customer != "acme" {
		t.Fatalf("stored direction %q customer %q", ev.Direction, ev.Customer)
	}
	for _, p := range mustParties(t, db) {
		if p.Name == "acme" {
			t.Fatalf("a call to acme counted as a call from acme: %+v", p)
		}
	}
}

// A hidden caller ID is anonymous in From, with the number in
// P-Asserted-Identity or Remote-Party-ID. The customer check reads it there. A
// number in From is what the callee sees, so no other header replaces it.
func TestHiddenCallerIDIsCheckedByItsAssertedNumber(t *testing.T) {
	srv, _ := newTestServer(t)
	const own, foreign = "+13125550100", "+18005551234"
	if w := do(t, srv, http.MethodPut, "/v1/customers", map[string]any{"id": "acme", "dids": []string{own}}); w.Code != 200 {
		t.Fatalf("customer: %d %s", w.Code, w.Body.String())
	}
	for _, tc := range []struct {
		name, from, pai, rpid string
		reject                bool
	}{
		{"hidden, own number", "anonymous", own, "", false},
		{"hidden with another word, own number", "restricted", own, "", false},
		{"hidden, number of someone else", "anonymous", foreign, "", true},
		{"hidden, no number at all", "anonymous", "", "", true},
		{"number of someone else in From, own number asserted", foreign, own, own, true},
		{"hidden, own number in Remote-Party-ID only", "anonymous", "", own, false},
		{"hidden, number of someone else in Remote-Party-ID only", "anonymous", "", foreign, true},
		{"hidden, number of someone else asserted, own in Remote-Party-ID", "anonymous", foreign, own, true},
		{"hidden in both, own number in Remote-Party-ID", "anonymous", "anonymous", own, false},
		{"hidden in all three", "anonymous", "anonymous", "anonymous", true},
	} {
		body := outboundInvite(tc.from, "+14155550100", tc.name)
		if tc.pai != "" {
			body["headers"].(map[string]string)["P-Asserted-Identity"] = "<sip:" + tc.pai + "@10.0.0.5>"
		}
		if tc.rpid != "" {
			body["headers"].(map[string]string)["Remote-Party-ID"] = "<sip:" + tc.rpid + "@10.0.0.5>;party=calling;screen=yes;privacy=full"
		}
		res := screenJSON(t, srv, body)
		if hasReason(res, "caller_id_not_owned") != tc.reject || (res.Action == score.ActionReject) != tc.reject {
			t.Errorf("%s: action %s, reasons %+v", tc.name, res.Action, res.Reasons)
		}
	}
	dir, cc := srv.direction(context.Background(), ScreenRequest{}, sipmsg.Snapshot{FromUser: "anonymous", PAIUser: own})
	if dir != "outbound" || cc == nil || cc.ID != "acme" {
		t.Errorf("no customer named by the switch: direction %q customer %+v", dir, cc)
	}
	if _, cc := srv.direction(context.Background(), ScreenRequest{}, sipmsg.Snapshot{FromUser: foreign, PAIUser: own}); cc != nil {
		t.Errorf("number of someone else in From, no customer named by the switch: customer %+v", cc)
	}

	// Remote-Party-ID can name the called party. That is not the caller.
	in := outboundInvite("anonymous", own, "hidden-in")
	delete(in, "direction")
	delete(in, "customer")
	in["headers"].(map[string]string)["Remote-Party-ID"] = "<sip:" + own + "@10.0.0.5>;party=called"
	if res := screenJSON(t, srv, in); res.Signals.Direction != "inbound" || !hasReason(res, "anonymous_from_no_pai") {
		t.Errorf("hidden call to a customer: direction %q, reasons %+v", res.Signals.Direction, res.Reasons)
	}
}

// Hidden callers share one word in From, or send no user part at all, so they
// do not count as one caller. The same calls from one number are a dialer and
// get all five codes.
func TestHiddenCallersAreNotOneCaller(t *testing.T) {
	const number = "<sip:+13125550188@10.0.0.5>;tag=1"
	for _, path := range []string{"outbound", "inbound", "no asserted number", "no fleet"} {
		t.Run(path, func(t *testing.T) {
			srv, _ := newTestServer(t)
			if w := do(t, srv, http.MethodPost, "/v1/rules", map[string]any{"kind": "honeypot", "subject": "number", "value": "+1415555010*"}); w.Code != http.StatusCreated {
				t.Fatalf("honeypot rule: %d %s", w.Code, w.Body.String())
			}
			if path != "no fleet" {
				srv.Fleet = fleet.NewCache(time.Hour)
				srv.Fleet.Replace(map[string]store.Activity{"anonymous": {Calls: 40, DistinctCallees: 40}})
			}
			for _, from := range []string{number, "<sip:anonymous@10.0.0.5>;tag=1", `"Anonymous" <sip:10.0.0.5>;tag=1`} {
				seen := map[string]bool{}
				// 52 called numbers in a row, the first ten are trap numbers. One
				// call in five is answered, for 4 seconds.
				for i := 0; i < 52; i++ {
					id := fmt.Sprintf("%s-%d", from, i)
					body := outboundInvite("", fmt.Sprintf("+1415555%04d", 100+i), id)
					headers := body["headers"].(map[string]string)
					headers["From"] = from
					if path == "inbound" {
						body["direction"] = "inbound"
					}
					if path != "no asserted number" {
						headers["P-Asserted-Identity"] = fmt.Sprintf("<sip:+1303555%04d@10.0.0.5>", 100+i)
					}
					for _, r := range screenJSON(t, srv, body).Reasons {
						seen[r.Code] = true
					}
					if w := do(t, srv, http.MethodPost, "/v1/outcome", map[string]any{"call_id": id, "answered": i%5 == 0, "duration_s": 4}); w.Code != 200 {
						t.Fatalf("outcome: %d %s", w.Code, w.Body.String())
					}
				}
				if !seen["honeypot_target"] {
					t.Errorf("%s: a call to a trap number has no honeypot_target", from)
				}
				for _, code := range []string{"caller_fanout", "sequential_dialing", "caller_low_asr", "caller_short_calls", "caller_hits_honeypots"} {
					if seen[code] != (from == number) {
						t.Errorf("%s: %s is %v", from, code, seen[code])
					}
				}
			}
		})
	}
}

// Without a caller ID the reason and the alert say so.
func TestNoCallerIDInTheSpoofAlert(t *testing.T) {
	srv, _ := newTestServer(t)
	hooks := withHook(t, srv)
	if w := do(t, srv, http.MethodPut, "/v1/customers", map[string]any{"id": "acme", "dids": []string{"+13125550100"}}); w.Code != 200 {
		t.Fatalf("customer: %d %s", w.Code, w.Body.String())
	}
	body := outboundInvite("", "+14155550100", "no-caller")
	body["headers"].(map[string]string)["From"] = "<sip:10.0.0.5>;tag=1"
	res := screenJSON(t, srv, body)
	if last := res.Reasons[len(res.Reasons)-1]; last.Detail != "Customer acme presented no caller ID, which is not in its number list" {
		t.Errorf("reason: %+v", last)
	}
	for deadline := time.Now().Add(5 * time.Second); hooks.len() == 0 && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
	}
	if got := fmt.Sprint(hooks.snapshot()); !strings.Contains(got, "Outbound call from unknown was rejected") {
		t.Errorf("webhook: %s", got)
	}
}

// A clip with no caller ID gets a title that says so.
func TestNoCallerIDInTheRepeatAlert(t *testing.T) {
	srv, _ := newTestServer(t)
	hooks := withHook(t, srv)
	for i := range 3 {
		if _, _, err := srv.ingestAudio(context.Background(), testWAV(1.0), "", store.Event{}, fmt.Sprintf("clip-%d", i), "", false); err != nil {
			t.Fatal(err)
		}
	}
	for deadline := time.Now().Add(5 * time.Second); hooks.len() == 0 && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
	}
	if got := fmt.Sprint(hooks.snapshot()); !strings.Contains(got, "unknown is playing the same recording on every call") {
		t.Errorf("webhook: %s", got)
	}
}

func mustParties(t *testing.T, db *store.SQLite) []store.Party {
	t.Helper()
	parties, err := db.Parties(context.Background(), "customer", time.Now().Add(-time.Hour), time.Now().Add(time.Hour), 50)
	if err != nil {
		t.Fatal(err)
	}
	return parties
}

// noCustomers can not read the customers.
type noCustomers struct{ store.Store }

func (noCustomers) Customers(context.Context) ([]store.Customer, error) {
	return nil, errors.New("no time left")
}

func TestACallWithoutTimeRightAfterAnEditOfTheCustomers(t *testing.T) {
	srv, db := newTestServer(t)
	ctx := t.Context()
	ended, cancel := context.WithCancel(ctx)
	cancel()
	save := func(dids ...string) {
		t.Helper()
		if w := do(t, srv, http.MethodPut, "/v1/customers", map[string]any{"id": "acme", "dids": dids}); w.Code != http.StatusOK {
			t.Fatalf("save: %d %s", w.Code, w.Body)
		}
	}
	owns := func(ctx context.Context, did string) bool {
		c, _ := srv.customer(ctx, "acme")
		return c.Owns(did)
	}
	const first, second, third = "+13125550100", "+13125550101", "+13125550102"
	save(first)
	save(first, second)
	// An old list would reject the calls from the number that was just added.
	if !owns(ended, first) || !owns(ended, second) {
		t.Error("a call without time does not find the numbers of the edit")
	}

	srv.Store = noCustomers{db}
	save(first, second, third)
	if !owns(ended, first) {
		t.Error("an edit whose list can not be read back leaves no customers")
	}
	srv.Store = db
	if !owns(ctx, third) {
		t.Error("the next call does not read the new list")
	}
	if w := do(t, srv, http.MethodDelete, "/v1/customers/acme", nil); w.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
	if _, ok := srv.customer(ended, "acme"); ok {
		t.Error("the deleted customer is still there")
	}
}

func TestDirectionFollowsTheCustomerList(t *testing.T) {
	srv, db := newTestServer(t)
	if w := do(t, srv, http.MethodPut, "/v1/customers", map[string]any{"id": "acme", "name": "Acme", "dids": []string{"+1312555*"}}); w.Code != 200 {
		t.Fatalf("customer: %d %s", w.Code, w.Body.String())
	}
	invite := func(from, to, callID string) map[string]any {
		return map[string]any{
			"source_ip": "10.0.0.5", "switch": "sip/10.0.0.5", "method": "INVITE", "request_uri": "sip:" + to + "@carrier.example",
			"headers": map[string]string{
				"From": "<sip:" + from + "@10.0.0.5>;tag=1", "To": "<sip:" + to + "@carrier.example>",
				"Call-ID": callID, "User-Agent": "switch", "Max-Forwards": "70", "Content-Type": "application/sdp",
			},
		}
	}
	screenJSON(t, srv, invite("+13125550101", "+14155550199", "dir-out"))
	screenJSON(t, srv, invite("+14155550199", "+13125550101", "dir-in"))
	ctx := context.Background()
	out, _, _ := db.EventByCallID(ctx, "dir-out")
	in, _, _ := db.EventByCallID(ctx, "dir-in")
	if out.Direction != "outbound" || out.Customer != "acme" {
		t.Fatalf("customer's own number: direction %q customer %q", out.Direction, out.Customer)
	}
	if in.Direction != "inbound" || in.Customer != "acme" {
		t.Fatalf("call to a customer: direction %q customer %q", in.Direction, in.Customer)
	}
	// What the switch says wins over the list.
	said := invite("+13125550101", "+14155550199", "dir-said")
	said["direction"] = "inbound"
	screenJSON(t, srv, said)
	if ev, _, _ := db.EventByCallID(ctx, "dir-said"); ev.Direction != "inbound" {
		t.Fatalf("the switch said inbound, got %q", ev.Direction)
	}
}
