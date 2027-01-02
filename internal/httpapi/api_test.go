package httpapi

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/callerapi/falcon/internal/config"
	"github.com/callerapi/falcon/internal/feed"
	"github.com/callerapi/falcon/internal/score"
	"github.com/callerapi/falcon/internal/shaken"
	"github.com/callerapi/falcon/internal/share"
	"github.com/callerapi/falcon/internal/store"
	"github.com/callerapi/falcon/internal/voice"
)

func newTestServer(t *testing.T) (*Server, *store.SQLite) {
	t.Helper()
	db, err := store.OpenSQLite(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	srv := &Server{
		Cfg:       config.Config{FailOpen: true, Token: "secret", RetentionDays: 30, StoreRawSIP: true, RecordingsDir: t.TempDir()},
		Engine:    score.NewEngine(score.Thresholds{Flag: 40, Challenge: 60, Reject: 80}, score.Limits{Window: time.Minute, IP: 30, From: 20, Scan: 15}),
		Store:     db,
		InstallID: "test",
	}
	srv.Sampler = &voice.Sampler{Store: db, Budget: voice.DefaultBudget(), Enabled: true}
	if err := srv.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	return srv, db
}

func do(t *testing.T, srv *Server, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var rd *bytes.Reader
	if body == nil {
		rd = bytes.NewReader(nil)
	} else if s, ok := body.(string); ok {
		rd = bytes.NewReader([]byte(s))
	} else {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, rd)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Falcon-Token", "secret")
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	return w
}

func cleanInvite(from, ua string) string {
	return "INVITE sip:+15551212@ex SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP 198.51.100.20;branch=z9hG4bK1\r\n" +
		"From: <sip:" + from + "@ex>;tag=1\r\n" +
		"To: <sip:+15551212@ex>\r\n" +
		"Call-ID: demo-" + from + "\r\n" +
		"User-Agent: " + ua + "\r\n" +
		"Max-Forwards: 70\r\n" +
		"Content-Type: application/sdp\r\n" +
		"Content-Length: 0\r\n\r\n" +
		"v=0\r\no=- 1 1 IN IP4 198.51.100.20\r\nc=IN IP4 198.51.100.20\r\nm=audio 4000 RTP/AVP 0\r\n"
}

func screen(t *testing.T, srv *Server, ip, raw string) score.Result {
	t.Helper()
	w := do(t, srv, http.MethodPost, "/v1/screen", map[string]string{"switch": "test", "source_ip": ip, "raw_sip": raw})
	if w.Code != 200 {
		t.Fatalf("screen status %d body %s", w.Code, w.Body.String())
	}
	var res score.Result
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	return res
}

func waitEvents(t *testing.T, db *store.SQLite, n int) []store.Event {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		events, err := db.Recent(context.Background(), 50)
		if err == nil && len(events) >= n {
			return events
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("only saw fewer than %d events", n)
	return nil
}

func TestRulesDenyAndAllow(t *testing.T) {
	srv, db := newTestServer(t)

	w := do(t, srv, http.MethodPost, "/v1/rules", map[string]string{"kind": "deny", "subject": "number", "value": "+1 (415) 555-0100", "note": "known fraud desk"})
	if w.Code != http.StatusCreated {
		t.Fatalf("create deny: %d %s", w.Code, w.Body.String())
	}
	w = do(t, srv, http.MethodPost, "/v1/rules", map[string]string{"kind": "allow", "subject": "ip", "value": "203.0.113.0/24", "note": "our own SBCs", "ttl": "1h"})
	if w.Code != http.StatusCreated {
		t.Fatalf("create allow: %d %s", w.Code, w.Body.String())
	}
	w = do(t, srv, http.MethodPost, "/v1/rules", map[string]string{"kind": "allow", "subject": "ip", "value": "garbage"})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("bad rule accepted: %d", w.Code)
	}

	denied := screen(t, srv, "198.51.100.20", cleanInvite("+14155550100", "Acme-SBC/1.0"))
	if denied.Action != score.ActionReject || denied.Headers["X-Falcon-Block"] != "denylist" || denied.Signals.ListKind != "deny" {
		t.Fatalf("deny rule did not reject: %+v", denied)
	}

	// A scanner from an allowed range still passes. Allow ends scoring.
	allowed := screen(t, srv, "203.0.113.9", cleanInvite("+19995550100", "friendly-scanner"))
	if allowed.Action != score.ActionAllow || allowed.RiskScore != 0 || allowed.Signals.ListKind != "allow" {
		t.Fatalf("allow rule did not bypass: %+v", allowed)
	}
	if len(allowed.Reasons) != 1 || allowed.Reasons[0].Code != "allowlist_ip" {
		t.Fatalf("allow reasons: %+v", allowed.Reasons)
	}

	w = do(t, srv, http.MethodGet, "/v1/rules", nil)
	var list struct {
		Data []struct {
			ID    int64  `json:"id"`
			Value string `json:"value"`
		} `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &list)
	if len(list.Data) != 2 || list.Data[1].Value != "+14155550100" {
		t.Fatalf("rules list: %+v", list.Data)
	}
	w = do(t, srv, http.MethodDelete, "/v1/rules/"+itoa(list.Data[1].ID), nil)
	if w.Code != 200 {
		t.Fatalf("delete: %d", w.Code)
	}
	after := screen(t, srv, "198.51.100.20", cleanInvite("+14155550100", "Acme-SBC/1.0"))
	if after.Action == score.ActionReject {
		t.Fatalf("deleted deny still rejects: %+v", after)
	}
	waitEvents(t, db, 3)
}

func TestEventsFilterCursorPartiesHistogramCSVMetrics(t *testing.T) {
	srv, db := newTestServer(t)
	for i := 0; i < 6; i++ {
		screen(t, srv, "198.51.100.20", cleanInvite("+1415555010"+itoa(int64(i)), "Acme-SBC/1.0"))
	}
	screen(t, srv, "192.0.2.7", cleanInvite("+19995550100", "friendly-scanner"))
	waitEvents(t, db, 7)

	w := do(t, srv, http.MethodGet, "/v1/events?action=reject&range=1h", nil)
	var page struct {
		Data       []store.Event `json:"data"`
		NextBefore int64         `json:"next_before"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &page)
	if len(page.Data) != 1 || page.Data[0].SourceIP != "192.0.2.7" {
		t.Fatalf("action filter: %+v", page.Data)
	}

	w = do(t, srv, http.MethodGet, "/v1/events?limit=4", nil)
	_ = json.Unmarshal(w.Body.Bytes(), &page)
	if len(page.Data) != 4 || page.NextBefore == 0 {
		t.Fatalf("first page: %d next=%d", len(page.Data), page.NextBefore)
	}
	w = do(t, srv, http.MethodGet, "/v1/events?limit=4&before="+itoa(page.NextBefore), nil)
	_ = json.Unmarshal(w.Body.Bytes(), &page)
	if len(page.Data) != 3 {
		t.Fatalf("second page: %d", len(page.Data))
	}
	w = do(t, srv, http.MethodGet, "/v1/events?limit=10&range=1h&after="+itoa(page.Data[0].ID), nil)
	first := page.Data[0].ID
	_ = json.Unmarshal(w.Body.Bytes(), &page)
	if len(page.Data) != 4 || page.Data[0].ID != first+4 || page.Data[3].ID != first+1 {
		t.Fatalf("after %d: %+v", first, page.Data)
	}
	w = do(t, srv, http.MethodGet, "/v1/events?limit=10&range=1h&after="+itoa(first)+"&before="+itoa(first+2), nil)
	_ = json.Unmarshal(w.Body.Bytes(), &page)
	if len(page.Data) != 1 || page.Data[0].ID != first+1 {
		t.Fatalf("only call %d: %+v", first+1, page.Data)
	}

	w = do(t, srv, http.MethodGet, "/v1/events?q=5550103", nil)
	_ = json.Unmarshal(w.Body.Bytes(), &page)
	if len(page.Data) != 1 || page.Data[0].From != "+14155550103" {
		t.Fatalf("q filter: %+v", page.Data)
	}

	w = do(t, srv, http.MethodGet, "/v1/parties?by=ip&range=1h", nil)
	var parties struct {
		Data []store.Party `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &parties)
	if len(parties.Data) != 2 || parties.Data[0].Name != "198.51.100.20" || parties.Data[0].Total != 6 || parties.Data[0].Distinct != 6 {
		t.Fatalf("parties: %+v", parties.Data)
	}
	if do(t, srv, http.MethodGet, "/v1/parties?by=nonsense", nil).Code != http.StatusBadRequest {
		t.Fatal("bad grouping accepted")
	}

	w = do(t, srv, http.MethodGet, "/v1/histogram?range=1h", nil)
	var hist struct {
		Buckets    []int          `json:"buckets"`
		Thresholds map[string]int `json:"thresholds"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &hist)
	if len(hist.Buckets) != 10 || hist.Buckets[9] != 1 || hist.Thresholds["reject"] != 80 {
		t.Fatalf("histogram: %+v", hist)
	}
	sum := 0
	for _, n := range hist.Buckets {
		sum += n
	}
	if sum != 7 {
		t.Fatalf("histogram sums to %d", sum)
	}

	w = do(t, srv, http.MethodGet, "/v1/stats?range=1h", nil)
	var st store.Stats
	_ = json.Unmarshal(w.Body.Bytes(), &st)
	if st.Total != 7 || st.ByAction["reject"] != 1 || st.StepSeconds != 60 || len(st.Timeseries) < 55 {
		t.Fatalf("stats: total=%d reject=%d step=%d points=%d", st.Total, st.ByAction["reject"], st.StepSeconds, len(st.Timeseries))
	}
	if len(st.TopReasons) == 0 || st.TopReasons[0].Name != "scanner_user_agent" {
		t.Fatalf("top reasons: %+v", st.TopReasons)
	}

	w = do(t, srv, http.MethodGet, "/v1/events.csv?range=1h", nil)
	lines := strings.Split(strings.TrimSpace(w.Body.String()), "\n")
	if len(lines) != 8 || !strings.HasPrefix(lines[0], "received_at,action,risk_score") {
		t.Fatalf("csv: %d lines, header %q", len(lines), lines[0])
	}

	w = do(t, srv, http.MethodGet, "/metrics", nil)
	body := w.Body.String()
	for _, want := range []string{"falcon_screens_total 7", `falcon_screens_by_action_total{action="reject"} 1`, "falcon_rules 0", "falcon_sip_datagrams_dropped_total ", "falcon_sip_parse_failures_total ", "falcon_sip_unhandled_responses_total ", "falcon_build_info"} {
		if !strings.Contains(body, want) {
			t.Fatalf("metrics missing %q in:\n%s", want, body)
		}
	}

	w = do(t, srv, http.MethodGet, "/v1/config", nil)
	if !strings.Contains(w.Body.String(), `"token":"set"`) || strings.Contains(w.Body.String(), "secret") {
		t.Fatalf("config leaks or lacks redaction: %s", w.Body.String())
	}
}

func TestMetricsTokenDoesNotOpenTheAPI(t *testing.T) {
	srv, _ := newTestServer(t)
	srv.Cfg.MetricsToken = "metrics-secret"

	ok := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	ok.Header.Set("Authorization", "Bearer metrics-secret")
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, ok)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "falcon_screens_total") {
		t.Fatalf("metrics token: %d %s", w.Code, w.Body.String())
	}

	bad := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	bad.Header.Set("Authorization", "Bearer nope")
	w = httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, bad)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("bad metrics token: %d", w.Code)
	}

	screen := httptest.NewRequest(http.MethodPost, "/v1/screen", strings.NewReader(`{}`))
	screen.Header.Set("Authorization", "Bearer metrics-secret")
	screen.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, screen)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("metrics token opened the API: %d %s", w.Code, w.Body.String())
	}
}

type flushFunc struct {
	*httptest.ResponseRecorder
	flush func()
}

func (w flushFunc) Flush() { w.flush() }

// The page asks for the calls it missed when the stream opens. A call after
// that must come by the stream.
func TestStreamSubscribesBeforeItOpens(t *testing.T) {
	srv, _ := newTestServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req := httptest.NewRequest(http.MethodGet, "/v1/stream", nil).WithContext(ctx)
	req.Header.Set("X-Falcon-Token", "secret")
	open := -1
	srv.Handler().ServeHTTP(flushFunc{httptest.NewRecorder(), func() { open = srv.hub.count(); cancel() }}, req)
	if open != 1 {
		t.Fatalf("%d subscribers when the first bytes go out, want 1", open)
	}
}

// A message that is dropped while the stream goes on is lost, because the page
// asks for what it missed only when a stream opens.
func TestStreamOfASlowClientEnds(t *testing.T) {
	srv, _ := newTestServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req := httptest.NewRequest(http.MethodGet, "/v1/stream", nil).WithContext(ctx)
	req.Header.Set("X-Falcon-Token", "secret")
	w, burst := httptest.NewRecorder(), sync.OnceFunc(func() {
		for i := range streamWait + 2 {
			srv.hub.publish([]byte(strconv.Itoa(i)))
		}
	})
	srv.Handler().ServeHTTP(flushFunc{w, burst}, req)
	if ctx.Err() != nil {
		t.Fatal("the stream goes on without the messages that did not fit")
	}
	if got := strings.Count(w.Body.String(), "data: "); got != streamWait || !strings.Contains(w.Body.String(), "data: "+strconv.Itoa(streamWait-1)+"\n") {
		t.Errorf("%d messages before the end, want the first %d", got, streamWait)
	}
	if n := srv.hub.count(); n != 0 {
		t.Errorf("%d subscribers after the end", n)
	}
}

func TestStreamDeliversScreenedEvents(t *testing.T) {
	srv, _ := newTestServer(t)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/stream", nil)
	req.Header.Set("X-Falcon-Token", "secret")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := http.DefaultClient.Do(req.WithContext(ctx))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content type %q", ct)
	}
	reader := bufio.NewReader(resp.Body)
	// First frame is the retry hint. Read past it.
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(line) == "" {
			break
		}
	}
	screen(t, srv, "192.0.2.7", cleanInvite("+19995550100", "friendly-scanner"))

	var event, data string
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, "event: ") {
			event = strings.TrimPrefix(line, "event: ")
		}
		if strings.HasPrefix(line, "data: ") {
			data = strings.TrimPrefix(line, "data: ")
			break
		}
	}
	if event != "screen" {
		t.Fatalf("event name %q", event)
	}
	var ev store.Event
	if err := json.Unmarshal([]byte(data), &ev); err != nil || ev.Action != score.ActionReject || ev.RawSIP != "" {
		t.Fatalf("stream payload: %v %+v", err, ev)
	}
}

// A signed INVITE flows through verification into storage, signer stats,
// and headers, and a deny rule on the signer SPC rejects the next call.
// testSigner serves a leaf certificate that carries spc in its TNAuthList,
// issued by a root the returned trust store holds.
func testSigner(t *testing.T, spc, org string) (x5u string, trust *shaken.TrustStore, leafKey *ecdsa.PrivateKey) {
	t.Helper()
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Root"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, _ := x509.CreateCertificate(rand.Reader, rootTpl, rootTpl, &rootKey.PublicKey, rootKey)
	rootCert, _ := x509.ParseCertificate(rootDER)
	inner, _ := asn1.MarshalWithParams(spc, "ia5")
	entryDER, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: inner})
	tnAuth, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: entryDER})
	leafKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "SHAKEN " + spc, Organization: []string{org}}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 26}, Value: tnAuth}}}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTpl, rootCert, &leafKey.PublicKey, rootKey)
	chainPEM := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})...)
	certSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(chainPEM) }))
	t.Cleanup(certSrv.Close)

	trust = shaken.NewTrustStore("", filepath.Join(t.TempDir(), "roots.pem"), "")
	if err := writeFile(trust.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})); err != nil {
		t.Fatal(err)
	}
	trust.LoadRoots(context.Background())
	return certSrv.URL + "/c.pem", trust, leafKey
}

func testVerifier(trust *shaken.TrustStore) *shaken.Verifier {
	opts := shaken.DefaultOptions()
	opts.AllowHTTP = true
	opts.Budget = 2 * time.Second
	return shaken.New(trust, opts)
}

// testIdentity is the Identity header of a call from 14155550100, signed now.
func testIdentity(x5u string, leafKey *ecdsa.PrivateKey, attest string) string {
	hdr, _ := json.Marshal(map[string]string{"alg": "ES256", "ppt": "shaken", "typ": "passport", "x5u": x5u})
	body, _ := json.Marshal(map[string]any{"attest": attest, "origid": "abc", "iat": time.Now().Unix(), "orig": map[string]string{"tn": "14155550100"}, "dest": map[string][]string{"tn": {"15551212"}}})
	input := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(body)
	sum := sha256.Sum256([]byte(input))
	r, s, _ := ecdsa.Sign(rand.Reader, leafKey, sum[:])
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig) + ";info=<" + x5u + ">;alg=ES256;ppt=shaken"
}

// The signed number is compared with P-Asserted-Identity, else with From. A
// call that hides the number in both is neither passed nor failed, whatever
// word it hides behind.
func TestSignedCallWithAHiddenCaller(t *testing.T) {
	x5u, trust, leafKey := testSigner(t, "8181", "Gateway Eight LLC")
	srv, _ := newTestServer(t)
	srv.Verifier = testVerifier(trust)
	identity := testIdentity(x5u, leafKey, "A")

	const signed, other = "sip:+14155550100@ex", "sip:+14155550199@ex"
	const passed, failed, none = shaken.VerstatPassed, shaken.VerstatFailed, shaken.VerstatNone
	for _, tc := range []struct{ from, pai, want string }{
		{signed, "", passed},
		{other, "", failed},
		{other, signed, passed},
		{signed, other, failed},
		{"sip:alice@ex", "", failed},
		{"sip:10.0.0.5", "", none},
		{"sip:anonymous@anonymous.invalid", "", none},
		{"sip:Anonymous@ex", "", none},
		{"sip:unavailable@ex", "", none},
		{"sip:restricted@ex", "", none},
		{"sip:unknown@ex", "", none},
		{"sip:anonymous.invalid@ex", "", none},
		{"sip:anonymous@anonymous.invalid", signed, passed},
		{"sip:anonymous@anonymous.invalid", other, failed},
		{"sip:10.0.0.5", signed, passed},
		{"sip:10.0.0.5", other, failed},
		{"sip:anonymous@anonymous.invalid", "sip:anonymous@ex", none},
		{signed, "sip:anonymous@ex", passed},
		{other, "sip:anonymous@ex", failed},
	} {
		headers := "Identity: " + identity + "\r\n"
		if tc.pai != "" {
			headers += "P-Asserted-Identity: <" + tc.pai + ">\r\n"
		}
		raw := strings.Replace(cleanInvite("CALLER", "Acme-SBC/1.0"), "sip:CALLER@ex", tc.from, 1)
		res := screen(t, srv, "198.51.100.20", strings.Replace(raw, "Max-Forwards:", headers+"Max-Forwards:", 1))
		if res.Signals.Verstat != tc.want || res.Signals.SignerSPC != "8181" {
			t.Errorf("From %s, asserted %q: %s, want %s", tc.from, tc.pai, res.Signals.Verstat, tc.want)
		}
		if hasReason(res, "shaken_verify_failed") != (tc.want == failed) || hasReason(res, "shaken_unverifiable") != (tc.want == none) {
			t.Errorf("From %s, asserted %q: reasons %+v", tc.from, tc.pai, res.Reasons)
		}
		if tc.want == none && res.Action != score.ActionAllow {
			t.Errorf("From %s, asserted %q: %s at %d", tc.from, tc.pai, res.Action, res.RiskScore)
		}
	}
}

// An IMS core asserts a name and then the number of the same user. The signature
// and the customer check read the number. From can show the number or the name. A
// first value with a number is what a switch shows, so that one counts itself.
func TestAssertedNameInFrontOfTheNumber(t *testing.T) {
	x5u, trust, leafKey := testSigner(t, "8181", "Gateway Eight LLC")
	srv, _ := newTestServer(t)
	srv.Verifier = testVerifier(trust)
	const number, other = "+1415" + "5550100", "+1415" + "5550199"
	if w := do(t, srv, http.MethodPut, "/v1/customers", map[string]any{"id": "acme", "dids": []string{number}}); w.Code != http.StatusOK {
		t.Fatalf("customer: %d %s", w.Code, w.Body.String())
	}
	const passed, failed = shaken.VerstatPassed, shaken.VerstatFailed
	for _, tc := range []struct{ customer, from, first, want, reasons string }{
		{"", number, "alice", passed, ""},
		{"", "alice", "alice", passed, ""},
		{"", "anonymous", "alice", passed, ""},
		{"acme", number, "alice", passed, ""},
		{"acme", "anonymous", "alice", passed, ""},
		{"", "bob", "alice", passed, "from_pai_mismatch,privacy_id_spoof"},
		{"", "911", "a911", passed, "from_pai_mismatch,privacy_id_spoof"},
		{"", other, "alice", passed, "from_pai_mismatch,privacy_id_spoof,shaken_orig_mismatch"},
		{"", number, other, failed, "from_pai_mismatch,privacy_id_spoof,shaken_verify_failed"},
		{"", number, "911", failed, "from_pai_mismatch,privacy_id_spoof,shaken_verify_failed"},
	} {
		headers := "Privacy: id\r\nP-Asserted-Identity: <sip:" + tc.first + "@ex>\r\nP-Asserted-Identity: <tel:" + number + ">\r\n" +
			"Identity: " + testIdentity(x5u, leafKey, "A") + "\r\n"
		raw := strings.Replace(cleanInvite(tc.from, "Acme-SBC/1.0"), "Max-Forwards:", headers+"Max-Forwards:", 1)
		res, err := srv.Screen(t.Context(), ScreenRequest{RawSIP: raw, SourceIP: "198.51.100.20", Customer: tc.customer})
		if got := res.Headers["X-Falcon-Reasons"]; err != nil || res.Signals.Verstat != tc.want || got != tc.reasons {
			t.Errorf("customer %q, From %s, asserted %s: %s, %s, want %s, %s, error %v", tc.customer, tc.from, tc.first, res.Signals.Verstat, got, tc.want, tc.reasons, err)
		}
	}
}

// A caller ID and its signature, copied to a call for another number. The copy
// can keep the first number in To, so the Request-URI decides.
func TestSignatureCopiedToAnotherCalledNumber(t *testing.T) {
	x5u, trust, leafKey := testSigner(t, "8181", "Gateway Eight LLC")
	srv, _ := newTestServer(t)
	srv.Verifier = testVerifier(trust)
	identity := testIdentity(x5u, leafKey, "A")

	const signed, third = "sip:+15551212@ex", "sip:+15551299@ex"
	for _, tc := range []struct{ uri, to, want string }{
		{signed, signed, shaken.VerstatPassed},
		{third, third, shaken.VerstatNone},
		{third, signed, shaken.VerstatNone},
		{signed, third, shaken.VerstatPassed},
		{"sip:s@ex", signed, shaken.VerstatPassed},
		{"sip:s@ex", third, shaken.VerstatNone},
		{"<null>", signed, shaken.VerstatNone},
		{"sip:911@ex", signed, shaken.VerstatNone},
	} {
		raw := strings.Replace(cleanInvite("+14155550100", "Acme-SBC/1.0"), "Max-Forwards:", "Identity: "+identity+"\r\nMax-Forwards:", 1)
		raw = strings.Replace(raw, "INVITE "+signed, "INVITE "+tc.uri, 1)
		raw = strings.Replace(raw, "To: <"+signed, "To: <"+tc.to, 1)
		res := screen(t, srv, "198.51.100.20", raw)
		if res.Signals.Verstat != tc.want || res.Action != score.ActionAllow || hasReason(res, "shaken_verify_failed") ||
			hasReason(res, "shaken_unverifiable") != (tc.want == shaken.VerstatNone) {
			t.Errorf("Request-URI %s, To %s: %s, %s, reasons %+v", tc.uri, tc.to, res.Signals.Verstat, res.Action, res.Reasons)
		}
	}

	// The bridge names the number that it calls. To does not count then.
	raw := strings.Replace(cleanInvite("+14155550100", "Acme-SBC/1.0"), "Max-Forwards:", "Identity: "+identity+"\r\nMax-Forwards:", 1)
	for called, want := range map[string]string{"15551212": shaken.VerstatPassed, "15551299": shaken.VerstatNone, "1001": shaken.VerstatNone, "": shaken.VerstatPassed} {
		res, err := srv.Screen(t.Context(), ScreenRequest{RawSIP: raw, SourceIP: "198.51.100.20", Called: called})
		if err != nil || res.Signals.Verstat != want {
			t.Errorf("called %q: %s, want %s, error %v", called, res.Signals.Verstat, want, err)
		}
	}
}

// A North American switch often shows ten digits for a number that is signed
// with its 1. With a plus or a 00 the same ten digits are a number abroad.
func TestCallerWithTenDigits(t *testing.T) {
	x5u, trust, leafKey := testSigner(t, "8181", "Gateway Eight LLC")
	srv, _ := newTestServer(t)
	srv.Verifier = testVerifier(trust)
	signed := testIdentity(x5u, leafKey, "A")

	const full, ten, abroad, other = "sip:+14155550100@ex", "sip:4155550100@ex", "sip:+4155550100@ex", "sip:4155550199@ex"
	const passed, failed = shaken.VerstatPassed, shaken.VerstatFailed
	for _, tc := range []struct{ identity, from, pai, rpid, want, reasons string }{
		{signed, ten, "", "", passed, ""},
		{signed, "tel:4155550100", "", "", passed, ""},
		{signed, full, ten, "", passed, ""},
		{signed, ten, full, "", passed, ""},
		{signed, ten, ten, ten, passed, ""},
		{signed, "sip:anonymous@ex", ten, "", passed, ""},
		{signed, full, "", ten, passed, ""},
		{signed, ten, "", full, passed, ""},
		{"", ten, full, "", "", "missing_identity"},
		{"", ten, "", full, "", "missing_identity"},
		{"", full, ten, ten, "", "missing_identity"},

		{signed, other, "", "", failed, "shaken_orig_mismatch,shaken_verify_failed"},
		{signed, abroad, "", "", failed, "shaken_orig_mismatch,shaken_verify_failed"},
		{signed, "sip:004155550100@ex", "", "", failed, "shaken_orig_mismatch,shaken_verify_failed"},
		{signed, "tel:4155550100;phone-context=+44", "", "", failed, "shaken_orig_mismatch,shaken_verify_failed"},
		{signed, full, other, "", failed, "from_pai_mismatch,privacy_id_spoof,shaken_verify_failed"},
		{signed, ten, abroad, "", failed, "from_pai_mismatch,privacy_id_spoof,shaken_verify_failed"},
		{signed, abroad, ten, "", passed, "from_pai_mismatch,privacy_id_spoof,shaken_orig_mismatch"},
		{signed, other, ten, "", passed, "from_pai_mismatch,privacy_id_spoof,shaken_orig_mismatch"},
		{"", other, full, full, "", "from_pai_mismatch,privacy_id_spoof,missing_identity"},
		{"", other, ten, full, "", "from_pai_mismatch,privacy_id_spoof,missing_identity"},
		{"", ten, abroad, "", "", "missing_identity"},
	} {
		headers := "Privacy: id\r\n"
		for name, value := range map[string]string{"Identity": tc.identity, "P-Asserted-Identity": tc.pai, "Remote-Party-ID": tc.rpid} {
			if value != "" && name != "Identity" {
				value = "<" + value + ">"
			}
			if value != "" {
				headers += name + ": " + value + "\r\n"
			}
		}
		raw := strings.Replace(cleanInvite("CALLER", "Acme-SBC/1.0"), "sip:CALLER@ex", tc.from, 1)
		res := screen(t, srv, "198.51.100.20", strings.Replace(raw, "Max-Forwards:", headers+"Max-Forwards:", 1))
		if got := res.Headers["X-Falcon-Reasons"]; res.Signals.Verstat != tc.want || got != tc.reasons {
			t.Errorf("From %s, asserted %q, party %q: %s, %s, want %s, %s", tc.from, tc.pai, tc.rpid, res.Signals.Verstat, got, tc.want, tc.reasons)
		}
	}
}

// The spam list holds full numbers, and a rule can hold either form. Both find a
// caller with ten digits when its signature or another header has the 1.
func TestListsFindACallerWithTenDigits(t *testing.T) {
	x5u, trust, leafKey := testSigner(t, "8181", "Gateway Eight LLC")
	signed := "Identity: " + testIdentity(x5u, leafKey, "A") + "\r\n"
	const full, asSent = "+1" + "4155550100", "+" + "4155550100"
	const asserted = "P-Asserted-Identity: <sip:" + full + "@ex>\r\n"
	const claimed = "Remote-Party-ID: <sip:" + full + "@ex>\r\n"
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	forged := "Identity: " + testIdentity(x5u, otherKey, "A") + "\r\n"
	for _, tc := range []struct{ deny, allow, spam, headers, want string }{
		{full, "", "", signed, "denylist_number"},
		{full, "", "", asserted, "missing_identity,denylist_number"},
		{asSent, "", "", signed, "denylist_number"},
		{full, asSent, "", signed, "denylist_number"},
		{asSent, full, "", signed, "denylist_number"},
		{"", full, "", signed, "allowlist_number"},
		{"", "", full, signed, "spam_feed_hit"},
		{"", "", full, asserted, "missing_identity,spam_feed_hit"},
		// The same ten digits with a plus are another number. Only a valid
		// signature proves that it is not the caller. Any caller can add a header.
		{"", "", asSent, signed, ""},
		{"", "", asSent, asserted, "missing_identity,spam_feed_hit"},
		{"", "", asSent, claimed, "missing_identity,spam_feed_hit"},
		{"", "", asSent, forged, "shaken_verify_failed,spam_feed_hit"},
		// Nothing says that these ten digits have a 1.
		{full, "", full, "", "missing_identity"},
	} {
		srv, _ := newTestServer(t)
		srv.Verifier = testVerifier(trust)
		srv.Feed, srv.Cfg.SpamFeed, srv.Cfg.CallerAPIKey = &feed.Spam{}, true, "key"
		srv.Feed.LoadNumbers([]string{tc.spam})
		for kind, value := range map[string]string{"deny": tc.deny, "allow": tc.allow} {
			if value != "" {
				if w := do(t, srv, http.MethodPost, "/v1/rules", map[string]string{"kind": kind, "subject": "number", "value": value}); w.Code != http.StatusCreated {
					t.Fatalf("%s %s: %d", kind, value, w.Code)
				}
			}
		}
		raw := strings.Replace(cleanInvite("4155550100", "Acme-SBC/1.0"), "Max-Forwards:", tc.headers+"Max-Forwards:", 1)
		if got := screen(t, srv, "198.51.100.20", raw).Headers["X-Falcon-Reasons"]; got != tc.want {
			header := map[string]string{signed: "signed", asserted: "asserted", claimed: "claimed", forged: "forged"}[tc.headers]
			t.Errorf("deny %q, allow %q, spam %q, header %q: %s, want %s", tc.deny, tc.allow, tc.spam, header, got, tc.want)
		}
	}

	// A valid signature for the asserted number says nothing about From.
	srv, _ := newTestServer(t)
	srv.Verifier = testVerifier(trust)
	srv.Feed, srv.Cfg.SpamFeed, srv.Cfg.CallerAPIKey = &feed.Spam{}, true, "key"
	srv.Feed.LoadNumbers([]string{"+" + "4155550199"})
	headers := signed + asserted + "Remote-Party-ID: <sip:+1" + "4155550199@ex>\r\n"
	raw := strings.Replace(cleanInvite("4155550199", "Acme-SBC/1.0"), "Max-Forwards:", headers+"Max-Forwards:", 1)
	if res := screen(t, srv, "198.51.100.20", raw); res.Signals.Verstat != shaken.VerstatPassed || !hasReason(res, "spam_feed_hit") {
		t.Errorf("listed caller with the signature of another number: %s, %+v", res.Signals.Verstat, res.Reasons)
	}
}

func TestScreenVerifiesPassportAndDeniesBySigner(t *testing.T) {
	x5u, trust, leafKey := testSigner(t, "8181", "Gateway Eight LLC")
	srv, db := newTestServer(t)
	srv.Trust = trust
	srv.Verifier = testVerifier(trust)

	identity := testIdentity(x5u, leafKey, "C")
	raw := strings.Replace(cleanInvite("+14155550100", "Acme-SBC/1.0"), "Max-Forwards: 70\r\n", "Max-Forwards: 70\r\nIdentity: "+identity+"\r\n", 1)
	res := screen(t, srv, "198.51.100.20", raw)
	if res.Signals.Verstat != shaken.VerstatPassed || res.Signals.SignerSPC != "8181" || res.Signals.SignerName != "Gateway Eight LLC" {
		t.Fatalf("verification signals: %+v", res.Signals)
	}
	if res.Headers["X-Falcon-Verstat"] != shaken.VerstatPassed || res.Headers["X-Falcon-Signer"] != "8181" {
		t.Fatalf("headers: %+v", res.Headers)
	}
	codes := map[string]bool{}
	for _, rs := range res.Reasons {
		codes[rs.Code] = true
	}
	if !codes["shaken_attest_c"] || codes["shaken_verify_failed"] {
		t.Fatalf("reasons: %+v", res.Reasons)
	}

	events := waitEvents(t, db, 1)
	if events[0].Verstat != shaken.VerstatPassed || events[0].SignerSPC != "8181" || len(events[0].Shaken) == 0 {
		t.Fatalf("stored event: %+v", events[0])
	}
	full := do(t, srv, http.MethodGet, "/v1/events/"+itoa(events[0].ID), nil)
	if !strings.Contains(full.Body.String(), `"signature_ok":true`) || !strings.Contains(full.Body.String(), "Identity:") {
		t.Fatalf("event detail lacks verification or raw sip: %s", full.Body.String())
	}

	w := do(t, srv, http.MethodGet, "/v1/parties?by=signer&range=1h", nil)
	var parties struct {
		Data []store.Party `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &parties)
	if len(parties.Data) != 1 || parties.Data[0].Name != "8181" || parties.Data[0].Label != "Gateway Eight LLC" || parties.Data[0].AttestC != 1 || parties.Data[0].Passed != 1 {
		t.Fatalf("signer parties: %+v", parties.Data)
	}

	if w := do(t, srv, http.MethodPost, "/v1/rules", map[string]string{"kind": "deny", "subject": "spc", "value": "8181", "note": "gateway under traceback"}); w.Code != http.StatusCreated {
		t.Fatalf("spc deny: %d %s", w.Code, w.Body.String())
	}
	denied := screen(t, srv, "198.51.100.20", raw)
	if denied.Action != score.ActionReject || denied.Headers["X-Falcon-Block"] != "denylist" {
		t.Fatalf("signer deny did not reject: %+v", denied)
	}

	w = do(t, srv, http.MethodGet, "/v1/status", nil)
	if !strings.Contains(w.Body.String(), `"roots":1`) || !strings.Contains(w.Body.String(), `"cached_chains":1`) {
		t.Fatalf("status: %s", w.Body.String())
	}
}

// A switch that signs after the screen reports the signing. The event names
// the signer from the certificate, missing_identity is not charged, and the
// claim never reaches telemetry.
func TestScreenRecordsSwitchSigning(t *testing.T) {
	x5u, trust, _ := testSigner(t, "8181", "Gateway Eight LLC")
	srv, db := newTestServer(t)
	srv.Trust = trust
	srv.Verifier = testVerifier(trust)

	w := do(t, srv, http.MethodPost, "/v1/screen", map[string]any{
		"switch": "class4", "direction": "outbound", "customer": "4242", "method": "INVITE",
		"request_uri": "sip:14155550100@switch.invalid", "source_ip": "203.0.113.9", "source_port": 5070,
		"headers": map[string]string{
			"From": "<sip:13125550188@203.0.113.9>;tag=cx", "To": "<sip:14155550100@switch.invalid>",
			"Call-ID": "cx-sign-1", "User-Agent": "Acme SBC/3.6",
		},
		"signing": map[string]string{"attest": "a", "origid": "00000000-0000-4000-8000-000000000001", "x5u": x5u},
	})
	if w.Code != http.StatusOK {
		t.Fatalf("screen %d %s", w.Code, w.Body.String())
	}
	var res score.Result
	_ = json.Unmarshal(w.Body.Bytes(), &res)
	for _, r := range res.Reasons {
		if r.Code == "missing_identity" {
			t.Fatalf("missing_identity charged on a call the switch signs: %+v", res.Reasons)
		}
	}
	if res.Signals.SignerSPC != "" || res.Headers["X-Falcon-Signer"] != "" {
		t.Fatalf("switch signing leaked into verification signals: %+v", res.Signals)
	}

	ev := waitEvents(t, db, 1)[0]
	if ev.Attest != "A" || ev.SignerSPC != "8181" || ev.SignerName != "Gateway Eight LLC" || ev.Verstat != "" {
		t.Fatalf("stored event: %+v", ev)
	}
	var sh shaken.Result
	if err := json.Unmarshal(ev.Shaken, &sh); err != nil || sh.Source != shaken.SourceSwitch || !sh.Chain || !sh.CertValid || sh.Signature || sh.OrigID == "" {
		t.Fatalf("stored signing: %s", ev.Shaken)
	}
	out := share.Redact(ev, []byte("k"))
	if out.Attest != "" || out.SignerSPC != "" || out.SignerName != "" || out.Shaken != nil {
		t.Fatalf("switch signing reached telemetry: %+v", out)
	}
}

func itoa(n int64) string {
	return big.NewInt(n).String()
}

func writeFile(path string, data []byte) error {
	return writeFileMode(path, data)
}

// A signed number in the display name or in a parameter proves nothing about
// the number that the call shows.
func TestSignedNumberInTheNameOfAnotherCaller(t *testing.T) {
	x5u, trust, leafKey := testSigner(t, "8181", "Gateway Eight LLC")
	srv, _ := newTestServer(t)
	srv.Verifier = testVerifier(trust)
	identity := testIdentity(x5u, leafKey, "A")

	const signed, other = "<sip:+14155550100@ex>", "<sip:+442079460018@ex>"
	for _, tc := range []struct{ from, pai, want string }{
		{`"` + other + `" ` + signed, "", shaken.VerstatPassed},
		{`"` + signed + `" ` + other, "", shaken.VerstatFailed},
		{`sip:+442079460018@ex;p="` + signed + `"`, "", shaken.VerstatFailed},
		{other, `"` + signed + `" ` + other, shaken.VerstatFailed},
		{"<sip:anonymous@ex>", `"` + signed + `" ` + other, shaken.VerstatFailed},
		{"<sip:anonymous@ex>", "sip:+442079460018@ex, " + signed, shaken.VerstatFailed},
		// Asterisk and sipgo write a name without quotes that ends in a
		// backslash like this. It must not turn the parameter into the caller.
		{`"Bob\" ` + other + `;p="` + signed + `"`, "", shaken.VerstatNone},
	} {
		headers := "Identity: " + identity + "\r\n"
		if tc.pai != "" {
			headers += "P-Asserted-Identity: " + tc.pai + "\r\n"
		}
		raw := strings.Replace(cleanInvite("CALLER", "Acme-SBC/1.0"), "<sip:CALLER@ex>", tc.from, 1)
		res := screen(t, srv, "198.51.100.20", strings.Replace(raw, "Max-Forwards:", headers+"Max-Forwards:", 1))
		if res.Signals.Verstat != tc.want || hasReason(res, "shaken_verify_failed") != (tc.want == shaken.VerstatFailed) {
			t.Errorf("From %s, asserted %s: %s, %s at %d", tc.from, tc.pai, res.Signals.Verstat, res.Action, res.RiskScore)
		}
	}
}
