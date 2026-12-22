package httpapi

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"io"
	"net/http"
	"strings"
	"testing"
)

// formulaInvite gives the test full control of the raw header values a SIP
// peer sends. User-Agent and Call-ID are stored verbatim in events and flow
// into operator CSV exports; the engine normalizes From/To to digits-only
// E.164 before storage, so they cannot carry formulas.
func formulaInvite(callID, ua string) string {
	return "INVITE sip:+15512124567@ex SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP 198.51.100.20;branch=z9hG4bK1\r\n" +
		"From: <sip:+12155500123@ex>;tag=1\r\n" +
		"To: <sip:+15512124567@ex>\r\n" +
		"Call-ID: " + callID + "\r\n" +
		"User-Agent: " + ua + "\r\n" +
		"Max-Forwards: 70\r\n" +
		"Content-Type: application/sdp\r\n" +
		"Content-Length: 0\r\n\r\n" +
		"v=0\r\no=- 1 1 IN IP4 198.51.100.20\r\nc=IN IP4 198.51.100.20\r\nm=audio 4000 RTP/AVP 0\r\n"
}

// csvRow returns the data row whose call_id column equals want, parsed with
// encoding/csv so quoting is handled exactly as a spreadsheet would.
func csvRow(t *testing.T, body string, callIDCol int, want string) []string {
	t.Helper()
	recs, err := csv.NewReader(bytes.NewReader([]byte(body))).ReadAll()
	if err != nil {
		t.Fatalf("csv parse: %v", err)
	}
	for _, rec := range recs[1:] { // skip header
		if len(rec) > callIDCol && rec[callIDCol] == want {
			return rec
		}
	}
	t.Fatalf("no row with call_id %q in:\n%s", want, body)
	return nil
}

// A SIP peer controls the raw User-Agent and Call-ID header values that land
// in operator CSV exports (falcon-events.csv and the traceback zip's
// events.csv). A cell that starts with =, +, -, @ (or a tab, CR, LF) is parsed as
// a formula by Excel and LibreOffice, so the exports must neutralize those
// cells while leaving the engine's +E.164 numbers and ordinary values
// byte-identical.
func TestEventsCSVFormulaGuard(t *testing.T) {
	srv, db := newTestServer(t)

	screen(t, srv, "192.0.2.99", formulaInvite("=2+3", "=HYPERLINK(\"http://evil.example\")"))
	screen(t, srv, "192.0.2.98", formulaInvite("legit-call-id", "Acme-SBC/1.0"))
	waitEvents(t, db, 2)

	w := do(t, srv, http.MethodGet, "/v1/events.csv?range=1h", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("events.csv: %d %s", w.Code, w.Body.String())
	}
	// events.csv columns: received_at action risk_score from to source_ip
	// provider attest verstat signer_spc signer_name user_agent call_id
	// switch latency_ms reasons
	bad := csvRow(t, w.Body.String(), 12, "'=2+3")
	if got := bad[11]; got != "'=HYPERLINK(\"http://evil.example\")" {
		t.Fatalf("user_agent formula not neutralized: %q", got)
	}
	if got := bad[3]; got != "+12155500123" {
		t.Fatalf("from E.164 mangled: %q", got)
	}
	if got := bad[4]; got != "+15512124567" {
		t.Fatalf("to E.164 mangled: %q", got)
	}
	good := csvRow(t, w.Body.String(), 12, "legit-call-id")
	if got := good[11]; got != "Acme-SBC/1.0" {
		t.Fatalf("ordinary user_agent mangled: %q", got)
	}
	if strings.Contains(w.Body.String(), ",=2+3,") {
		t.Fatalf("events.csv leaks an unguarded formula cell:\n%s", w.Body.String())
	}
}

func TestTracebackCSVFormulaGuard(t *testing.T) {
	srv, db := newTestServer(t)

	screen(t, srv, "192.0.2.99", formulaInvite("=2+5+cmd", "=cmd|' /C calc'!A1"))
	waitEvents(t, db, 1)

	w := do(t, srv, http.MethodGet, "/v1/traceback.zip?ip=192.0.2.99", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("traceback.zip: %d %s", w.Code, w.Body.String())
	}
	zr, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	var csvBody string
	for _, f := range zr.File {
		if f.Name == "events.csv" {
			rc, _ := f.Open()
			b, _ := io.ReadAll(rc)
			rc.Close()
			csvBody = string(b)
		}
	}
	if csvBody == "" {
		t.Fatal("traceback.zip has no events.csv member")
	}
	// traceback events.csv columns: event_id received_at_utc action
	// risk_score calling_number called_number source_ip source_provider
	// attestation verstat signer_spc signer_name fingerprint user_agent
	// call_id switch reasons x5u
	row := csvRow(t, csvBody, 14, "'=2+5+cmd")
	if got := row[13]; got != "'=cmd|' /C calc'!A1" {
		t.Fatalf("user_agent formula not neutralized: %q", got)
	}
	if got := row[4]; got != "+12155500123" {
		t.Fatalf("calling_number E.164 mangled: %q", got)
	}
	if got := row[5]; got != "+15512124567" {
		t.Fatalf("called_number E.164 mangled: %q", got)
	}
	if strings.Contains(csvBody, ",=cmd|") || strings.Contains(csvBody, ",=2+5+cmd,") {
		t.Fatalf("traceback events.csv leaks an unguarded formula cell:\n%s", csvBody)
	}
}
