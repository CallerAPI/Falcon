package httpapi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/callerapi/falcon/internal/feed"
)

// 203 555 0100 is in Connecticut, and in Egypt as +20. The live lookup can
// tell them apart only when it gets the plus that the switch sent, and no plus
// that Falcon added. Other lengths go as digits, so that it can still read
// +44 (0)20.
func TestLiveLookupAsksForTheNumberAsSent(t *testing.T) {
	asked := make(chan string, 9)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked <- r.URL.EscapedPath()
		_, _ = w.Write([]byte(`{"data":{}}`))
	}))
	defer api.Close()
	srv, _ := newTestServer(t)
	srv.Cfg.VoiceFirewall, srv.Cfg.CallerAPIKey = true, "key"
	srv.Live = &feed.Live{BaseURL: api.URL, APIKey: "key", HTTP: api.Client()}

	for from, want := range map[string]string{
		"sip:+2035550100@ex":         "%2B2035550100",
		"sip:+20 (355) 501-00@ex":    "%2B2035550100",
		"sip:002035550100@ex":        "%2B2035550100",
		"tel:+2035550100":            "%2B2035550100",
		"sip:2035550100@ex":          "2035550100",
		"sip:(203) 555-0100@ex":      "2035550100",
		"tel:2035550100":             "2035550100",
		"sip:12035550100@ex":         "12035550100",
		"sip:+1 (203) 555-0100@ex":   "12035550100",
		"sip:+44 (0)20 7946 0100@ex": "4402079460100",
		"sip:+1001@ex":               "1001",
	} {
		screen(t, srv, "198.51.100.20", strings.Replace(cleanInvite("x", "ua"), "sip:x@ex", from, 1))
		if n := len(asked); n != 1 {
			t.Fatalf("From <%s> sent %d lookups, want 1", from, n) // each one costs a credit
		}
		if got := <-asked; got != "/api/lookup/"+want {
			t.Errorf("From <%s> asked %q, want /api/lookup/%s", from, got, want)
		}
	}
}

// Ten digits get their 1 only from a valid signature. Any caller can write the
// other headers. The switch gets the name with the number that was asked for.
func TestCallerAPIIsAskedForTheSignedNumber(t *testing.T) {
	type call struct{ From, To string }
	lookups, verifies := make(chan string, 9), make(chan call, 9)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			lookups <- strings.TrimPrefix(r.URL.Path, "/api/lookup/")
			_, _ = w.Write([]byte(`{"data":{}}`))
			return
		}
		var verify call
		_ = json.NewDecoder(r.Body).Decode(&verify)
		verifies <- verify
		_, _ = w.Write([]byte(`{"data":{"verdict":"unverified","action":"allow","identity":{"name":"Example Bank"}}}`))
	}))
	defer api.Close()
	x5u, trust, leafKey := testSigner(t, "8181", "Gateway Eight LLC")
	srv, _ := newTestServer(t)
	srv.Verifier = testVerifier(trust)
	srv.Cfg.VoiceFirewall, srv.Cfg.BCID, srv.Cfg.CallerAPIKey = true, true, "key"
	srv.Live = &feed.Live{BaseURL: api.URL, APIKey: "key", HTTP: api.Client()}

	const ten, full, abroad = "4155550100", "+1" + "4155550100", "+" + "4155550100"
	const calledShort, calledFull = "5551212", "+1" + "5551212"
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	signed, forged := "Identity: "+testIdentity(x5u, leafKey, "A")+"\r\n", "Identity: "+testIdentity(x5u, otherKey, "A")+"\r\n"
	claimed := "P-Asserted-Identity: <sip:" + full + "@ex>\r\nRemote-Party-ID: <sip:" + full + "@ex>\r\n"
	for _, tc := range []struct{ name, headers, from, to, wantFrom, wantTo string }{
		{"signed", signed, ten, calledShort, full, calledFull},
		{"signed, full numbers", signed, full, calledFull, full, calledFull},
		{"signed, another caller", signed, "4155550199", calledShort, "4155550199", calledShort},
		{"signed, plus and ten digits", signed, abroad, calledShort, abroad, calledShort},
		{"forged", forged, ten, calledShort, ten, calledShort},
		{"claimed", claimed, ten, calledShort, ten, calledShort},
		{"not signed", "", ten, calledFull, ten, calledFull},
	} {
		raw := strings.Replace(cleanInvite(tc.from, "ua"), "Max-Forwards:", tc.headers+"Max-Forwards:", 1)
		res := screen(t, srv, "198.51.100.20", strings.ReplaceAll(raw, calledFull, tc.to))
		if len(lookups) != 1 || len(verifies) != 1 {
			t.Fatalf("%s: %d lookups and %d verifies, want one of each", tc.name, len(lookups), len(verifies))
		}
		lookup, verify := <-lookups, <-verifies
		if verify.From != tc.wantFrom || verify.To != tc.wantTo || strings.TrimPrefix(lookup, "+") != strings.TrimPrefix(tc.wantFrom, "+") {
			t.Errorf("%s: verify %+v, lookup %s, want %s to %s", tc.name, verify, lookup, tc.wantFrom, tc.wantTo)
		}
		if got := res.Headers["Remote-Party-ID"]; !strings.Contains(got, "<sip:"+tc.wantFrom+"@ex>") {
			t.Errorf("%s: Remote-Party-ID %s, want %s", tc.name, got, tc.wantFrom)
		}
	}
}
