package httpapi

import (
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
	var asked string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = r.URL.EscapedPath()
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
		asked = ""
		screen(t, srv, "198.51.100.20", strings.Replace(cleanInvite("x", "ua"), "sip:x@ex", from, 1))
		if asked != "/api/lookup/"+want {
			t.Errorf("From <%s> asked %q, want /api/lookup/%s", from, asked, want)
		}
	}
}
