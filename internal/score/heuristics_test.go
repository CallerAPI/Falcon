package score

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/callerapi/falcon/internal/sipmsg"
	"github.com/callerapi/falcon/internal/velocity"
)

func testEngine() *Engine {
	e := NewEngine(Thresholds{Flag: 40, Challenge: 60, Reject: 80}, Limits{Window: time.Minute, IP: 3, From: 3, Scan: 3})
	e.Now = func() time.Time { return time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC) }
	return e
}

func TestCleanInviteIsAllow(t *testing.T) {
	eng := testEngine()
	raw := invite("+14155550100", "+15551212", "Asterisk PBX 20", passport("A", "14155550100", eng.Now().Add(-10*time.Second).Unix()), "70")
	m, err := sipmsg.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	res := eng.Score(sipmsg.SnapshotFrom(m, "203.0.113.9"), Enrichment{})
	if res.Action != ActionAllow {
		t.Fatalf("action %s score %d reasons %+v", res.Action, res.RiskScore, res.Reasons)
	}
}

func TestScannerReject(t *testing.T) {
	raw := invite("+14155550100", "+15551212", "friendly-scanner", "", "70")
	m, _ := sipmsg.Parse(raw)
	res := testEngine().Score(sipmsg.SnapshotFrom(m, "198.51.100.20"), Enrichment{})
	if res.Action != ActionReject {
		t.Fatalf("want reject, got %s score %d", res.Action, res.RiskScore)
	}
	if !hasCode(res, "scanner_user_agent") {
		t.Fatalf("missing scanner reason: %+v", res.Reasons)
	}
	if res.SwitchHints.AsteriskHangupCause != 21 {
		t.Fatalf("hangup cause %d", res.SwitchHints.AsteriskHangupCause)
	}
}

func TestFromPAIMismatch(t *testing.T) {
	raw := "INVITE sip:+15551212@ex SIP/2.0\n" +
		"From: <sip:+14155550100@ex>;tag=1\n" +
		"To: <sip:+15551212@ex>\n" +
		"P-Asserted-Identity: <sip:+19998887777@ex>\n" +
		"Call-ID: x\nUser-Agent: FreeSWITCH\nMax-Forwards: 70\n\n"
	m, _ := sipmsg.Parse(raw)
	res := testEngine().Score(sipmsg.SnapshotFrom(m, "203.0.113.2"), Enrichment{})
	if !hasCode(res, "from_pai_mismatch") {
		t.Fatalf("expected mismatch: %+v", res.Reasons)
	}
}

func TestShakenOrigMismatch(t *testing.T) {
	eng := testEngine()
	raw := invite("+14155550100", "+15551212", "Kamailio", passport("A", "19998887777", eng.Now().Unix()), "70")
	m, _ := sipmsg.Parse(raw)
	res := eng.Score(sipmsg.SnapshotFrom(m, "203.0.113.3"), Enrichment{})
	if !hasCode(res, "shaken_orig_mismatch") {
		t.Fatalf("expected orig mismatch: %+v", res.Reasons)
	}
}

func TestPremiumRate(t *testing.T) {
	raw := invite("+14155550100", "+19005551212", "Asterisk", "", "70")
	m, _ := sipmsg.Parse(raw)
	res := testEngine().Score(sipmsg.SnapshotFrom(m, "203.0.113.4"), Enrichment{})
	if !hasCode(res, "premium_rate_dest") {
		t.Fatalf("expected premium: %+v", res.Reasons)
	}
}

func TestVelocityFlood(t *testing.T) {
	eng := testEngine()
	eng.Vel = velocity.New(time.Minute)
	raw := invite("+14155550100", "+15550001", "Asterisk", "", "70")
	m, _ := sipmsg.Parse(raw)
	snap := sipmsg.SnapshotFrom(m, "198.51.100.77")
	var last Result
	for i := 0; i < 5; i++ {
		last = eng.Score(snap, Enrichment{})
	}
	if !hasCode(last, "source_invite_flood") {
		t.Fatalf("expected flood: %+v", last.Reasons)
	}
}

func TestFeedAndFirewallUpsell(t *testing.T) {
	raw := invite("+14155550100", "+15551212", "Asterisk", "", "70")
	m, _ := sipmsg.Parse(raw)
	res := testEngine().Score(sipmsg.SnapshotFrom(m, "203.0.113.8"), Enrichment{
		FeedURL:     "https://callerapi.com",
		FirewallURL: "https://callerapi.com/sip-firewall",
	})
	if res.Upsell.SpamFeed.Connected || res.Upsell.VoiceFirewall.Connected {
		t.Fatal("addons should be disconnected")
	}
	if res.Upsell.SpamFeed.URL == "" || res.Upsell.VoiceFirewall.URL == "" {
		t.Fatal("expected upsell urls")
	}

	res = testEngine().Score(sipmsg.SnapshotFrom(m, "203.0.113.8"), Enrichment{FeedEnabled: true, FeedHit: true})
	if !hasCode(res, "spam_feed_hit") {
		t.Fatalf("expected feed hit: %+v", res.Reasons)
	}
	if res.Action != ActionReject || res.RiskScore != 100 || res.SIPStatus != 603 {
		t.Fatalf("spam feed hit must hard-reject, got action=%s score=%d sip=%d", res.Action, res.RiskScore, res.SIPStatus)
	}
	if res.Headers["X-Falcon-Block"] != "spam_feed" {
		t.Fatalf("expected X-Falcon-Block=spam_feed, got %v", res.Headers)
	}
}

func TestBCIDSpoofedRejectsAndVerifiedSetsHeaders(t *testing.T) {
	raw := invite("+18883578668", "+14155550123", "Asterisk", "", "70")
	m, _ := sipmsg.Parse(raw)
	snap := sipmsg.SnapshotFrom(m, "203.0.113.8")

	spoofed := testEngine().Score(snap, Enrichment{BCID: &BCID{Verdict: "spoofed", Action: "drop"}})
	if spoofed.Action != ActionReject || spoofed.Headers["X-Falcon-Block"] != "bcid" {
		t.Fatalf("spoofed: action=%s block=%q", spoofed.Action, spoofed.Headers["X-Falcon-Block"])
	}

	verified := testEngine().Score(snap, Enrichment{BCID: &BCID{
		Number: snap.FromUser, Verdict: "verified", Action: "allow", Name: "✓ Springfield Bank", Verified: true,
		LogoURL: "https://api.callerapi.com/api/bcid/v1/logos/bab28c367e87d8cf",
	}})
	if verified.Action == ActionReject {
		t.Fatal("a verified call was rejected")
	}
	if verified.BCID != "verified" || verified.Headers["X-Falcon-BCID-Name"] == "" {
		t.Fatalf("verified headers = %#v", verified.Headers)
	}
	if verified.Headers["Remote-Party-ID"] == "" || verified.Headers["Call-Info"] == "" {
		t.Fatalf("display headers missing: %#v", verified.Headers)
	}
}

func TestAnonymousWithoutPAI(t *testing.T) {
	raw := "INVITE sip:+15551212@ex SIP/2.0\n" +
		"From: \"Anonymous\" <sip:anonymous@anonymous.invalid>;tag=1\n" +
		"To: <sip:+15551212@ex>\nCall-ID: x\nUser-Agent: X\nMax-Forwards: 70\n\n"
	m, _ := sipmsg.Parse(raw)
	res := testEngine().Score(sipmsg.SnapshotFrom(m, "203.0.113.1"), Enrichment{})
	if !hasCode(res, "anonymous_from_no_pai") {
		t.Fatalf("expected anonymous: %+v", res.Reasons)
	}
}

// A call with privacy hides From and carries the number in P-Asserted-Identity,
// often in Remote-Party-ID too. That is no mismatch. A number in From is.
func TestHiddenCallerIDIsNoMismatch(t *testing.T) {
	const number, other = "+14155550100", "+14155550101"
	for _, tc := range []struct{ from, pai, rpid, want string }{
		{"anonymous", number, number, "missing_identity"},
		{"restricted", number, number, "missing_identity"},
		{"anonymous", number, "", "missing_identity"},
		// Cisco IOS and Asterisk can send Remote-Party-ID alone.
		{"anonymous", "", number, "missing_identity"},
		{"", "", number, "missing_identity"},
		{"anonymous", "anonymous", number, "missing_identity"},
		{"anonymous", "", "", "anonymous_from_no_pai,missing_identity"},
		{"anonymous", "anonymous", "", "anonymous_from_no_pai,missing_identity"},
		{"anonymous", "", "unknown", "anonymous_from_no_pai,missing_identity"},
		// A hidden word in the other headers contradicts no number either.
		{number, "anonymous", "", "missing_identity"},
		{number, "", "restricted", "missing_identity"},
		// One number in both headers counts once. Two numbers count twice.
		{other, number, number, "from_pai_mismatch,privacy_id_spoof,missing_identity"},
		{"trunk7", number, number, "from_pai_mismatch,privacy_id_spoof,missing_identity"},
		{"trunk7", number, other, "from_pai_mismatch,from_rpid_mismatch,privacy_id_spoof,missing_identity"},
		{other, "anonymous", number, "from_rpid_mismatch,missing_identity"},
	} {
		res := testEngine().Score(sipmsg.Snapshot{
			Method: "INVITE", FromRaw: "x", FromUser: tc.from, PAIUser: tc.pai, RPIDUser: tc.rpid,
			Privacy: "id", CallID: "x", UserAgent: "X", MaxForwards: 70, HasSDP: true,
		}, Enrichment{})
		if got := res.Headers["X-Falcon-Reasons"]; got != tc.want {
			t.Errorf("From %q, asserted %q, party %q: reasons %s, want %s", tc.from, tc.pai, tc.rpid, got, tc.want)
		}
	}
}

// From shows the name that P-Asserted-Identity has in front of the number.
func TestPartyIDWithTheNumberOfAnAssertedName(t *testing.T) {
	const number = "+1415" + "5550100"
	res := testEngine().Score(sipmsg.Snapshot{FromUser: "alice", PAIUser: number, RPIDUser: number, FromIsPAIName: true}, Enrichment{})
	if hasCode(res, "from_pai_mismatch") || hasCode(res, "from_rpid_mismatch") {
		t.Errorf("reasons %+v", res.Reasons)
	}
}

// A signature that names no number still does not match the one in From.
func TestSignedWordIsAMismatch(t *testing.T) {
	const number = "+1415" + "5550100"
	res := testEngine().Score(sipmsg.Snapshot{FromUser: number, Identity: sipmsg.Identity{Raw: "x", ValidJWT: true, OrigTN: "anonymous"}}, Enrichment{})
	if !hasCode(res, "shaken_orig_mismatch") {
		t.Errorf("reasons %+v", res.Reasons)
	}
}

func TestNotOwnedReasonNamesTheCheckedNumber(t *testing.T) {
	const number, other = "+14155550100", "+14155550101"
	en := Enrichment{Direction: "outbound", Customer: &CustomerCtx{ID: "acme", Known: true, HasDIDs: true}}
	for _, tc := range []struct{ from, pai, rpid, want string }{
		{"anonymous", number, other, "hidden caller ID " + number},
		{"anonymous", "", number, "hidden caller ID " + number},
		{"anonymous", "anonymous", "", "anonymous"},
		{"", "", "", "no caller ID"},
		{other, number, number, other},
	} {
		res := testEngine().Score(sipmsg.Snapshot{FromUser: tc.from, PAIUser: tc.pai, RPIDUser: tc.rpid}, en)
		got := res.Reasons[len(res.Reasons)-1].Detail
		if got != "Customer acme presented "+tc.want+", which is not in its number list" {
			t.Errorf("From %q, asserted %q, party %q: %s", tc.from, tc.pai, tc.rpid, got)
		}
	}
}

func hasCode(res Result, code string) bool {
	for _, r := range res.Reasons {
		if r.Code == code {
			return true
		}
	}
	return false
}

func invite(from, to, ua, identity, mf string) string {
	var b strings.Builder
	b.WriteString("INVITE sip:" + to + "@ex SIP/2.0\n")
	b.WriteString("Via: SIP/2.0/UDP 203.0.113.9;branch=z9hG4bK1\n")
	b.WriteString("From: <sip:" + from + "@ex>;tag=1\n")
	b.WriteString("To: <sip:" + to + "@ex>\n")
	b.WriteString("Call-ID: test-call\n")
	b.WriteString("CSeq: 1 INVITE\n")
	b.WriteString("Contact: <sip:" + from + "@203.0.113.9:5060>\n")
	b.WriteString("User-Agent: " + ua + "\n")
	b.WriteString("Max-Forwards: " + mf + "\n")
	b.WriteString("Content-Type: application/sdp\n")
	if identity != "" {
		b.WriteString("Identity: " + identity + "\n")
	}
	b.WriteString("\nv=0\no=- 0 0 IN IP4 203.0.113.9\ns=-\nc=IN IP4 203.0.113.9\nt=0 0\nm=audio 10000 RTP/AVP 0\n")
	return b.String()
}

func passport(attest, orig string, iat int64) string {
	payload, _ := json.Marshal(map[string]any{
		"attest": attest,
		"origid": "11111111-1111-1111-1111-111111111111",
		"iat":    iat,
		"orig":   map[string]any{"tn": orig},
		"dest":   map[string]any{"tn": []string{"15551212"}},
	})
	return "eyJhbGciOiJFUzI1NiJ9." + base64.RawURLEncoding.EncodeToString(payload) + ".c2ln"
}

func TestHiddenWords(t *testing.T) {
	for _, word := range []string{"", "anonymous", "ANONYMOUS", "unavailable", "restricted", "unknown", "anonymous.invalid"} {
		if !IsAnonymous(word) {
			t.Errorf("%q is a caller", word)
		}
	}
	for _, user := range []string{"+13125550188", "alice"} {
		if IsAnonymous(user) {
			t.Errorf("%q is hidden", user)
		}
	}
}
