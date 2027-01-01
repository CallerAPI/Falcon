package share

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/callerapi/falcon/internal/score"
	"github.com/callerapi/falcon/internal/store"
)

const invite = "INVITE sip:+14155550123@carrier.example;user=phone SIP/2.0\r\n" +
	"Via: SIP/2.0/UDP 203.0.113.9:5060;branch=z9hG4bK776\r\n" +
	"From: \"Kestrel\" <sip:+13125550188@203.0.113.9>;tag=a1\r\n" +
	"To: \"Jane Subscriber\" <sip:+14155550123@carrier.example>;tag=b2\r\n" +
	"t: <sip:14155550123@carrier.example>\r\n" +
	"P-Called-Party-ID: <sip:4155550123@carrier.example>\r\n" +
	"Diversion: <sip:+14155550999@carrier.example>;reason=unconditional\r\n" +
	"History-Info: <sip:+14155550999@carrier.example>;index=1\r\n" +
	"Identity: eyJhbGciOiJFUzI1NiJ9.eyJkZXN0Ijp7InRuIjpbIjE0MTU1NTUwMTIzIl19fQ.sig;info=<https://cert.example/k.pem>;alg=ES256;ppt=shaken\r\n" +
	"X-Route-Hint: dn=14155550123;trunk=7\r\n" +
	"Contact: <sip:+13125550188@203.0.113.9:5060>\r\n" +
	"Call-ID: 1758360000-4155550123@203.0.113.9\r\n" +
	"User-Agent: sipcli/1.8\r\n" +
	"Content-Type: application/sdp\r\n" +
	"Content-Length: 142\r\n" +
	"\r\n" +
	"v=0\r\no=- 1 1 IN IP4 203.0.113.9\r\nc=IN IP4 203.0.113.9\r\n" +
	"a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9Cnp\r\n"

func event() store.Event {
	shaken, _ := json.Marshal(map[string]any{
		"present": true, "verstat": "TN-Validation-Passed", "attest": "A",
		"orig_tn": "13125550188", "dest_tn": []string{"14155550123"},
		"signature_ok": true, "chain_trusted": true, "dest_matches_to": true,
	})
	return store.Event{
		ReceivedAt: time.Date(2026, 9, 20, 10, 0, 0, 0, time.UTC),
		Action:     score.ActionReject,
		RiskScore:  91,
		SourceIP:   "203.0.113.9",
		From:       "+13125550188",
		To:         "+14155550123",
		CallID:     "1758360000-4155550123@203.0.113.9",
		UserAgent:  "sipcli/1.8",
		Attest:     "A",
		Verstat:    "TN-Validation-Passed",
		SignerSPC:  "8080",
		Reasons:    []score.Reason{{Code: "list_deny", Weight: 100, Detail: "deny rule matched number +14155550123"}},
		Shaken:     shaken,
		RawSIP:     invite,
		Switch:     "sbc-1",
	}
}

func TestRedactDropsSwitchSigning(t *testing.T) {
	ev := event()
	ev.Verstat = ""
	ev.Shaken, _ = json.Marshal(map[string]any{"present": false, "source": "switch", "attest": "A", "x5u": "https://cert.example/k.pem"})
	out := Redact(ev, []byte("k"))
	if out.Attest != "" || out.SignerSPC != "" || out.SignerName != "" || out.Shaken != nil {
		t.Fatalf("switch signing shared: %+v", out)
	}
}

func TestRedactHidesCalledPartyEverywhere(t *testing.T) {
	out := Redact(event(), []byte("k"))
	body, _ := json.Marshal(out)
	s := string(body)
	for _, leak := range []string{"4155550123", "5550123", "Jane Subscriber", "a=crypto", "eyJhbGciOiJFUzI1NiJ9", "4155550999"} {
		if strings.Contains(s, leak) {
			t.Fatalf("shared payload leaks %q:\n%s", leak, s)
		}
	}
	if out.To != Redacted {
		t.Fatalf("to = %q", out.To)
	}
	if out.From != "+13125550188" {
		t.Fatalf("from changed: %q", out.From)
	}
	for _, keep := range []string{"+13125550188", "203.0.113.9", "sipcli/1.8", "carrier.example", "sip:REDACTED@carrier.example", "Identity: REDACTED", "tag=b2", "Content-Length: 0"} {
		if !strings.Contains(out.RawSIP, keep) {
			t.Fatalf("raw SIP lost %q:\n%s", keep, out.RawSIP)
		}
	}
	if !strings.HasPrefix(out.RawSIP, "INVITE sip:REDACTED@carrier.example;user=phone SIP/2.0") {
		t.Fatalf("request uri not redacted: %q", strings.SplitN(out.RawSIP, "\r\n", 2)[0])
	}
	if strings.Contains(out.RawSIP, "v=0") {
		t.Fatal("SDP body was shared")
	}
	if out.Reasons[0].Detail != "deny rule matched number REDACTED" {
		t.Fatalf("reason detail = %q", out.Reasons[0].Detail)
	}
	if out.Shaken == nil || out.Shaken.Verstat != "TN-Validation-Passed" || !out.Shaken.DestMatch {
		t.Fatalf("shaken summary lost: %+v", out.Shaken)
	}
}

// An event that could not be sent waits, and a live call is judged while it is
// up. So the voice check can write into an event before it goes out.
func TestRedactKeepsWhatWasSaidHere(t *testing.T) {
	ev := event()
	ev.Reasons = []score.Reason{
		{Code: "voice_scam", Category: "voice", Detail: "Lotteries, Prizes & Sweepstakes at 92%. The caller asks Jane for the card on file. Signals: gift cards"},
		{Code: "invite_no_sdp", Detail: "No SDP. It is a probe"},
	}
	got := Redact(ev, []byte("k")).Reasons
	if len(got) != 2 || got[0].Detail != "Lotteries, Prizes & Sweepstakes at 92%" || got[1].Detail != "No SDP. It is a probe" {
		t.Errorf("%+v", got)
	}
}

func TestRedactHMACIsPerKeyAndStable(t *testing.T) {
	a := Redact(event(), []byte("one"))
	b := Redact(event(), []byte("one"))
	c := Redact(event(), []byte("two"))
	if a.ToHMAC == "" || len(a.ToHMAC) != 16 {
		t.Fatalf("to_hmac = %q", a.ToHMAC)
	}
	if a.ToHMAC != b.ToHMAC {
		t.Fatal("same key, different hash")
	}
	if a.ToHMAC == c.ToHMAC {
		t.Fatal("different key, same hash")
	}
	if Redact(event(), nil).ToHMAC != "" {
		t.Fatal("no key must mean no hash")
	}
}

// CallerAPI drops a resent event by install and event id.
func TestRedactKeepsTheEventID(t *testing.T) {
	ev := event()
	ev.ID = 4242
	if got := Redact(ev, []byte("k")).EventID; got != 4242 {
		t.Fatalf("event_id = %d, want 4242", got)
	}
}

func TestRedactHidesFromWhenItEqualsTo(t *testing.T) {
	ev := event()
	ev.From = "+14155550123"
	out := Redact(ev, []byte("k"))
	if out.From != Redacted || !out.FromEqualsTo {
		t.Fatalf("from = %q equals = %v", out.From, out.FromEqualsTo)
	}
}

func TestRedactHidesFromWhenItContainsCalledDigits(t *testing.T) {
	ev := event()
	ev.To = "0000000"
	ev.From = "1111000000000000000000"
	ev.CallID = "000"
	ev.UserAgent = ev.To
	ev.Switch = ev.To
	ev.RawSIP = "000\r\n\r\n"
	ev.Reasons = []score.Reason{{Code: "x", Detail: "000"}}
	out := Redact(ev, []byte("k"))
	fields := []string{out.To, out.From, out.CallID, out.UserAgent, out.Switch, out.RawSIP}
	for _, r := range out.Reasons {
		fields = append(fields, r.Detail)
	}
	if strings.Contains(strings.Join(fields, "\n"), "0000000") {
		t.Fatalf("called digits leaked: %q", fields)
	}
	if out.From == ev.From {
		t.Fatalf("from still contains called zeros: %q", out.From)
	}
}

func TestRedactNonNumericSubscriber(t *testing.T) {
	ev := event()
	ev.To = "alice.ops"
	ev.RawSIP = "INVITE sip:alice.ops@pbx.example SIP/2.0\r\nTo: <sip:Alice.Ops@pbx.example>;tag=alice.ops-1\r\nX-Note: for alice.ops\r\n\r\n"
	out := Redact(ev, nil)
	if strings.Contains(strings.ToLower(out.RawSIP), "alice") {
		t.Fatalf("subscriber user leaked:\n%s", out.RawSIP)
	}
}

// One header can hold several values, and Referred-By has a compact name.
// The number and the display name of every value go.
func TestRedactHidesEveryForwardedNumber(t *testing.T) {
	const a, b = "<sip:4155550999@c.example>", "<sip:4155550777@c.example>"
	const hidden = "<sip:REDACTED@c.example>"
	for _, c := range []struct{ in, want string }{
		{"Diversion: " + a + ";reason=unconditional, " + b + ";reason=no-answer",
			"Diversion: " + hidden + ";reason=unconditional, " + hidden + ";reason=no-answer"},
		{"History-Info: " + a + ";index=1, " + b + ";index=1.1",
			"History-Info: " + hidden + ";index=1, " + hidden + ";index=1.1"},
		{"Diversion: <tel:4155550999>;reason=unconditional, <tel:4155550777>;reason=no-answer",
			"Diversion: <tel:REDACTED>;reason=unconditional, <tel:REDACTED>;reason=no-answer"},
		{"b: " + a, "b: " + hidden},
		// Remote-Party-ID names the caller, unless it says party=called.
		{`Remote-Party-ID: "Doe, Jane" ` + a + ";screen=yes;Party=Called", "Remote-Party-ID: " + hidden + ";screen=yes;Party=Called"},
		{"Remote-Party-ID: " + a + `;party=calling, "Jane" ` + b + ";party=called",
			"Remote-Party-ID: " + hidden + ";party=calling, " + hidden + ";party=called"},
		{`Remote-Party-ID: "Jane" ` + a + `;party="called"`, "Remote-Party-ID: " + hidden + `;party="REDACTED"`},
		{`Remote-Party-ID: "Jane" ` + a + ";party = called", "Remote-Party-ID: " + hidden + ";party"},
		{`Remote-Party-ID: "Bob" ` + a + ";party=calling", `Remote-Party-ID: "Bob" ` + a + ";party=calling"},
		// A comma inside quotes or <> does not split a value.
		{`Diversion: "Doe, \"JJ, Jane" ` + a + `;reason=away, "Roe, Rick" ` + b,
			"Diversion: " + hidden + ";reason=away, " + hidden},
		{"Diversion: <sip:4155550999,1@c.example>;reason=away, Rick Roe " + b,
			"Diversion: " + hidden + ";reason=away, " + hidden},
		{`Diversion: "Jane <jane@c.example>" ` + a + ", " + b, "Diversion: " + hidden + ", " + hidden},
		{"Diversion: <tel:4155550999>, " + b, "Diversion: <tel:REDACTED>, " + hidden},
		{"History-Info: <sip:c.example>;index=1, " + b, "History-Info: <sip:c.example>;index=1, " + hidden},
		{"Diversion: 4155550999;reason=away, 4155550777;reason=away",
			"Diversion: REDACTED;reason=away, REDACTED;reason=away"},
		// A number with no host, or with no scheme.
		{"Diversion: <sip:4155550999>;reason=away, " + b, "Diversion: <sip:REDACTED>;reason=away, " + hidden},
		{"Diversion: <4155550999>;reason=away, " + b, "Diversion: <REDACTED>;reason=away, " + hidden},
		// Scheme words and commas in a quoted name are part of the name.
		{`To: "Grand Hotel: Paris, Tel:5551234" ` + a + ";tag=b2", "To: " + hidden + ";tag=b2"},
		{`Diversion: "Jane Subscriber 4155550999 tel:1, Hotel:5" ` + a + ";reason=unconditional",
			"Diversion: " + hidden + ";reason=unconditional"},
		{`Diversion: "Front Desk Tel:5551234" ` + a + `;reason=away, "Roe, Rick" ` + b,
			"Diversion: " + hidden + ";reason=away, " + hidden},
		{"Diversion: " + a + `;x="sip:1", sip:4155550777@c.example, "Subscriber, Jane" ` + a,
			"Diversion: " + hidden + `;x="REDACTED", sip:REDACTED@c.example, ` + hidden},
		// The quotes do not pair, so only the URIs stay.
		{`History-Info: " <sip:a@evil.example>;index=1, "4155550999, Jane" ` + a + ";index=1.1",
			"History-Info: <sip:REDACTED@evil.example>, " + hidden},
		{`Diversion: <sip:a@evil.example>;x=", "Subscriber, Jane" ` + a + ";reason=unconditional",
			"Diversion: <sip:REDACTED@evil.example>, " + hidden},
		{`Diversion: <sip:c.example", "Jane > Doe" ` + a, "Diversion: " + hidden},
		{`Diversion: "Jane`, "Diversion: REDACTED"},
		// Two stray quotes do pair, so a quoted parameter can hold a name.
		{`Diversion: <sip:a@evil.example>;x=", Jane Subscriber ` + a + `;y=", ` + b,
			`Diversion: <sip:REDACTED@evil.example>;x="REDACTED", ` + hidden},
		// With no <> the value starts with its scheme or goes whole.
		{"Diversion: 4155550999SIP:SIP:4155550777.a,<tel:><", "Diversion: REDACTED, <tel:REDACTED>"},
		{"Diversion: Jane sip:4155550999@c.example;reason=away", "Diversion: REDACTED"},
		{"Diversion: sip:c.example:5060;reason=away, tel:4155550999;reason=away",
			"Diversion: sip:c.example:5060;reason=away, tel:REDACTED;reason=away"},
		// With no user, only a clean host stays.
		{"Diversion: <sip:alice>;reason=away, sip:[2001:db8::1]:5060", "Diversion: <sip:REDACTED>;reason=away, sip:[2001:db8::1]:5060"},
		{"History-Info: <sip:c.example?Reason=SIP%3Bcause%3D302&4155550999>;index=1", "History-Info: <sip:REDACTED>;index=1"},
		{`Diversion: sip:jane.doe;ext=4155550999"@c.example;x="`, "Diversion: sip:REDACTED"},
		{"Diversion: <sip:4155550999:5060>", "Diversion: <sip:REDACTED>"},
		{"Diversion: sip:c.example , " + b, "Diversion: sip:c.example, " + hidden},
		// The URI is the first <> outside quotes.
		{`To: "Jane Subscriber" ` + a + `;tag=b2;x="<foo>";y=1`, "To: " + hidden + `;tag=b2;x="REDACTED";y=1`},
		{"Diversion: " + a + " <sip:jane@d.example>", "Diversion: " + hidden},
		{"History-Info: <sip:4155550999@c.example;user=phone?Reason=SIP%3Bcause%3D302&Privacy=history>;index=1",
			"History-Info: <sip:REDACTED@c.example;user=phone?Reason=REDACTED&Privacy=history>;index=1"},
		// Only parameters stay after the URI, and after the host inside it.
		{"Diversion: " + a + ";reason=away Jane Subscriber", "Diversion: " + hidden + ";reason=away"},
		{"Diversion: sip:4155550999@c.example;reason=away Jane Subscriber", "Diversion: sip:REDACTED@c.example;reason=away"},
		{"Diversion: <sip:4155550999@c.example Jane Subscriber>;reason=away", "Diversion: " + hidden + ";reason=away"},
		// The user ends at the last @.
		{"Diversion: <sip:4155550999@4155550777@c.example>;reason=away", "Diversion: " + hidden + ";reason=away"},
		// A parameter can hold a number, or escaped text with a name or a URI in it.
		{"History-Info: <sip:vm@c.example;target=sip%3A4155550999%40c.example;cause=486>;index=1.1.1.1",
			"History-Info: <sip:REDACTED@c.example;target=REDACTED;cause=486>;index=1.1.1.1"},
		{"History-Info: <sip:vm@c.example;target=sip%3Ajane.subscriber%40c.example>;x=%22Jane%22",
			"History-Info: <sip:REDACTED@c.example;target=REDACTED>;x=REDACTED"},
		{"Diversion: <tel:863-1234;phone-context=+1-914-555>;reason=away, <tel:102;phone-context=c.example;ext=22>",
			"Diversion: <tel:REDACTED;phone-context=REDACTED>;reason=away, <tel:REDACTED;phone-context=c.example;ext=22>"},
		{"Diversion: " + a + ";x=4155550777;counter=1, 4155550999;4155550777",
			"Diversion: " + hidden + ";x=REDACTED;counter=1, REDACTED;REDACTED"},
		{"Diversion: " + a + ";x=%Jane;y=Jane%;z=Jane, <tel:102;phone-context=+1.914.555>",
			"Diversion: " + hidden + ";x=REDACTED;y=REDACTED;z=Jane, <tel:REDACTED;phone-context=REDACTED>"},
		{"Diversion: " + a + ";x=123456;y=123-456;z=1234567", "Diversion: " + hidden + ";x=123456;y=123-456;z=REDACTED"},
		{"Diversion: <sips:4155550999@c.example> ; reason=away ; counter=1, SIP:4155550777@c.example, <TEL:4155550777>",
			"Diversion: <sips:REDACTED@c.example> ; reason=away ; counter=1, SIP:REDACTED@c.example, <TEL:REDACTED>"},
		// Only a sip URI has ?name=value.
		{"Diversion: 4155550999?x=Jane, <tel:4155550999?x=Jane>;reason=away, " + b + "?x=Jane",
			"Diversion: REDACTED, <tel:REDACTED>;reason=away, " + hidden},
		{"Diversion: <sips:4155550999@c.example?x=1&y=2>", "Diversion: <sips:REDACTED@c.example?x=1&y=2>"},
		// A host of digits only is more likely a number.
		{"Diversion: <sip:415@5550991>;reason=away, <sip:415@555-0991:5060>, <sip:415@203.0.113.9>, <sip:415@pbx1>",
			"Diversion: <sip:REDACTED@REDACTED>;reason=away, <sip:REDACTED@REDACTED>, <sip:REDACTED@203.0.113.9>, <sip:REDACTED@pbx1>"},
		{"Diversion: <sip:415@102>, <sip:415@1-02>, <sip:102:5060>", "Diversion: <sip:REDACTED@REDACTED>, <sip:REDACTED@REDACTED>, <sip:REDACTED>"},
		// So is a host with seven digits. An IP address stays.
		{"Diversion: <sip:415@415.555.0999>, <sip:415@5550999.c.example:5060>, <sip:415@[4155550999]>",
			"Diversion: <sip:REDACTED@REDACTED>, <sip:REDACTED@REDACTED>, <sip:REDACTED@REDACTED>"},
		{"Diversion: <sip:415@203.0.113.9:5060>, <sip:415@[2001:db8::1234:5678]>, <sip:415@sbc123456.c.example:5060>",
			"Diversion: <sip:REDACTED@203.0.113.9:5060>, <sip:REDACTED@[2001:db8::1234:5678]>, <sip:REDACTED@sbc123456.c.example:5060>"},
		{"Diversion: <sip:a4155550999.c.example>;reason=away", "Diversion: <sip:REDACTED>;reason=away"},
		{"P-Called-Party-ID: <sip:4155550999@c.example>;x=1", "P-Called-Party-ID: " + hidden + ";x=1"},
		{"Target-Dialog: 4155550999-17@c.example;local-tag=a;remote-tag=b", "Target-Dialog: REDACTED"},
		// A folded header is one header.
		{"Diversion: " + a + ";reason=away,\r\n  " + b + "\r\n\t;reason=busy", "Diversion: " + hidden + ";reason=away, " + hidden + " ;reason=busy"},
	} {
		ev := event()
		ev.RawSIP = "INVITE sip:4155550123@c.example SIP/2.0\r\n" + c.in + "\r\n\r\n"
		if got := strings.Split(Redact(ev, nil).RawSIP, "\r\n")[1]; got != c.want {
			t.Errorf("\n  in %s\n got %s\nwant %s", c.in, got, c.want)
		}
	}
}

// The Request-URI follows the same rule as the URI of a forwarding header.
func TestRedactRequestURI(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"INVITE sip:voicemail@c.example;target=sip%3A4155550999%40c.example;cause=486 SIP/2.0",
			"INVITE sip:REDACTED@c.example;target=REDACTED;cause=486 SIP/2.0"},
		{"INVITE tel:102;phone-context=+1-415-555-0999 SIP/2.0", "INVITE tel:REDACTED;phone-context=REDACTED SIP/2.0"},
		{"INVITE sip:4155550999@4155550777@c.example:5060;user=phone SIP/2.0", "INVITE sip:REDACTED@c.example:5060;user=phone SIP/2.0"},
		{"INVITE sip:4155550999 SIP/2.0", "INVITE sip:REDACTED SIP/2.0"},
		{"INVITE 4155550999 SIP/2.0", "INVITE REDACTED SIP/2.0"},
		{"INVITE sip:alice@4155550999.c.example SIP/2.0", "INVITE sip:REDACTED@REDACTED SIP/2.0"},
		{"INVITE sip:4155550999@c.example?x=&y=1 SIP/2.0", "INVITE sip:REDACTED@c.example?x=&y=1 SIP/2.0"},
		// A broken line: all text between the method and the version is the URI.
		{"INVITE sip:4155550999@c.example 4155550777\tJane  sip/2.0", "INVITE sip:REDACTED@c.example sip/2.0"},
		{"INVITE sip:4155550999@c.example 4155550777", "INVITE sip:REDACTED@c.example"},
		{"INVITE sip:4155550999@c.example", "INVITE sip:REDACTED@c.example"},
		{"INVITE sip:alice:1234 Jane SIP/2.0", "INVITE sip:REDACTED SIP/2.0"},
		{"INVITE sip:4155550999@c.example SIP/2.04155550777", "INVITE sip:REDACTED@c.example"},
		{"OPTIONS * 4155550999 SIP/2.0", "OPTIONS REDACTED SIP/2.0"},
		{"4155550999 4155550777 SIP/2.0", "REDACTED REDACTED SIP/2.0"},
		{"4155550999", "REDACTED"},
		{"SIP/2.04155550999 sip:4155550777@c.example", "SIP/REDACTED sip:REDACTED@c.example"},
		{"INVITE SIP/2.0", "INVITE SIP/2.0"},
		{"INVITE sip:a4155550999.c.example SIP/2.0", "INVITE sip:REDACTED SIP/2.0"},
		// Escaped or quoted text in the first word goes, as in a parameter.
		{"INVITE%34 sip:c.example SIP/2.0", "REDACTED sip:c.example SIP/2.0"},
		{`INVITE"Jane" sip:c.example SIP/2.0`, `INVITE"REDACTED" sip:c.example SIP/2.0`},
		// The long s is not an S.
		{"\u017fIP/2.0 302 sip:4155550999@c.example", "\u017fIP/2.0 REDACTED"},
		{"INVITE sip:4155550999@c.example \u017fIP/2.0", "INVITE sip:REDACTED@c.example"},
		// White space above the request line is not a line.
		{" \r\n\t\r\nINVITE sip:4155550999@c.example SIP/2.0", "INVITE sip:REDACTED@c.example SIP/2.0"},
		// With no start line the first header is still a header.
		{"Identity:a.b.c;ppt=shaken", "Identity: REDACTED"},
		{"Remote-Party-ID:Jane <sip:alice@c.example>;party=called", "Remote-Party-ID: <sip:REDACTED@c.example>;party=called"},
		{" \r\nTo:Jane<sip:4155550999@c.example>", "To: <sip:REDACTED@c.example>"},
		// No user, so nothing to hide.
		{"OPTIONS *", "OPTIONS *"},
		{"OPTIONS sip:pbx1:5060 SIP/2.0", "OPTIONS sip:pbx1:5060 SIP/2.0"},
		{"OPTIONS * SIP/2.0", "OPTIONS * SIP/2.0"},
		{"REGISTER sip:c.example SIP/2.0", "REGISTER sip:c.example SIP/2.0"},
		{"OPTIONS sips:[2001:db8::1]:5061;transport=tcp SIP/2.0", "OPTIONS sips:[2001:db8::1]:5061;transport=tcp SIP/2.0"},
		// A response has no URI.
		{"SIP/2.0 302 Moved to sip:c.example;x=%41", "SIP/2.0 302 Moved to sip:c.example;x=%41"},
		{"sip/2.0 200 OK", "sip/2.0 200 OK"},
		{"SIP/2.0 302 Moved to 4155550123", "SIP/2.0 302 Moved to REDACTED"},
	} {
		ev := event()
		ev.RawSIP = c.in + "\r\nX: 1\r\n\r\n"
		if got := strings.Split(Redact(ev, nil).RawSIP, "\r\n")[0]; got != c.want {
			t.Errorf("\n  in %s\n got %s\nwant %s", c.in, got, c.want)
		}
	}
}

// A switch can build the Call-ID from the called number in any form, with
// more digits in front of it or behind it.
func TestRedactHidesTheCalledNumberInACallID(t *testing.T) {
	const national = "4155550123"
	for _, c := range []struct{ to, in, want string }{
		{"+1" + national, national + "-1700000000@pbx.example", "REDACTED@pbx.example"},
		{"+1" + national, national + ".1700000000@pbx.example", "REDACTED@pbx.example"},
		{"+1" + national, national + "-1@pbx.example", "REDACTED@pbx.example"},
		{"+1" + national, national + "_1700000000@pbx.example", "REDACTED_1700000000@pbx.example"},
		{"+1" + national, "1700000000-1" + national + "-22@pbx.example", "REDACTED@pbx.example"},
		{national, "1" + national + "-1700000000@pbx.example", "REDACTED@pbx.example"},
		{"+1" + national, "5550123-1700000000@pbx.example", "REDACTED@pbx.example"},
		// The national form of a UK number starts with a 0.
		{"+447700900123", "07700900123-1700000000@pbx.example", "REDACTED@pbx.example"},
		// Punctuation inside the last seven digits.
		{"+1" + national, "415-555-0123-1700000000@pbx.example", "REDACTED@pbx.example"},
		{"+1" + national, "(415) 555 0123@pbx.example", "(REDACTED@pbx.example"},
		{"+1" + national, "4155550188-1700000000@pbx.example", "4155550188-1700000000@pbx.example"},
		// Six equal digits are not enough, and a number of six is not hidden.
		{"+1" + national, "4156550123-1700000000@pbx.example", "4156550123-1700000000@pbx.example"},
		{"550123", "550123-1700000000@pbx.example", "550123-1700000000@pbx.example"},
	} {
		ev := event()
		ev.To, ev.CallID = c.to, c.in
		ev.RawSIP = "INVITE sip:c.example SIP/2.0\r\nCall-ID: " + c.in + "\r\n\r\n"
		out := Redact(ev, nil)
		if out.CallID != c.want || !strings.Contains(out.RawSIP, "\r\nCall-ID: "+c.want+"\r\n") {
			t.Errorf("to %s, Call-ID %s\n got %s and %q\nwant %s", c.to, c.in, out.CallID, out.RawSIP, c.want)
		}
	}
}

func TestRedactBlankSIP(t *testing.T) {
	for in, want := range map[string]string{" ": "\r\n\r\n", " \r\n\t": "\r\n\r\n", " \r\nX: 1": "X: REDACTED\r\n\r\n"} {
		ev := event()
		ev.RawSIP = in
		if got := Redact(ev, nil).RawSIP; got != want {
			t.Errorf("in %q got %q, want %q", in, got, want)
		}
	}
}

func TestUnfold(t *testing.T) {
	got := unfold([]string{" ", "  INVITE x", "", "X: 1", "", "\t 2", " ", "Y: 3"})
	if want := []string{"  INVITE x", "X: 1 2 ", "Y: 3"}; !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// CallerAPI refuses an event with more than 64 KB of raw SIP. It counts what
// it reads from the JSON.
func TestRedactCapsTheRawSIP(t *testing.T) {
	for name, header := range map[string]string{
		"each % grows":           "Diversion: <sip:a@c.example" + strings.Repeat(";%", 8000) + ">",
		"each bad byte grows":    "X: " + strings.Repeat("\xffa", 20000),
		"a character at the cut": "X: " + strings.Repeat("\U0001F600", 16380),
	} {
		ev := event()
		ev.RawSIP = "INVITE sip:a@c.example SIP/2.0\r\n" + header + "\r\n\r\n"
		body, _ := json.Marshal(Redact(ev, nil))
		var got Event
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatal(err)
		}
		if n := len(got.RawSIP); n > 64*1024 || n < 64*1024-3 || !strings.HasSuffix(got.RawSIP, "\r\n\r\n") {
			t.Errorf("%s: %d bytes that end in %q", name, n, got.RawSIP[n-8:])
		}
	}
	// The last size that fits with the end of the headers, and two that do not.
	for _, n := range []int{65532, 65533, 65534} {
		const first = "OPTIONS sip:c.example SIP/2.0\r\nX: "
		ev := event()
		ev.RawSIP = first + strings.Repeat("a", n-len(first))
		if got := len(Redact(ev, nil).RawSIP); got != 64*1024 {
			t.Errorf("a text of %d bytes is sent with %d bytes", n, got)
		}
	}
}

// The caller writes these headers, so a hostile one must not cost much time.
func TestRedactIsFastOnAHostileHeader(t *testing.T) {
	ev := event()
	ev.RawSIP = "0\r\nDiversion: " + strings.Repeat(`\",`, 20000) + "\r\n\r\n"
	start := time.Now()
	Redact(ev, nil)
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("redaction took %v", d)
	}
}

func TestRedactLeavesResponsesAndShortNumbersAlone(t *testing.T) {
	ev := event()
	ev.To = "911"
	ev.RawSIP = "SIP/2.0 200 OK\r\nTo: <sip:911@psap.example>\r\nX-Seq: 1234567890\r\n\r\n"
	out := Redact(ev, nil)
	if !strings.HasPrefix(out.RawSIP, "SIP/2.0 200 OK") {
		t.Fatalf("status line changed: %q", out.RawSIP)
	}
	if !strings.Contains(out.RawSIP, "X-Seq: 1234567890") {
		t.Fatalf("unrelated digits were removed:\n%s", out.RawSIP)
	}
	if !strings.Contains(out.RawSIP, "To: <sip:REDACTED@psap.example>") {
		t.Fatalf("To header kept the user:\n%s", out.RawSIP)
	}
}

// A cut before the redaction would leave the first digits of the called number.
func TestLongTextIsCutAfterTheRedaction(t *testing.T) {
	called := "415555" + "0123"
	fill := func(n int) string { return strings.Repeat("a", n) }
	out := Redact(store.Event{To: "+1" + called, CallID: fill(250) + called, UserAgent: fill(250) + called,
		Reasons: []score.Reason{{Detail: fill(1019) + called}}}, []byte("k"))
	if want := fill(250) + "REDAC"; out.CallID != want || out.UserAgent != want || out.Reasons[0].Detail != fill(1019)+"REDAC" {
		t.Errorf("%q, %q, %q", out.CallID[250:], out.UserAgent[250:], out.Reasons[0].Detail[1019:])
	}
	if got := clip(fill(254)+"\u00e9", 255); got != fill(254) {
		t.Errorf("a letter on the cut left %q", got[254:])
	}
	// A label is checked for a number before the cut, or its first digits stay.
	if got := SafeLabel(fill(250) + called); got != "" {
		t.Errorf("a label with a number on the cut left %q", got[250:])
	}
	if got := clip(strings.Repeat("\xff", 300), 255); got != "\uFFFD" {
		t.Errorf("300 broken bytes became %q", got)
	}
}

// A byte that is not UTF-8 does not hide the called number from the redaction,
// in a short text or in one that is cut. A JSON post brings it as U+FFFD.
func TestRedactHidesANumberWithABrokenByte(t *testing.T) {
	called := "415555" + "0123"
	for _, bad := range []string{"\xff", "\xa0", "\xc3", "\xe2\x82", "\uFFFD", "-\xff."} {
		for _, n := range []int{0, 250, 2000} {
			for at := 1; at < len(called); at++ {
				tail := strings.Repeat("a", n)
				text, want := called[:at]+bad+called[at:]+tail, Redacted+tail
				out := Redact(store.Event{To: "+1" + called, From: text, CallID: text, UserAgent: text, Switch: text,
					Reasons: []score.Reason{{Detail: text}}, RawSIP: text + " sip:c.example SIP/2.0\r\nX: " + text}, nil)
				for _, f := range []struct{ name, got, want string }{
					{"From", out.From, want},
					{"Call-ID", out.CallID, clip(want, maxText)},
					{"User-Agent", out.UserAgent, clip(want, maxText)},
					{"switch", out.Switch, want},
					{"reason", out.Reasons[0].Detail, clip(want, maxDetail)},
					{"raw SIP", out.RawSIP, want + " sip:c.example SIP/2.0\r\nX: " + want + "\r\n\r\n"},
				} {
					if f.got != f.want {
						t.Errorf("%s with %q at %d and %d letters: %.60q", f.name, bad, at, n, f.got)
					}
				}
				if got := SafeLabel(called[:at] + strings.Trim(bad, "-.") + called[at:] + tail); got != "" {
					t.Errorf("label with %q at %d and %d letters: %.60q", bad, at, n, got)
				}
			}
		}
	}
	// Another number stays. A label goes with seven digits and stays with six.
	other := "415655" + "\xff" + "0123"
	if got := Redact(store.Event{To: "+1" + called, CallID: other}, nil).CallID; got != other {
		t.Errorf("another number became %q", got)
	}
	if got := SafeLabel("SBC 123\xff4567"); got != "" {
		t.Errorf("a label with seven digits became %q", got)
	}
	if got := SafeLabel("SBC\xff 123\xff456"); got != "SBC\xff 123\xff456" {
		t.Errorf("a label with six digits became %q", got)
	}
}

// A byte that is not UTF-8 does not hide a called user that is a name.
func TestRedactHidesANameWithABrokenByte(t *testing.T) {
	const called = "alice"
	for _, bad := range []string{"\xff", "\xa0", "\xc3", "\xe2\x82", "\uFFFD", "\xff\xff"} {
		for _, n := range []int{0, 250, 2000} {
			for at := 1; at < len(called); at++ {
				tail := "-17" + strings.Repeat("b", n)
				text, want := "Al"+called[2:]+" "+called[:at]+bad+called[at:]+tail, Redacted+" "+Redacted+tail
				out := Redact(store.Event{To: "sip:Alice@c.example", From: text, CallID: text, UserAgent: text, Switch: text,
					Reasons: []score.Reason{{Detail: text}}, RawSIP: "INVITE sip:c.example SIP/2.0\r\nX: " + text}, nil)
				for _, f := range []struct{ name, got, want string }{
					{"From", out.From, want},
					{"Call-ID", out.CallID, clip(want, maxText)},
					{"User-Agent", out.UserAgent, clip(want, maxText)},
					{"switch", out.Switch, want},
					{"reason", out.Reasons[0].Detail, clip(want, maxDetail)},
					{"raw SIP", out.RawSIP, "INVITE sip:c.example SIP/2.0\r\nX: " + want + "\r\n\r\n"},
				} {
					if f.got != f.want {
						t.Errorf("%s with %q at %d and %d letters: %.60q", f.name, bad, at, n, f.got)
					}
				}
			}
		}
	}
	// Broken bytes stay outside the name. A name can hold one of its own.
	for _, c := range []struct{ to, in, want string }{
		{"alice", "bob\xff-17", "bob\xff-17"},
		{"alice", "\xffal\xffice\xff-17\xff", "\xffREDACTED\xff-17\xff"},
		{"jos\xe9", "jos\xe9-17 joseph\xff", "REDACTED-17 joseph\xff"},
	} {
		if got := Redact(store.Event{To: c.to, CallID: c.in}, nil).CallID; got != c.want {
			t.Errorf("to %q, Call-ID %q became %q, want %q", c.to, c.in, got, c.want)
		}
	}
	// A header that is not a Diversion does not become one.
	raw := "INVITE sip:c.example SIP/2.0\r\nDiversion\xff: al\xffice 4155550999"
	want := "INVITE sip:c.example SIP/2.0\r\nDiversion\uFFFD: REDACTED 4155550999\r\n\r\n"
	if got := Redact(store.Event{To: "alice", RawSIP: raw}, nil).RawSIP; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// The label of an hourly count is a User-Agent or the name of a signer. The
// versions are real ones.
func TestSafeLabel(t *testing.T) {
	for _, keep := range []string{
		"FPBX-16.0.40.7(18.9.0)", "Asterisk PBX 18.20.0", "Avaya CM/R013x.01.3.640.2", "Grandstream HT-502 V1.1B 1.0.1.35",
		"AVM FRITZ!Box Fon WLAN 7170 Annex A 58.04.86 (Sep 14 2010)", "Audiocodes-Sip-Gateway-Mediant 800B/v.7.20A.256.396",
		"PolycomVVX-VVX_350-UA/5.8.0.13337", "Aastra 480i/1.3.0.1080 Brcm Callctrl/1.5.1 MxSF/v3.2.6.26", "pbx 1.2.3+2023.01.15",
		"SBC 203.0.113.9", "SBC 203.0.113.109:5060", "SBC 192.168.100.200 (2014)", "SBC [2001:db8:123:456:1000::1]:5060",
		"SBC 7.1234.100.2014",
		"Graystone Gateway LLC", "SBC +999 012", "",
	} {
		if got := SafeLabel(keep); got != keep {
			t.Errorf("label %q became %q", keep, got)
		}
	}
	numbers := []string{
		"4155550123", "415-555-0123", "415.555.0123", "415 555 0123", "(415) 555-0123", "415 - 555 - 0123", "415/555/0123",
		"415\u00a0555\u00a00123", "415\u2013555\u20130123", "415\u200b555\u200b0123", "1-415-555-0123", "1.415.555.0123", "1 (415) 555-0123",
		"1415-555-0123", "+1 415 555 0123", "+1.415.555.0123", "+44 20 7946 0123", "+44 (0)20 7946 0123", "+33 1 99 00 12 34",
		"+44 20 79\uFFFD46 0123", "+999 0123",
	}
	const written = "415-555-0123"
	for _, bad := range []string{"\xff", "\xa0", "\xc3", "\uFFFD"} {
		numbers = append(numbers, strings.Replace(written, "-", bad, 1), strings.ReplaceAll(written, "-", bad))
		for at := 1; at < len(written); at++ {
			numbers = append(numbers, written[:at]+bad+written[at:])
		}
	}
	for _, number := range numbers {
		for _, label := range []string{number, "PBX " + number, "PBX (" + number + ") 2.0", "PBX:" + number} {
			if got := SafeLabel(label); got != "" {
				t.Errorf("label %q became %q", label, got)
			}
		}
	}
}
