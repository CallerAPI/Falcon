package share

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/callerapi/falcon/internal/score"
	"github.com/callerapi/falcon/internal/store"
)

// forwardedNumber matches a number left as a URI user or in a host in a header
// that names a subscriber. It keeps its own header list, so it does not trust
// redact.go.
var forwardedNumber = regexp.MustCompile(`(?im)^[ \t]*(?:to|t|p-called-party-id|diversion|history-info|referred-by|b)[ \t]*:.*(?:sips?:\+?\d{7,}@|tel:\+?\d{7,}|REDACTED@[\w.[-]*\d{7})`)

var longNumber = regexp.MustCompile(`\d{7}`)

// digitRun matches digits with the punctuation people put between them.
var digitRun = regexp.MustCompile(`\d(?:[-. ()]*\d){6,}`)

// FuzzRedact holds the invariants that matter: whatever the SIP looks like,
// the called number's digits never appear in the shared payload, no
// forwarding header keeps a number in a URI, and no request line keeps one.
func FuzzRedact(f *testing.F) {
	f.Add(invite, "+14155550123", "+13125550188")
	f.Add("INVITE sip:4155550123@x SIP/2.0\r\nTo: 4155550123\r\nX: 14155550123;tel:+1-415-555-0123\r\n\r\n", "4155550123", "+13125550188")
	f.Add("garbage\x00\xff\r\n\r\n", "+14155550123", "")
	f.Add("", "", "")
	// CI found this: From has a long zero run, To is seven zeros.
	f.Add("000\r\n\r\n", "0000000", "1111000000000000000000")
	// CI found this: compact To keeps a longer digit run in front of tel:.
	f.Add("0\r\nT: 4155550123tel:+14155550123\r\n\r\n", "4155550", "0")
	// The national form of the called number with more digits behind it.
	f.Add("4155550123-1700000000@x", "+14155550123", "")
	// Forwarded numbers: several values in one header, and compact Referred-By.
	f.Add("0\r\nDiversion: <sip:4155550999@x>;reason=away, <sip:4155550777@x>\r\n\r\n", "", "")
	f.Add("0\r\nHistory-Info: <sip:4155550999@x>;index=1, <sip:4155550777@x>;index=1.1\r\n\r\n", "", "")
	f.Add("0\r\nDiversion: <tel:4155550999>, <tel:4155550777>\r\n\r\n", "", "")
	f.Add("0\r\nb: <sip:4155550999@x>\r\n\r\n", "", "")
	// A stray quote hides the comma between the values.
	f.Add("0\r\nDiversion: 5\" <sip:4155550999@x>, 6\" <sip:4155550777@x>\r\n\r\n", "", "")
	// Punctuation inside the last seven digits of the called number.
	f.Add("415-555-0123-1700000000@x", "4155550123", "")
	// A broken byte inside the number, in a text that is long enough to be cut.
	f.Add("4155\xff550123"+strings.Repeat("a", 2000), "4155550123", "")
	// Request lines that are not valid SIP, and a number in a host.
	f.Add("INVITE sip:4155550999@x 4155550777 SIP/2.0", "", "")
	f.Add("INVITE sip:4155550999@x", "", "")
	f.Add("4155550999 4155550777", "4155550777", "")
	f.Add("INVITE sip:a@4155550999.x SIP/2.0\r\nb: <sip:a@[4155550999]>", "", "")
	// A response keeps its text. The digit pass takes the 2.0 with it.
	f.Add("SIP/2.0 4155550123x4155550999", "4155550123", "")
	// Scheme words, stray quotes and <> around a name.
	f.Add("Grand Hotel: Paris, Tel:5551234", "", "")
	f.Add(`<sip:a@x>;x="sip:1", sip:b@x`, "", "")
	f.Add(`" <sip:a@x>;index=1`, "", "")
	f.Add(`<sip:a@x>;x="`, "", "")
	f.Fuzz(func(t *testing.T, raw, to, from string) {
		ev := store.Event{
			ReceivedAt: time.Now(), Action: score.ActionReject, From: from, To: to,
			CallID: raw, UserAgent: to, RawSIP: raw, Switch: to,
			Reasons: []score.Reason{{Code: "x", Detail: raw}},
		}
		out := Redact(ev, []byte("k"))
		if _, err := json.Marshal(out); err != nil {
			t.Fatal(err)
		}
		// Check the raw strings, not the JSON: escaping like \u0001 can
		// manufacture digit sequences that are not in the data.
		fields := []string{out.To, out.From, out.CallID, out.UserAgent, out.Switch, out.RawSIP}
		for _, r := range out.Reasons {
			fields = append(fields, r.Detail)
		}
		// The last seven digits stand for every form of the number, with or
		// without its country code.
		if called := digits(to); len(called) >= 7 {
			for _, run := range digitRun.FindAllString(strings.Join(fields, "\n"), -1) {
				if strings.Contains(digits(run), called[len(called)-7:]) {
					t.Fatalf("called digits %q leaked:\n%q", called, fields)
				}
			}
		}
		if out.To != Redacted {
			t.Fatalf("to = %q", out.To)
		}
		if len(out.RawSIP) > 64*1024 || !utf8.ValidString(out.RawSIP) {
			t.Fatalf("raw SIP has %d bytes or is not UTF-8: %q", len(out.RawSIP), out.RawSIP)
		}
		start, headers, _ := strings.Cut(out.RawSIP, "\r\n")
		if longNumber.MatchString(start) && !strings.EqualFold(strings.Fields(raw)[0], "SIP/2.0") {
			t.Fatalf("number in the request line leaked: %q", start)
		}
		if leak := forwardedNumber.FindString(headers); leak != "" {
			t.Fatalf("forwarded number leaked: %q", leak)
		}
		// The caller writes the first value and proxies add two more. The last
		// name holds the caller's text too, but with no quote or backslash.
		const name, num = "Subscriber", "4155550777"
		if strings.Contains(raw, name) || strings.Contains(raw, num) {
			return
		}
		inName := strings.NewReplacer(`"`, "", `\`, "").Replace(raw)
		// The number also stands in an escaped parameter and in a plain one.
		uri := `" <sip:` + num + `@x;target=sip%3A` + num + `%40x>;reason=away;x=` + num
		got := redactValues(raw + `, "` + name + `, Jane` + uri + `, "` + name + " " + inName + uri)
		if strings.Contains(got, name) || strings.Contains(got, num) {
			t.Fatalf("name or number leaked: %q", got)
		}
	})
}
