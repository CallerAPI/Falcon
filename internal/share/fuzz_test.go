package share

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/callerapi/falcon/internal/score"
	"github.com/callerapi/falcon/internal/store"
)

// subscriberHeaders name a subscriber. The list is not the one of redact.go, so
// the check does not trust it.
var subscriberHeaders = []string{"to", "t", "p-called-party-id", "diversion", "history-info", "referred-by", "b", "target-dialog"}

// digitRun matches digits with the punctuation people put between them, and with
// bytes that are not UTF-8, which a regexp reads as U+FFFD.
var digitRun = regexp.MustCompile(`\d(?:[-. ()\x{FFFD}]*\d){6,}`)

var brokenByte = regexp.MustCompile(`\x{FFFD}`)

// shownNumber returns a number that a rewritten line still shows. An IP address
// is not one.
func shownNumber(line string) string {
	for _, run := range digitRun.FindAllString(line, -1) {
		if _, err := netip.ParseAddr(run); err != nil {
			return run
		}
	}
	return ""
}

// FuzzRedact holds the invariants that matter: whatever the SIP looks like,
// the called number's digits never appear in the shared payload, and no
// forwarding header and no request line keeps a number.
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
	f.Add("0\r\nRemote-Party-ID: <sip:4155550999@x>;party=called\r\n\r\n", "", "")
	f.Add("Remote-Party-ID:Jane <sip:alice@x>;party=called\r\n\r\n", "", "")
	f.Add("To:\r\nX: 1", "", "")
	// A stray quote hides the comma between the values.
	f.Add("0\r\nDiversion: 5\" <sip:4155550999@x>, 6\" <sip:4155550777@x>\r\n\r\n", "", "")
	// Punctuation inside the last seven digits of the called number.
	f.Add("415-555-0123-1700000000@x", "4155550123", "")
	// A broken byte inside the number, in a text that is long enough to be cut.
	f.Add("4155\xff550123"+strings.Repeat("a", 2000), "4155550123", "")
	// The same in short texts, in every field: 0xFF, 0xA0 and half a letter.
	f.Add("4155\xa0550123\r\nX: 4155\xc3550123", "4155\xff550123", "14155\xff550123")
	// A called name, whole and with a broken byte inside.
	f.Add("Alice al\xffice-17\r\nX: \xffali\xc3ce\xff", "sip:alice@x", "al\xa0ice")
	// The same in a header that is a Diversion only without its broken byte.
	f.Add("0\r\nDiversion\xff: al\xffice 4155550999", "alice", "")
	// Request lines that are not valid SIP, and a number in a host.
	f.Add("INVITE sip:4155550999@x 4155550777 SIP/2.0", "", "")
	f.Add("INVITE sip:4155550999@x", "", "")
	f.Add("4155550999 4155550777", "4155550777", "")
	f.Add("INVITE sip:a@4155550999.x SIP/2.0\r\nb: <sip:a@[4155550999]>", "", "")
	// Punctuation in the number, a host with no user, and two more headers.
	f.Add("INVITE sip:415.555.0999 SIP/2.0\r\nDiversion: <sip:a@415.555.0999>", "", "")
	f.Add("INVITE sip:a4155550999.x SIP/2.0", "", "")
	f.Add("0\r\nDiversion: <sip:a4155550999.x>, <sip:a@203.0.113.9>, <sip:a@[::ffff:203.0.113.9]>", "", "")
	f.Add("0\r\nTarget-Dialog: 4155550999@x", "", "")
	f.Add("0\r\nP-Called-Party-ID: <sip:4155550999@x>", "", "")
	// White space only, alone and above the first line.
	f.Add(" ", "", "")
	f.Add(" \r\nX: 1", "", "")
	f.Add(" \r\nINVITE sip:4155550999@x SIP/2.0", "", "")
	// The long s is not an S.
	f.Add("\u017fIP/2.0 4155550999", "", "")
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
		// A called user that is a name goes too, also with broken bytes in it.
		if s := newScrubber(digits(to), userPart(to)); s.user != "" && !brokenByte.MatchString(s.user) {
			for _, part := range strings.Split(s.text(raw), Redacted) {
				if strings.Contains(asciiLower(brokenByte.ReplaceAllString(part, "")), s.user) {
					t.Fatalf("called name %q leaked: %q", s.user, part)
				}
			}
		}
		if out.To != Redacted {
			t.Fatalf("to = %q", out.To)
		}
		if len(out.RawSIP) > 64*1024 || !utf8.ValidString(out.RawSIP) {
			t.Fatalf("raw SIP has %d bytes or is not UTF-8: %q", len(out.RawSIP), out.RawSIP)
		}
		// The first line with text is the start line.
		lines := strings.Split(strings.TrimSpace(out.RawSIP), "\r\n")
		if shownNumber(lines[0]) != "" && asciiLower(strings.Fields(raw)[0]) != "sip/2.0" {
			t.Fatalf("number in the request line leaked: %q", lines[0])
		}
		subscriber := func(line string) bool {
			name, value, _ := strings.Cut(line, ":")
			name = strings.ToLower(strings.TrimSpace(name))
			return slices.Contains(subscriberHeaders, name) || name == "remote-party-id" && strings.Contains(value, "party=called")
		}
		for _, line := range lines[1:] {
			if subscriber(line) && shownNumber(line) != "" {
				t.Fatalf("forwarded number leaked: %q", line)
			}
		}
		// A message can begin with such a header. Nothing more of it may show
		// there than below a request line. A longer message can reach the 64 KB
		// limit, and then the two are cut at different places.
		if len(raw) < 4096 && strings.TrimSpace(raw[:min(1, len(raw))]) != "" {
			s := newScrubber(digits(to), userPart(to))
			below := strings.Split(s.sip("OPTIONS * SIP/2.0\r\n"+raw), "\r\n")[1]
			if subscriber(below) && strings.TrimSpace(lines[0]) != strings.TrimSpace(below) {
				t.Fatalf("the first line shows %q, below a request line %q", lines[0], below)
			}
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
