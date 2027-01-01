// Package share prepares screening events for CallerAPI telemetry. The called
// party is the operator's subscriber and never leaves the host: the number is
// replaced with REDACTED wherever it appears, the SDP body is dropped, and the
// PASSporT (which carries the called number in its dest claim) is removed.
package share

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/callerapi/falcon/internal/score"
	"github.com/callerapi/falcon/internal/shaken"
	"github.com/callerapi/falcon/internal/store"
)

// Redacted is the placeholder that replaces the called party everywhere.
const Redacted = "REDACTED"

// maxRawSIP is the most raw SIP that CallerAPI takes with one event.
const maxRawSIP = 64 * 1024

// CallerAPI stores maxText bytes of a Call-ID or a User-Agent. It stores a
// reason whole, so maxDetail only cuts text that a caller made long.
const (
	maxText   = 255
	maxDetail = 1024
)

// Event is the shape Falcon sends. Field names are the wire format.
type Event struct {
	// EventID is the local event id. CallerAPI stores an event once per
	// install and id, so a resent batch is not counted twice.
	EventID int64 `json:"event_id,omitempty"`
	// Kind is KindEvidence or KindSample.
	Kind       string `json:"kind,omitempty"`
	ReceivedAt string `json:"received_at"`
	Action     string `json:"action"`
	RiskScore  int    `json:"risk_score"`
	SourceIP   string `json:"source_ip"`
	From       string `json:"from"`
	// To is always Redacted. ToHMAC is a keyed hash with a per-install
	// secret, so one install's fan-out can be counted without the number
	// and without joining across installs.
	To           string `json:"to"`
	ToHMAC       string `json:"to_hmac,omitempty"`
	FromEqualsTo bool   `json:"from_equals_to,omitempty"`
	CallID       string `json:"call_id"`
	UserAgent    string `json:"user_agent"`
	Attest       string `json:"shaken_attest,omitempty"`
	Verstat      string `json:"verstat,omitempty"`
	SignerSPC    string `json:"signer_spc,omitempty"`
	SignerName   string `json:"signer_name,omitempty"`
	Provider     string `json:"provider,omitempty"`
	Fingerprint  string `json:"fingerprint,omitempty"`
	Direction    string `json:"direction,omitempty"`
	// CustomerHMAC is a keyed hash of the operator's account label, so
	// one install's customers can be told apart without naming them.
	CustomerHMAC  string         `json:"customer_hmac,omitempty"`
	Answered      *bool          `json:"answered,omitempty"`
	DurationS     *int           `json:"duration_s,omitempty"`
	Honeypot      bool           `json:"honeypot,omitempty"`
	VoiceCategory string         `json:"voice_category,omitempty"`
	VoiceScore    float64        `json:"voice_score,omitempty"`
	Shaken        *Summary       `json:"shaken,omitempty"`
	Reasons       []score.Reason `json:"reasons"`
	RawSIP        string         `json:"raw_sip"`
	Switch        string         `json:"switch,omitempty"`
}

// Summary is the verification result without the dest claim.
type Summary struct {
	Present   bool     `json:"present"`
	Source    string   `json:"source,omitempty"`
	Alg       string   `json:"alg,omitempty"`
	X5U       string   `json:"x5u,omitempty"`
	Attest    string   `json:"attest,omitempty"`
	Verstat   string   `json:"verstat"`
	Signature bool     `json:"signature_ok"`
	Chain     bool     `json:"chain_trusted"`
	CertValid bool     `json:"cert_valid"`
	Revoked   bool     `json:"revoked"`
	Fresh     bool     `json:"fresh"`
	OrigMatch bool     `json:"orig_matches_from"`
	DestMatch bool     `json:"dest_matches_to"`
	Errors    []string `json:"errors,omitempty"`
}

// calledPartyHeaders name the operator's subscriber or a subscriber the call
// was forwarded through. Their URI user and display name are replaced whole.
var calledPartyHeaders = map[string]bool{
	"to":                true,
	"p-called-party-id": true,
	"diversion":         true,
	"history-info":      true,
	"referred-by":       true,
	"target-dialog":     true,
}

// droppedHeaders carry the called party in a form that cannot be edited in
// place, or the name of the operator's customer. The PASSporT holds the called
// party in the dest claim. The other two hold the account of a phone and a hash
// of its password.
var droppedHeaders = map[string]bool{
	"identity":            true,
	"x-falcon-customer":   true,
	"authorization":       true,
	"proxy-authorization": true,
}

var compact = map[string]string{
	"t": "to",
	"f": "from",
	"i": "call-id",
	"v": "via",
	"m": "contact",
	"c": "content-type",
	"l": "content-length",
	"y": "identity",
	"b": "referred-by",
}

const (
	quoted   = `"(?:\\.|[^"\\])*"`
	brackets = `<([^<>"]*)>`
	number   = `[+\d()-]{7,}`
	token    = `[\w.!%*+'~/-]`
	param    = `\s*;\s*` + token + `+(?:=(?:` + quoted + `|` + token + `+))?`
)

// The Request-URI and a called-party header are built again from what uriStart,
// params and sipParams match. No other text of them is sent.
var (
	quotedText = regexp.MustCompile(`(?s)` + quoted)
	bracketURI = regexp.MustCompile(brackets)
	// headerValue matches one value of a comma separated header. A comma
	// inside quotes or <> does not end the value.
	headerValue = regexp.MustCompile(`(?s)(?:` + quoted + `|` + brackets + `|[^,"])+`)
	// nameAddr finds the first <URI> outside quotes, and the text after it.
	nameAddr = regexp.MustCompile(`(?s)^(?:` + quoted + `|[^"])*?` + brackets + `(.*)`)
	// uriStart matches sip:user@host, sip:host, tel:number or a bare number.
	// A number can also stand where the host belongs, as in <sip:4155550123>.
	uriStart = regexp.MustCompile(`(?is)^\s*(?:(sips?:)(?:([^<>"]*@)|` + number + `[\w.-]*)?` +
		`(?:([\w.-]+|\[[\da-f:.]+\])(:\d{1,5}\b)?)?|(tel:)[^;<>?,"\s]*|` + number + `)`)
	// params matches ;name and ;name=value. sipParams also matches the
	// ?name=value&name=value that only a sip URI has.
	params    = regexp.MustCompile(`(?s)^(?:` + param + `)*`)
	sipParams = regexp.MustCompile(`(?s)^(?:` + param + `|[?&]` + token + `+=` + token + `*)*`)
	// escaped matches a parameter name or value that holds a % escape.
	escaped = regexp.MustCompile(token + `*%` + token + `*`)
)

// numberRun matches digits with the punctuation people put between them,
// so 415-555-0123 and (415) 555 0123 are caught along with 4155550123. A
// regexp reads each byte that is not UTF-8 as U+FFFD, so it ends no run.
var numberRun = regexp.MustCompile(`\+?\d[\d\-. ()\x{FFFD}]{5,}\d`)

// Redact converts a stored event into the shareable form. key is the
// per-install HMAC secret. An empty key leaves ToHMAC empty.
func Redact(ev store.Event, key []byte) Event {
	called := digits(ev.To)
	calledUser := userPart(ev.To)
	out := Event{
		EventID:       ev.ID,
		ReceivedAt:    ev.ReceivedAt.UTC().Format(time.RFC3339Nano),
		Action:        string(ev.Action),
		RiskScore:     ev.RiskScore,
		SourceIP:      ev.SourceIP,
		From:          ev.From,
		To:            Redacted,
		CallID:        ev.CallID,
		UserAgent:     ev.UserAgent,
		Attest:        ev.Attest,
		Verstat:       ev.Verstat,
		SignerSPC:     ev.SignerSPC,
		SignerName:    ev.SignerName,
		Provider:      ev.Provider,
		Fingerprint:   ev.Fingerprint,
		Switch:        ev.Switch,
		Direction:     ev.Direction,
		Answered:      ev.Answered,
		DurationS:     ev.DurationS,
		Honeypot:      ev.Honeypot,
		VoiceCategory: ev.VoiceCategory,
		VoiceScore:    ev.VoiceScore,
	}
	if len(key) > 0 && ev.Customer != "" {
		out.CustomerHMAC = keyedHash(key, "customer:"+ev.Customer)
	}
	if len(key) > 0 && called != "" {
		out.ToHMAC = keyedHash(key, called)
	}
	if called != "" && called == digits(ev.From) {
		// Neighbour spoofing with an exact match: the caller shows the
		// subscriber's own number. Sharing From would reveal To.
		out.From = Redacted
		out.FromEqualsTo = true
	}
	scrub := newScrubber(called, calledUser)
	// From can still carry the called digits as a run inside a longer
	// number. The same pass used on Call-ID applies here.
	if out.From != Redacted {
		out.From = scrub.text(ev.From)
	}
	// Some switches build the Call-ID from the called number.
	out.CallID = clip(scrub.text(ev.CallID), maxText)
	out.UserAgent = clip(scrub.text(ev.UserAgent), maxText)
	out.Switch = scrub.text(ev.Switch)
	out.Reasons = make([]score.Reason, 0, len(ev.Reasons))
	for _, r := range ev.Reasons {
		// This reason names the customer. CustomerHMAC stands in for it.
		if i := strings.LastIndex(r.Detail, " presented "); i > 0 && r.Code == "caller_id_not_owned" {
			r.Detail = "A customer" + r.Detail[i:]
		}
		// The category and the score. What follows is about what was said.
		if r.Code == "voice_scam" {
			r.Detail, _, _ = strings.Cut(r.Detail, ". ")
		}
		r.Detail = clip(scrub.text(r.Detail), maxDetail)
		out.Reasons = append(out.Reasons, r)
	}
	out.Shaken = summarize(ev.Shaken)
	if out.Shaken != nil && out.Shaken.Source == shaken.SourceSwitch {
		// A switch can name any certificate. Signer reputation is built
		// only from PASSporTs Falcon verified.
		out.Attest, out.SignerSPC, out.SignerName, out.Shaken = "", "", "", nil
	}
	out.RawSIP = scrub.sip(ev.RawSIP)
	return out
}

// clip cuts s to n bytes and drops a letter that the cut splits. A byte that is
// not UTF-8 becomes U+FFFD first, as in JSON. Without it, the letters on both
// sides would join to a name that the redaction did not see.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = strings.ToValidUTF8(s, "\uFFFD")
	return strings.ToValidUTF8(s[:min(n, len(s))], "")
}

func summarize(raw json.RawMessage) *Summary {
	if len(raw) == 0 {
		return nil
	}
	var s Summary
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil
	}
	return &s
}

type scrubber struct {
	tail string
	user string
}

func newScrubber(called, user string) scrubber {
	var s scrubber
	if len(called) >= 7 {
		s.tail = called[len(called)-7:]
	}
	if len(user) >= 3 && digits(user) == "" {
		// Non-numeric subscriber user like "alice" or a hashed extension.
		s.user = asciiLower(user)
	}
	return s
}

// text replaces any digit run that holds the last seven digits of the called
// number. Seven digits is the shortest national number worth hiding and long
// enough to miss timestamps and Call-IDs in practice; a false hit only removes
// a number that was not the subscriber's.
func (s scrubber) text(in string) string {
	if in == "" {
		return in
	}
	if s.tail != "" {
		in = numberRun.ReplaceAllStringFunc(in, func(run string) string {
			// The seven digits can stand anywhere: a Call-ID can hold the
			// number with or without its country code and a timestamp or
			// an extension behind it. Privacy wins over a false hit.
			if strings.Contains(digits(run), s.tail) {
				return Redacted
			}
			return run
		})
	}
	if s.user != "" {
		in = replaceFold(in, s.user, Redacted)
	}
	return in
}

// sip rewrites a raw SIP message: headers only, called-party headers
// replaced whole, the PASSporT dropped, and the digit pass over the rest.
func (s scrubber) sip(raw string) string {
	if raw == "" {
		return ""
	}
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	headerPart, _, _ := strings.Cut(raw, "\n\n")
	lines := unfold(strings.Split(headerPart, "\n"))
	out := make([]string, 0, len(lines))
	for i, line := range lines {
		name, value, ok := strings.Cut(line, ":")
		canon := strings.ToLower(strings.TrimSpace(name))
		if full, ok := compact[canon]; ok {
			canon = full
		}
		// A message with no start line can begin with one of these headers.
		if i == 0 && !droppedHeaders[canon] && !calledPartyHeaders[canon] {
			out = append(out, s.text(redactStartLine(line)))
			continue
		}
		if !ok {
			out = append(out, s.text(line))
			continue
		}
		switch {
		case droppedHeaders[canon]:
			out = append(out, strings.TrimSpace(name)+": "+Redacted)
		case calledPartyHeaders[canon], canon == "remote-party-id" && strings.Contains(asciiLower(value), "called"):
			// Remote-Party-ID names the caller, or with party=called the
			// subscriber. One header can hold both, and then both go.
			//
			// The rewrite keeps the host and the parameters. Both can hold a
			// called user that is a name, so the pass over the result still
			// has to run.
			out = append(out, strings.TrimSpace(name)+": "+s.text(redactValues(value)))
		case canon == "content-length":
			out = append(out, strings.TrimSpace(name)+": 0")
		default:
			out = append(out, s.text(line))
		}
	}
	// The rewrite can make a message longer. JSON does too: it writes each
	// byte that is not UTF-8 as U+FFFD, which is three bytes.
	const end = "\r\n\r\n"
	msg := strings.ToValidUTF8(strings.Join(out, "\r\n"), "\uFFFD")
	if len(msg) > maxRawSIP-len(end) {
		msg = strings.ToValidUTF8(msg[:maxRawSIP-len(end)], "")
	}
	return msg + end
}

func unfold(lines []string) []string {
	var b strings.Builder
	for _, l := range lines {
		// White space only is a fold, but at the top there is no line to fold.
		if l == "" || b.Len() == 0 && strings.TrimSpace(l) == "" {
			continue
		}
		if (l[0] == ' ' || l[0] == '\t') && b.Len() > 0 {
			l = " " + strings.TrimSpace(l)
		} else if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(l)
	}
	return strings.Split(b.String(), "\n")
}

// redactStartLine rewrites the Request-URI of a request: all text between the
// method and the version, because a broken URI can hold a space. A response
// passes, and so does the * of OPTIONS.
func redactStartLine(line string) string {
	parts := strings.Fields(line)
	if len(parts) == 0 || asciiLower(parts[0]) == "sip/2.0" {
		return line
	}
	method, rest, version := redactParams(parts[0]), parts[1:], ""
	if n := len(rest) - 1; n >= 0 && asciiLower(rest[n]) == "sip/2.0" {
		rest, version = rest[:n], " "+rest[n]
	}
	uri := strings.Join(rest, " ")
	if uri != "" && uri != "*" {
		uri = redactURI(uri)
	}
	return strings.TrimSpace(method+" "+uri) + version
}

// redactValues rewrites every value of a called-party header, for example
// `"Name" <sip:user@host;p>;tag=x` as `<sip:REDACTED@host;p>;tag=x`.
func redactValues(v string) string {
	if strings.TrimSpace(v) == "" {
		return ""
	}
	var out []string
	if strings.Contains(quotedText.ReplaceAllString(v, ""), `"`) {
		// The quotes do not pair, so names and values cannot be told apart.
		for _, m := range bracketURI.FindAllStringSubmatch(v, -1) {
			out = append(out, "<"+redactURI(m[1])+">")
		}
		if out == nil {
			return Redacted
		}
		return strings.Join(out, ", ")
	}
	for _, value := range headerValue.FindAllString(v, -1) {
		if m := nameAddr.FindStringSubmatch(value); m != nil {
			out = append(out, "<"+redactURI(m[1])+">"+redactParams(params.FindString(m[2])))
		} else {
			out = append(out, redactURI(value))
		}
	}
	return strings.Join(out, ", ")
}

// redactURI keeps the scheme, the host and the parameters. Text that does not
// start as a URI or a number is replaced whole.
func redactURI(uri string) string {
	m := uriStart.FindStringSubmatch(uri)
	if m == nil {
		return Redacted
	}
	user, host, port, rest := m[2], m[3], m[4], uri[len(m[0]):]
	keep := params
	if m[1] != "" {
		keep = sipParams
	}
	kept := keep.FindString(rest)
	if user != "" {
		user = Redacted + "@"
	} else if strings.TrimSpace(rest[len(kept):]) != "" {
		// Broken text: the host and the parameters can be part of a user.
		host, port, kept = Redacted, "", ""
	} else if !strings.ContainsAny(host+port, ".:") {
		// sip:alice is more likely a user than a host.
		host = Redacted
	}
	if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err != nil &&
		(len(digits(host)) >= 7 || strings.Trim(host, "0123456789-") == "") {
		// Digits only, or seven digits outside an IP address, are more
		// likely a number than a host.
		host, port = Redacted, ""
	}
	return m[1] + m[5] + user + host + port + redactParams(kept)
}

// redactParams takes parameters that params or sipParams matched. A quoted or
// escaped value is free text and can hold a name or a URI, as the target
// parameter of RFC 4458 does. A plain value can hold a number, as
// phone-context does.
func redactParams(s string) string {
	s = quotedText.ReplaceAllString(s, `"`+Redacted+`"`)
	s = escaped.ReplaceAllString(s, Redacted)
	return numberRun.ReplaceAllStringFunc(s, func(run string) string {
		if len(digits(run)) < 7 {
			return run
		}
		return Redacted
	})
}

// asciiLower lowercases ASCII only, so byte offsets stay valid in the
// original string. strings.ToLower can change byte lengths.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

func userPart(to string) string {
	u := strings.TrimSpace(to)
	if i := strings.IndexByte(u, '@'); i >= 0 {
		u = u[:i]
	}
	for _, p := range []string{"sips:", "sip:", "tel:"} {
		u = strings.TrimPrefix(u, p)
	}
	return u
}

func digits(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func keyedHash(key []byte, value string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(value))
	return hex.EncodeToString(m.Sum(nil))[:16]
}

// replaceFold replaces old, which is in lower case, also where bytes that are
// not UTF-8 stand inside it. Such bytes stay in all other places: a header name
// without them could be the name of another header.
func replaceFold(s, old, repl string) string {
	if old == "" {
		return s
	}
	// kept is s without those bytes, unless old holds one. at is where each
	// byte of kept stands in s.
	broken := strings.ContainsRune(old, utf8.RuneError)
	var kept []byte
	var at []int
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		for j := i; j < i+n && (broken || r != utf8.RuneError); j++ {
			kept, at = append(kept, s[j]), append(at, j)
		}
		i += n
	}
	var b strings.Builder
	lower := asciiLower(string(kept))
	i, done := 0, 0
	for {
		j := strings.Index(lower[i:], old)
		if j < 0 {
			b.WriteString(s[done:])
			return b.String()
		}
		b.WriteString(s[done:at[i+j]])
		b.WriteString(repl)
		i += j + len(old)
		done = at[i-1] + 1
	}
}
