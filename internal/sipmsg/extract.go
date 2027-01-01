package sipmsg

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

const (
	quoted = `"(?:\\.|[^"\\])*"`
	scheme = `(?:sips?|tel):`
	// display is the name in front of <>, and sipName a sip URI up to its @.
	display = `\s*(?:` + quoted + `|[^"<>,;:@]*)\s*`
	sipName = `sips?:([a-z][^\d\s<>"@]*(?:\d[^\d\s<>"@]*){0,6})@`
	// sosURN starts the address of each emergency service, such as
	// urn:service:sos.police (RFC 5031).
	sosURN = "urn:service:sos"
	sosAny = sosURN + `(?:\.[a-z0-9-]+)*`
)

var (
	// reAddress matches a From, To or similar header that SIP switches read in
	// one way: a URI up to the first ; or the first <URI> behind at most one
	// quoted name. Text without quotes must end in a space when it has a colon
	// or stands in front of quotes, because FreeSWITCH takes a:1@b<c> and
	// a"b:1@c"<d> for one URI. Behind the address, quotes must pair and a
	// backslash stands inside them.
	reAddress = regexp.MustCompile(`(?is)^(?:\s*(sips?|tel):([^;<>"\s]+)\s*(?:;(?:[^"\\<]|` + quoted + `)*)?|` +
		`(?:[^"<;:]*|(?:[^"<;]*[ \t])?(?:` + quoted + `[^"<;]*)?)<(sips?|tel):([^>]+)>(?:[^"\\]|` + quoted + `)*)$`)
	// reFirstPAI matches two values when the first one is a URI without <>.
	reFirstPAI = regexp.MustCompile(`(?is)^(\s*[^,<"\s]+:[^,<"]+),.*`)
	// reNameTel matches two values in the order of RFC 3325 10.1 and 3GPP TS
	// 24.229: a sip URI with a name, then the tel URI of the same user. A user
	// part with seven digits is no name, because a switch can show it as a number.
	reNameTel = regexp.MustCompile(`(?is)^(?:` + display + `<` + sipName + `[^<>"]*>|\s*` + sipName + `[^<>",;?\s]+)\s*,` +
		`(?:` + display + `(<tel:[^<>"]+>)|\s*(tel:[^<>",\s]+))\s*$`)
	// reParty matches the first entry of a Remote-Party-ID value and the text
	// behind its address: a URI at the start with an @ or a ; in it, or the first
	// <URI>. A comma ends the entry only behind the address, outside quotes and
	// <>. No two parts match the same text, so a long list is read once.
	reParty = regexp.MustCompile(`(?is)^((?:[\s,]*` + scheme + `[^"<;@]*[;@]|(?:[^"<]|` + quoted + `)*<` + scheme + `[^<>]*>)` +
		`((?:[^",<]|` + quoted + `|<[^<>]*>)*))(?:,|$)`)
	// reToURI matches the text up to the first address, and the address if it
	// stands in <>.
	reToURI = regexp.MustCompile(`(?is)^.*?(?:<` + scheme + `[^<>]*>|` + scheme + `)`)
	// reCalled matches the parameter party=called behind an address, not the same
	// text in quotes or in <>.
	reCalled   = regexp.MustCompile(`(?is)^(?:(?:[^"<]|` + quoted + `|<[^>]*>)*?;)?\s*party\s*=\s*"?called(?:[^\w-]|$)`)
	reScheme   = regexp.MustCompile(`(?i)(sips?|tel):`)
	reBareURI  = regexp.MustCompile(`(?i)(sips?|tel):([^;>\s]+)`)
	reViaHop   = regexp.MustCompile(`(?i)SIP/2\.0/`)
	reReceived = regexp.MustCompile(`(?i)[;,\s]received=([0-9a-f:.]+)`)
	// The user part as a North American switch sends it without the 1.
	reTenDigits = regexp.MustCompile(`^([2-9]\d\d[2-9]\d{6})(?:[;@]|$)`)
	// reSOS matches a To whose address is an emergency service. The caller
	// writes the name and the parameters, so the URN counts only in the first
	// <>, or alone when no <> follows. A Request-URI has no name.
	reSOS       = regexp.MustCompile(`(?i)^\s*(?:(?:` + quoted + `|[^"<:]*)\s*<\s*` + sosAny + `\s*>|` + sosAny + `\s*(?:;[^<]*)?$)`)
	reCalledSOS = regexp.MustCompile(`(?i)^<?` + sosAny + `>?(?:;|$)`)
	// FreeSWITCH gives sip:nobody@service:sos for urn:service:sos.
	reNobody = regexp.MustCompile(`(?i)^sip:nobody@service:sos(?:\.|$)`)
	// The parameter that says that a number lacks its 1.
	reContextOne = regexp.MustCompile(`(?i);phone-context=\+1([;@>]|$)`)
)

// Identity is the decoded STIR/SHAKEN PASSporT payload, without cert verify.
type Identity struct {
	Raw      string
	ValidJWT bool
	Attest   string
	OrigTN   string
	OrigID   string
	DestTN   []string
	IAT      int64
}

// Snapshot is the subset of a SIP request the scorer needs.
type Snapshot struct {
	Method      string
	RequestURI  string
	FromRaw     string
	FromUser    string
	FromHost    string
	ToRaw       string
	ToUser      string
	ToHost      string
	PAIRaw      string
	PAIUser     string
	RPIDRaw     string
	RPIDUser    string
	Contact     string
	ContactHost string
	CallID      string
	UserAgent   string
	Privacy     string
	MaxForwards int
	ViaHops     int
	ViaReceived string
	Identity    Identity
	HasSDP      bool
	// SDPUnknown is set when the request carries neither Content-Type nor
	// a body, so a missing offer can not be told from a missing field.
	SDPUnknown bool
	SDPZero    bool
	SourceIP   string
	// BCIDAssertion is an in-band compact JWS from X-BCID-Assertion.
	BCIDAssertion string
	// FromIsPAIName is set when From shows the name that stands in front of
	// the number in P-Asserted-Identity.
	FromIsPAIName bool
}

func SnapshotFrom(m *Message, sourceIP string) Snapshot {
	s := Snapshot{
		Method:      m.Method,
		RequestURI:  m.RequestURI,
		FromRaw:     m.Get("From"),
		ToRaw:       m.Get("To"),
		RPIDRaw:     callingParty(m.All("Remote-Party-ID")),
		Contact:     m.Get("Contact"),
		CallID:      m.Get("Call-ID"),
		UserAgent:   m.Get("User-Agent"),
		Privacy:     m.Get("Privacy"),
		MaxForwards: atoiDefault(m.Get("Max-Forwards"), -1),
		ViaHops:     countViaHops(m.All("Via")),
		ViaReceived: firstReceived(m.All("Via")),
		Identity:    parseIdentity(m.Get("Identity")),
		HasSDP:      strings.Contains(strings.ToLower(m.Get("Content-Type")), "sdp") || looksLikeSDP(m.Body),
		SDPZero:     strings.Contains(m.Body, "c=IN IP4 0.0.0.0") || strings.Contains(m.Body, "c=IN IP6 ::"),
		SourceIP:    HostOnly(sourceIP),
	}
	s.FromUser, s.FromHost = callerUserHost(s.FromRaw)
	// An older FreeSWITCH adapter puts sip: in front of a To that has a URN. With
	// an @, To is a sip: address that the caller wrote.
	if to := strings.TrimPrefix(s.ToRaw, "sip:"); reNobody.MatchString(s.RequestURI) && !strings.Contains(to, "@") && reSOS.MatchString(to) {
		s.ToRaw = to
	}
	s.ToUser, s.ToHost = callerUserHost(s.ToRaw)
	// FreeSWITCH writes nobody for a Request-URI with no user part.
	if s.ToUser == "" && !strings.HasPrefix(s.RequestURI, "sip:nobody@") {
		s.ToUser, s.ToHost = callerUserHost(s.RequestURI)
	}
	// With no number in both, a domain in To stays, because the telemetry
	// redaction looks for that text. An IP address would read as a number.
	if _, host := findURI(s.ToRaw); s.ToUser == "" && !strings.HasPrefix(host, "[") && net.ParseIP(hostOnly(host)) == nil {
		s.ToUser, s.ToHost = uriUserHost(s.ToRaw)
	}
	var name string
	s.PAIRaw, name = assertedID(m.All("P-Asserted-Identity"))
	s.PAIUser, _ = callerUserHost(s.PAIRaw)
	_, from := findURI(s.FromRaw)
	from, _, _ = strings.Cut(from, "@")
	s.FromIsPAIName = name != "" && strings.EqualFold(from, name)
	s.RPIDUser, _ = callerUserHost(s.RPIDRaw)
	s.BCIDAssertion = strings.TrimSpace(m.Get("X-BCID-Assertion"))
	_, s.ContactHost = uriUserHost(s.Contact)
	if s.ContactHost == "" {
		s.ContactHost = hostOnly(s.Contact)
	}
	return s
}

// assertedID returns the P-Asserted-Identity to read. That is the first value,
// or the tel URI behind a name, and then the name too. Two values stand in one
// header or in two. The name must stand in the first header: a quote that opens
// there and closes in the second header would hide the first address.
func assertedID(values []string) (raw, name string) {
	if len(values) == 0 {
		return "", ""
	}
	both := strings.Join(values, ",")
	// The bounds of a group that did not match are -1.
	if m := reNameTel.FindStringSubmatchIndex(both); m != nil && max(m[3], m[5]) <= len(values[0]) {
		return both[max(m[6], m[8]):max(m[7], m[9])], both[max(m[2], m[4]):max(m[3], m[5])]
	}
	return reFirstPAI.ReplaceAllString(values[0], "$1"), ""
}

// callingParty returns the first Remote-Party-ID that is not about the called
// party. An AudioCodes gateway can send one of each, and one header can hold
// several with commas between them. A value without the word called is read
// whole, as the other headers are. An empty one is skipped.
func callingParty(values []string) string {
	for _, v := range values {
		if v != "" && !strings.Contains(strings.ToLower(v), "called") {
			return v
		}
		for v != "" {
			entry, params, rest := cutParty(v)
			if !reCalled.MatchString(params) {
				return entry
			}
			v = rest
		}
	}
	return ""
}

// cutParty cuts the first entry off a Remote-Party-ID value. params is the text
// from its address to the next one. Only that says which party it is.
func cutParty(v string) (entry, params, rest string) {
	plain := strings.NewReplacer(`"`, " ", "<", " ")
	m := reParty.FindStringSubmatch(v)
	if m == nil {
		// A name in front of a URI without <>, or a quote or a < that does not
		// close. findURI can still read one address here, so all text behind the
		// first one counts, in quotes or not.
		return v, plain.Replace(v[len(reToURI.FindString(v)):]), ""
	}
	entry, params, rest = m[1], m[2]+",", v[len(m[0]):]
	next := reScheme.FindStringIndex(rest)
	if next == nil {
		return v, params + plain.Replace(rest), ""
	}
	return entry, params + rest[:next[0]], rest
}

func countViaHops(vias []string) int {
	n := 0
	for _, v := range vias {
		n += len(reViaHop.FindAllStringIndex(v, -1))
	}
	if n == 0 {
		return len(vias)
	}
	return n
}

func firstReceived(vias []string) string {
	for _, v := range vias {
		if m := reReceived.FindStringSubmatch(v); len(m) == 2 {
			return m[1]
		}
	}
	return ""
}

func uriUserHost(raw string) (user, host string) {
	return splitUserHost(findURI(raw))
}

// callerUserHost reads a header that names the caller. A URI with a host and
// no user part names nobody. FreeSWITCH and Cisco IOS send <sip:10.0.0.5> in
// From when a call shows no caller ID.
func callerUserHost(raw string) (user, host string) {
	return splitCaller(findURI(raw))
}

func splitCaller(scheme, rest string) (user, host string) {
	if !strings.EqualFold(scheme, "tel") && !strings.Contains(rest, "@") && IsHost(rest) {
		return "", ""
	}
	return splitUserHost(scheme, rest)
}

// FromAsSent is FromUser without the plus that NormalizeE164 puts in front of
// 8 to 15 digits. The plus stays when the switch sent one, or a 00.
func (s Snapshot) FromAsSent() string {
	_, user := findURI(s.FromRaw)
	user = userPart(strings.TrimSpace(user))
	if strings.HasPrefix(user, "+") || strings.HasPrefix(user, "00") {
		return s.FromUser
	}
	return strings.TrimPrefix(s.FromUser, "+")
}

// Callers returns the numbers of From, P-Asserted-Identity and Remote-Party-ID
// to compare with each other and with the signed one. North American switches
// often leave out the 1. Ten digits get it back when the signature or another
// of these headers has it, unless the signature names them as they are. Written
// in any other way, such as with a plus, the same ten digits are a number
// abroad and stay one.
func (s Snapshot) Callers() (from, asserted, party string) {
	full := func(raw, user string) string {
		_, uri := findURI(raw)
		m := reTenDigits.FindStringSubmatch(uri)
		own := raw
		if _, behind, ok := strings.Cut(raw, uri+">"); ok {
			// The next address of a list says nothing about this one.
			behind, _, _ = strings.Cut(behind, ",")
			own = uri + ">" + behind
		}
		if m == nil || user == s.Identity.OrigTN || strings.Contains(strings.ToLower(reContextOne.ReplaceAllString(own, "$1")), "phone-context") {
			return user
		}
		switch n := "+1" + m[1]; n {
		case s.Identity.OrigTN, s.FromUser, s.PAIUser, s.RPIDUser:
			return n
		}
		return user
	}
	return full(s.FromRaw, s.FromUser), full(s.PAIRaw, s.PAIUser), full(s.RPIDRaw, s.RPIDUser)
}

// Called is the number the call goes to. That is the Request-URI, because a
// copied or forwarded call can still have the first number in To. To counts
// when the Request-URI has an extension, an account name, or no user part.
// 911 and 112 are no extension: a copy can go there too. Nothing behind the
// number is read: a copy can put the signed number in the password or in a
// second URI. An emergency call to a service URN gives urn:service:sos.
// FreeSWITCH sends such a call to the user of To, so there To must name an
// emergency service too. A call to a name gives an empty text. dialed is the
// user part that Falcon itself calls, or empty when a switch routes the call.
func (s Snapshot) Called(dialed string) string {
	if user, _, _ := strings.Cut(dialed, ":"); user != "" {
		return calledNumber("tel", dialed) // It has no host, as a tel: address.
	}
	to := calledNumber(findURI(s.ToRaw))
	if reSOS.MatchString(s.ToRaw) {
		to = sosURN
	}
	// The address starts the Request-URI. A second one in a parameter of a URN
	// is not called.
	uri := strings.TrimPrefix(s.RequestURI, "<")
	m := reBareURI.FindStringSubmatch(uri)
	if m == nil || !strings.HasPrefix(uri, m[0]) {
		switch {
		case reCalledSOS.MatchString(s.RequestURI):
			return sosURN
		case strings.EqualFold(s.RequestURI, "<null>"):
			// Kamailio before 6.0 writes this for an address that it can not
			// read, and its forward() still sends the call there. The caller
			// can write such an address, so To does not count.
			return ""
		}
		return to
	}
	rest, _, _ := strings.Cut(m[2], ":")
	user := userPart(rest)
	switch user {
	case "911", "+911", "112", "+112":
		return user
	}
	number, _ := splitCaller(m[1], rest)
	if to != "" && (len(number) < 7 || strings.IndexFunc(user, unicode.IsLetter) == 0) {
		return to
	}
	return calledNumber(m[1], rest)
}

// calledNumber is the number of a called address. A name can hold the digits
// of a signed number, as alice911 does, so a name gives none.
func calledNumber(scheme, rest string) string {
	if strings.ContainsFunc(userPart(rest), unicode.IsLetter) {
		return ""
	}
	number, _ := splitCaller(scheme, rest)
	return number
}

// userPart is the user part of an address without its parameters and its
// password. An escape such as %2B stands for its character.
func userPart(rest string) string {
	if i := strings.IndexAny(rest, "@:;?"); i >= 0 {
		rest = rest[:i]
	}
	if user, err := url.PathUnescape(rest); err == nil {
		return user
	}
	return rest
}

// findURI returns the scheme of the address in raw and the text behind it. The
// caller writes the display name and the parameters, and each can hold a second
// address, such as the number of a signature. In a broken header, an address
// counts only when it is the only one, with no quote behind it and no other
// URI in front.
func findURI(raw string) (scheme, rest string) {
	if m := reAddress.FindStringSubmatch(raw); m != nil {
		return m[1] + m[3], m[2] + m[4]
	}
	if at := reScheme.FindAllStringIndex(raw, 2); len(at) == 1 && at[0][0] > strings.LastIndexByte(raw, '"') && !strings.ContainsAny(raw[:at[0][0]], ":@") {
		if m := reBareURI.FindStringSubmatch(raw); m != nil {
			return m[1], m[2]
		}
	}
	return "", ""
}

// IsHost tells an address or a domain from a number or a name that stands in
// its place, as in <sip:+14155550100> and <sip:alice>.
func IsHost(s string) bool {
	if i := strings.IndexAny(s, ";?"); i >= 0 {
		s = s[:i]
	}
	return strings.HasPrefix(s, "[") || net.ParseIP(hostOnly(s)) != nil ||
		strings.ContainsAny(s, ".:") && strings.ContainsFunc(s, unicode.IsLetter)
}

func splitUserHost(scheme, rest string) (user, host string) {
	rest = strings.TrimSpace(rest)
	if strings.EqualFold(scheme, "tel") {
		return NormalizeE164(rest), ""
	}
	userPart, hostPart, ok := strings.Cut(rest, "@")
	if !ok {
		return NormalizeE164(rest), ""
	}
	hostPart, _, _ = strings.Cut(hostPart, ";")
	hostPart, _, _ = strings.Cut(hostPart, ">")
	if i := strings.LastIndexByte(hostPart, ':'); i > 0 && !strings.Contains(hostPart, "]") {
		hostPart = hostPart[:i]
	}
	return NormalizeE164(userPart), strings.Trim(hostPart, "[]")
}

// HostOnly reduces a source address to its IP. Switches often report the
// peer as "ip:port" (Asterisk CHANNEL(pjsip,remote_addr), Kamailio $si:$sp).
// A port left on the address makes every IP lookup miss.
func HostOnly(addr string) string {
	return hostOnly(addr)
}

func hostOnly(raw string) string {
	raw = strings.TrimSpace(raw)
	if i := strings.Index(raw, "@"); i >= 0 {
		raw = raw[i+1:]
	}
	raw = strings.Trim(raw, "<>")
	raw, _, _ = strings.Cut(raw, ";")
	if i := strings.LastIndexByte(raw, ':'); i > 0 && net.ParseIP(raw) == nil {
		raw = raw[:i]
	}
	return strings.Trim(raw, "[]")
}

// NormalizeE164 keeps digits and a leading plus.
func NormalizeE164(num string) string {
	n := strings.TrimSpace(num)
	if n == "" {
		return ""
	}
	n = userPart(strings.TrimPrefix(n, "tel:"))
	hasPlus := strings.HasPrefix(n, "+") || strings.HasPrefix(n, "00")
	var b strings.Builder
	if strings.HasPrefix(n, "+") {
		b.WriteByte('+')
	}
	for _, r := range n {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	out := b.String()
	if out == "" || out == "+" {
		// Non-numeric SIP user (alice, anonymous).
		cleaned := strings.Map(func(r rune) rune {
			if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '-' || r == '_' {
				return r
			}
			return -1
		}, n)
		return strings.ToLower(cleaned)
	}
	if strings.HasPrefix(out, "00") {
		out = "+" + out[2:]
		hasPlus = true
	}
	if hasPlus && !strings.HasPrefix(out, "+") {
		out = "+" + out
	}
	if !strings.HasPrefix(out, "+") {
		digits := out
		if len(digits) >= 8 && len(digits) <= 15 {
			out = "+" + digits
		}
	}
	return out
}

func parseIdentity(raw string) Identity {
	id := Identity{Raw: strings.TrimSpace(raw)}
	if id.Raw == "" {
		return id
	}
	jwt := id.Raw
	if i := strings.IndexByte(jwt, ';'); i >= 0 {
		jwt = jwt[:i]
	}
	jwt = strings.TrimSpace(jwt)
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return id
	}
	payload, err := decodeB64URL(parts[1])
	if err != nil {
		return id
	}
	var body struct {
		Attest string `json:"attest"`
		OrigID string `json:"origid"`
		IAT    int64  `json:"iat"`
		Orig   struct {
			TN string `json:"tn"`
		} `json:"orig"`
		Dest struct {
			TN []string `json:"tn"`
		} `json:"dest"`
	}
	if json.Unmarshal(payload, &body) != nil {
		return id
	}
	id.ValidJWT = true
	id.Attest = strings.ToUpper(strings.TrimSpace(body.Attest))
	id.OrigTN = NormalizeE164(body.Orig.TN)
	id.OrigID = body.OrigID
	id.IAT = body.IAT
	for _, tn := range body.Dest.TN {
		id.DestTN = append(id.DestTN, NormalizeE164(tn))
	}
	return id
}

func decodeB64URL(s string) ([]byte, error) {
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(s)
}

func looksLikeSDP(body string) bool {
	return strings.HasPrefix(strings.TrimSpace(body), "v=0")
}

func atoiDefault(s string, fallback int) int {
	s = strings.TrimSpace(s)
	if s == "" {
		return fallback
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return fallback
	}
	return n
}
