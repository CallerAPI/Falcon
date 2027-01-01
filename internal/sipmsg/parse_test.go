package sipmsg

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestParseInviteHeaders(t *testing.T) {
	raw := "INVITE sip:+15551212@carrier.example SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP 203.0.113.10:5060;branch=z9hG4bK776\r\n" +
		"Via: SIP/2.0/UDP 198.51.100.4;received=198.51.100.4\r\n" +
		"Max-Forwards: 70\r\n" +
		"From: \"Alice\" <sip:+14155550100@origin.example>;tag=19283\r\n" +
		"To: <sip:+15551212@carrier.example>\r\n" +
		"Call-ID: a84b4c76e66710@pc33.atlanta.com\r\n" +
		"CSeq: 314159 INVITE\r\n" +
		"Contact: <sip:+14155550100@10.0.0.8:5060>\r\n" +
		"P-Asserted-Identity: <sip:+14155550100@origin.example>\r\n" +
		"User-Agent: Asterisk PBX 20.5\r\n" +
		"Content-Type: application/sdp\r\n" +
		"Content-Length: 12\r\n" +
		"\r\n" +
		"v=0\r\no=x\r\n"

	m, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if m.Method != "INVITE" {
		t.Fatalf("method %q", m.Method)
	}
	if m.Get("User-Agent") != "Asterisk PBX 20.5" {
		t.Fatalf("ua %q", m.Get("User-Agent"))
	}
	snap := SnapshotFrom(m, "203.0.113.10")
	if snap.FromUser != "+14155550100" {
		t.Fatalf("from %q", snap.FromUser)
	}
	if snap.ToUser != "+15551212" {
		t.Fatalf("to %q", snap.ToUser)
	}
	if snap.ViaHops != 2 {
		t.Fatalf("via hops %d", snap.ViaHops)
	}
	if snap.ViaReceived != "198.51.100.4" {
		t.Fatalf("received %q", snap.ViaReceived)
	}
	if snap.ContactHost != "10.0.0.8" {
		t.Fatalf("contact host %q", snap.ContactHost)
	}
	if !snap.HasSDP {
		t.Fatal("expected sdp")
	}
}

func TestCompactHeadersAndFolding(t *testing.T) {
	raw := "INVITE sip:bob@biloxi.com SIP/2.0\n" +
		"f: Alice <sip:alice@atlanta.com>;tag=1\n" +
		"t: Bob\n" +
		" <sip:bob@biloxi.com>\n" +
		"i: fold-call-id\n" +
		"v: SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bK\n\n"

	m, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(m.Get("To"), "bob@biloxi.com") {
		t.Fatalf("folded To %q", m.Get("To"))
	}
	if m.Get("Call-ID") != "fold-call-id" {
		t.Fatalf("call-id %q", m.Get("Call-ID"))
	}
	snap := SnapshotFrom(m, "192.0.2.1")
	if snap.FromUser != "alice" {
		t.Fatalf("from user %q", snap.FromUser)
	}
}

func TestParseIdentity(t *testing.T) {
	payload := map[string]any{
		"attest": "A",
		"origid": "de305d54-75b4-431b-adb2-eb6b9e546014",
		"iat":    1710000000,
		"orig":   map[string]any{"tn": "14155550100"},
		"dest":   map[string]any{"tn": []string{"15551212"}},
	}
	body, _ := json.Marshal(payload)
	jwt := "eyJhbGciOiJFUzI1NiJ9." + base64.RawURLEncoding.EncodeToString(body) + ".c2ln"
	id := parseIdentity(jwt + ";info=<https://cert.example/a.crt>;alg=ES256")
	if !id.ValidJWT {
		t.Fatal("expected valid jwt")
	}
	if id.Attest != "A" {
		t.Fatalf("attest %q", id.Attest)
	}
	if id.OrigTN != "+14155550100" {
		t.Fatalf("orig %q", id.OrigTN)
	}
	if id.OrigID == "" {
		t.Fatal("missing origid")
	}
}

func TestNormalizeE164(t *testing.T) {
	cases := map[string]string{
		"+1 (415) 555-0100": "+14155550100",
		"004415551111":      "+4415551111",
		"alice":             "alice",
		"tel:+12125551212":  "+12125551212",
	}
	for in, want := range cases {
		if got := NormalizeE164(in); got != want {
			t.Fatalf("%q: got %q want %q", in, got, want)
		}
	}
}

func TestSourceIPDropsPort(t *testing.T) {
	m, err := Parse("INVITE sip:+15551212@x SIP/2.0\r\nFrom: <sip:+14155550100@x>;tag=1\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"203.0.113.9:5060":     "203.0.113.9",
		" 203.0.113.9 ":        "203.0.113.9",
		"[2001:db8::1]:5060":   "2001:db8::1",
		"2001:db8::1":          "2001:db8::1",
		"":                     "",
		"203.0.113.9":          "203.0.113.9",
		"203.0.113.9:5060;x=1": "203.0.113.9",
	}
	for in, want := range cases {
		if got := SnapshotFrom(m, in).SourceIP; got != want {
			t.Errorf("SnapshotFrom(%q).SourceIP = %q, want %q", in, got, want)
		}
	}
}

func TestEmptyRejected(t *testing.T) {
	if _, err := Parse("   "); err == nil {
		t.Fatal("expected error")
	}
}

func TestCalledReadsTheRequestURIFirst(t *testing.T) {
	const to, dialed = "+14155550100", "+14155550177"
	for uri, want := range map[string]string{
		"sip:+14155550177@10.0.0.5:5060;transport=udp":       dialed,
		"<sip:+14155550177@10.0.0.5>":                        dialed,
		"sip:+1.415.555.0177@10.0.0.5":                       dialed,
		"sip:+14155550177;npdi=yes;rn=+14155559999@10.0.0.5": dialed,
		"tel:+14155550177;phone-context=+1":                  dialed,
		"sip:4155550177@localhost":                           "+4155550177",
		"sip:9991%2314155550177@10.0.0.5":                    "+999114155550177",
		"sip:%2B14155550177@10.0.0.5":                        dialed,
		"sip:+14155550177:14155550100@10.0.0.5":              dialed,
		"sip:+14155550177@10.0.0.5;x=<sip:+14155550100@h>":   dialed,
		"sip:+14155550177:secret@[2001:db8::5]:5060":         dialed,
		"sip:[2001:db8::5]:5060":                             to,
		"sip:+14155550177\"<x@10.0.0.5":                      "",
		"sip:%2A6714155550177@10.0.0.5":                      "+6714155550177",
		"sip:9acct14155550100@10.0.0.5":                      "",
		"sip:%61cct14155550100@10.0.0.5":                     to,
		"sip:alice:14155550177@10.0.0.5":                     to,
		"sip:unknown@localhost":                              to,
		"sip:s@10.0.0.5":                                     to,
		"sip:1001@10.0.0.5":                                  to,
		"sip:acct93828172@10.0.0.5":                          to,
		"sip:10.0.0.5:5060;transport=udp":                    to,
		"sip:pbx.example;lr":                                 to,
		"sip:@10.0.0.5":                                      to,
		"urn:service:sos":                                    "urn:service:sos",
		"URN:Service:SOS.police":                             "urn:service:sos",
		"urn:service:counseling":                             to,
		"<null>":                                             "",
		"*":                                                  to,
		// 911 and 112 are called numbers, although they are short.
		"sip:911@10.0.0.5:5060":              "911",
		"sips:+911@pbx.example;user=phone":   "+911",
		"tel:112;phone-context=+1":           "112",
		"tel:+112":                           "+112",
		"sip:911:" + to + "@pbx.example":     "911",
		"sip:911;isub=" + to + "@10.0.0.5":   "911",
		"sip:alice911@pbx.example":           to,
		"sip:1-alice-112@pbx.example":        to,
		"sip:9110@pbx.example":               to,
		"sip:999@pbx.example":                to,
		"sip:pbx.example;x=sip:911@10.0.0.5": to,
		"sip:%2B911@10.0.0.5":                "+911",
		"sip:%2b112@10.0.0.5":                "+112",
		"sip:%2B911%3Balice@10.0.0.5":        to,
		// The address starts the Request-URI. OpenSIPS and the call bridge take
		// a second one in a parameter of a URN.
		"<urn:service:sos>":                       "urn:service:sos",
		"urn:service:sos;x=sip:" + dialed + "@h":  "urn:service:sos",
		"urn:service:sosta;x=sip:911@h":           to,
		"foo:" + to + "@h;x=sip:" + dialed + "@h": to,
		"foo<urn:service:sos>bar":                 to,
		"urn:service:sos..":                       to,
		"urn:service:sos.police.":                 to,
		// What FreeSWITCH gives for a service URN, and for a host alone. It
		// sends each of these calls to the number in To.
		"sip:nobody@service:sos":        to,
		"sip:nobody@Service:SOS.police": to,
		"sip:nobody@service:sosta":      to,
		"sip:nobody@service:counseling": to,
		"sip:nobody@10.0.0.5:5080":      to,
	} {
		m, err := Parse("INVITE " + uri + " SIP/2.0\r\nTo: <sip:" + to + "@pbx.example>\r\n\r\n")
		if err != nil {
			t.Fatal(err)
		}
		if got := SnapshotFrom(m, "10.0.0.5").Called(""); got != want {
			t.Errorf("%s: %q, want %q", uri, got, want)
		}
	}
}

// A name can hold the digits of a number, and so can a password or a domain. A
// switch calls the name.
func TestCalledIsNoName(t *testing.T) {
	const number = "+14155550177"
	for to, want := range map[string]string{
		"<sip:alice911@pbx.example>":                    "",
		"<sip:alice:911@pbx.example>":                   "",
		"<sip:1-alice-12@pbx.example>":                  "",
		"<sip:%61lice911@pbx.example>":                  "",
		"<sip:911%3Aalice@pbx.example>":                 "",
		"<sip:alice:" + number + "@pbx.example>":        "",
		"<sip:acct14155550177@pbx.example>":             "",
		"<sip:911.example>":                             "",
		"<sip:pbx.example:911>":                         "",
		"<urn:service:sos..>":                           "",
		"<sip:911:pin22@pbx.example>":                   "911",
		"<sip:%2B911@pbx.example>":                      "+911",
		"<sip:911;phone-context=pbx.example@10.0.0.5>":  "911",
		"<sip:" + number + ":pw12@pbx.example>":         number,
		"<sip:+1(415)555-0177@pbx.example>":             number,
		"<tel:+1-415-555-0177;phone-context=a.example>": number,
	} {
		// FreeSWITCH, a host alone, Asterisk, and a name with the digits.
		for _, uri := range []string{"sip:nobody@service:sos", "sip:10.0.0.5:5060", "sip:s@localhost", "sip:alice911@10.0.0.5"} {
			m, err := Parse("INVITE " + uri + " SIP/2.0\r\nTo: " + to + "\r\n\r\n")
			if err != nil {
				t.Fatal(err)
			}
			if got := SnapshotFrom(m, "10.0.0.5").Called(""); got != want {
				t.Errorf("%s, To %s: %q, want %q", uri, to, got, want)
			}
		}
	}
}

// A host in To is no called number. A domain stays when there is no number at
// all, because the telemetry redaction looks for it.
func TestCalledNumberThatIsStored(t *testing.T) {
	const number = "+14155550177"
	for _, tc := range []struct{ uri, to, want string }{
		{"sip:" + number + "@10.0.0.5", "<sip:pbx.example>", number},
		{"sip:" + number + "@10.0.0.5", "<sip:10.0.0.9:5060>", number},
		{"sip:%2B14155550177@10.0.0.5", "<sip:%2B14155550177@pbx.example>", number},
		{"sip:s@10.0.0.5", "<sip:" + number + ":pw12@pbx.example>", number},
		{"sip:10.0.0.5:5060", "<sip:pbx.example:5060>", "pbx.example"},
		{"sip:10.0.0.5:5060", "<sip:10.0.0.9:5060>", ""},
		{"sip:10.0.0.5:5060", "<sip:[2001:db8::5]:5060>", ""},
		{"sip:10.0.0.5:5060", "<sip:[2001:db8::5]>", ""},
		// What FreeSWITCH gives when the Request-URI has no user part.
		{"sip:nobody@10.0.0.5:5080", "<sip:10.0.0.9>", ""},
		{"sip:nobody@10.0.0.5:5080", "<sip:" + number + "@pbx.example>", number},
		{"sip:nobody@service:sos", `"Police @ HQ" <urn:service:sos>`, ""},
		{"sip:nobody@service:counseling", "<urn:service:counseling>", ""},
		{"sip:911@10.0.0.5", "<urn:service:sos>", "911"},
	} {
		m, err := Parse("INVITE " + tc.uri + " SIP/2.0\r\nTo: " + tc.to + "\r\n\r\n")
		if err != nil {
			t.Fatal(err)
		}
		if got := SnapshotFrom(m, "10.0.0.5").ToUser; got != tc.want {
			t.Errorf("%s, To %s: %q, want %q", tc.uri, tc.to, got, tc.want)
		}
	}
}

// The bridge calls the user part of the Request-URI without a tech prefix, so
// neither To nor the prefix counts. For a:b:c@host sipgo gives the user a:b.
func TestCalledIsWhatTheBridgeDials(t *testing.T) {
	const signed, dialed = "14155550100", "+14155550177"
	m, err := Parse("INVITE sip:9991911@10.0.0.5 SIP/2.0\r\nTo: <sip:" + signed + "@pbx.example>\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	for user, want := range map[string]string{
		dialed:                       dialed,
		dialed + ":" + signed:        dialed,
		dialed + ";isub=1:" + signed: dialed,
		"911":                        "911",
		"1001":                       "1001",
		"alice":                      "",
		"alice911":                   "",
		"acct" + signed:              "",
		"%2B911":                     "+911",
		"%2B911%3Balice":             "",
		"911;phone-context=+1":       "911",
		"49.30.12.34":                "+49301234",
		"":                           "9991911",
	} {
		if got := SnapshotFrom(m, "10.0.0.5").Called(user); got != want {
			t.Errorf("%s: %q, want %q", user, got, want)
		}
	}
}

// An emergency call can have a service URN in To. A host in the Request-URI is
// no called number then.
func TestCalledEmergencyService(t *testing.T) {
	const number = "+14155550177"
	for _, tc := range []struct{ uri, to, called, toUser string }{
		{"urn:service:sos", "<urn:service:sos>", "urn:service:sos", ""},
		{"urn:service:sos", "<sip:911@pbx.example>", "urn:service:sos", "911"},
		{"sip:911@pbx.example", "<urn:service:sos.police>;tag=1", "911", "911"},
		{"sip:10.0.0.7:5060", "<urn:service:sos>", "urn:service:sos", ""},
		{"sip:esrp.example", `"Police" <URN:service:sos.police>`, "urn:service:sos", ""},
		{"sip:psap@esrp.example", "<urn:service:sos>", "urn:service:sos", "psap"},
		{"sip:" + number + "@esrp.example", "<urn:service:sos>", number, number},
		{"sip:" + number + "@h;x=<urn:service:sos>", "<sip:911@pbx.example>", number, "911"},
		// The caller writes the name and the parameters of To. A service URN
		// there is not the address, and a longer name is another service.
		{"sip:s@pbx.example", `"urn:service:sos" <sip:` + number + `@pbx.example>`, number, number},
		{"sip:s@pbx.example", "urn:service:sos <sip:" + number + "@pbx.example>", number, number},
		{"sip:s@pbx.example", "<sip:" + number + "@pbx.example>;x=urn:service:sos", number, number},
		{"sip:s@pbx.example", "urn:service:sos;x=<sip:" + number + "@pbx.example>", "", "s"},
		{"sip:s@pbx.example", "sip:" + number + "@pbx.example <urn:service:sos>", number, number},
		{"sip:988@pbx.example", "<urn:service:sosta>", "988", "988"},
		{"urn:service:sosta", "<sip:" + number + "@pbx.example>", number, number},
		{"urn:service:sos;x=y", "<URN:service:sos.animal-control> ;tag=1", "urn:service:sos", ""},
		// What the FreeSWITCH adapter gives. FreeSWITCH calls the user of To, so
		// the URN counts only when To names an emergency service too.
		{"sip:nobody@service:sos", "sip:<urn:service:sos>", "urn:service:sos", ""},
		{"sip:nobody@service:sos", "sip:urn:service:sos", "urn:service:sos", ""},
		{"sip:nobody@Service:SOS.police", "sip:Police <URN:Service:SOS.police>", "urn:service:sos", ""},
		{"sip:nobody@service:sos", `sip:"Police" <urn:service:sos>`, "urn:service:sos", ""},
		{"sip:nobody@service:sos", `"Police @ HQ" <urn:service:sos>`, "urn:service:sos", ""},
		{"sip:nobody@service:sos", `<urn:service:sos>;x="a@b"`, "urn:service:sos", ""},
		{"sip:nobody@service:sos", "<sip:911@pbx.example>", "911", "911"},
		{"sip:nobody@service:sos", "<sip:" + number + "@pbx.example>", number, number},
		{"sip:nobody@service:sos", "<tel:" + number + ">", number, number},
		{"sip:nobody@service:sos.police", "<sip:1001@pbx.example>", "1001", "1001"},
		{"sip:nobody@service:sos", "<sip:alice@pbx.example>", "", "alice"},
		{"sip:nobody@service:sos", `"urn:service:sos" <sip:` + number + `@pbx.example>`, number, number},
		{"sip:nobody@service:sos", "sip:" + number + "@pbx.example <urn:service:sos>", number, number},
		{"sip:nobody@service:sos", "sip:<urn:service:sosta>", "", "urn"},
		{"sip:nobody@service:sosta", "sip:<urn:service:sos>", "", "urn"},
		{"sip:nobody@pbx.example", "sip:<urn:service:sos>", "", "urn"},
	} {
		m, err := Parse("INVITE " + tc.uri + " SIP/2.0\r\nTo: " + tc.to + "\r\n\r\n")
		if err != nil {
			t.Fatal(err)
		}
		if s := SnapshotFrom(m, "10.0.0.5"); s.Called("") != tc.called || s.ToUser != tc.toUser {
			t.Errorf("%s, To %s: called %q, ToUser %q, want %q and %q", tc.uri, tc.to, s.Called(""), s.ToUser, tc.called, tc.toUser)
		}
	}
}

// The display name and the parameters can hold an address too. The caller
// writes both, so they never count.
func TestCallerIsTheAddressAndNotTheName(t *testing.T) {
	const real, fake = "+442079460018", "+14155550100"
	for header, want := range map[string]string{
		`"<sip:FAKE@x>" <sip:REAL@x>;tag=1`:      real,
		`"<tel:FAKE>"<tel:REAL>`:                 real,
		`"a\"<sip:FAKE@x>" <sip:REAL@x>`:         real,
		`"a\\" <sip:REAL@x>;p="<sip:FAKE@x>"`:    real,
		`"a, <sip:FAKE@x>; b" <sip:REAL@x>`:      real,
		`Bob "<sip:FAKE@x>" <sip:REAL@x>`:        real,
		`sip:FAKE@x <sip:REAL@x>`:                real,
		`sip:REAL@x;p="<sip:FAKE@x>"`:            real,
		`Hotel:5 <sip:REAL@x>`:                   real,
		`Smith, Bob; Sons <sip:REAL@x>`:          real,
		`CORP\bob <sip:REAL@x>;p="1"`:            real,
		`<sip:REAL@x>, <tel:FAKE>`:               real,
		`Bob sip:REAL@x`:                         real,
		`Bob <sip:REAL@x`:                        real,
		`"5" TV" <sip:REAL@x>;tag=1`:             real,
		`"Bob\" <sip:REAL@x>;tag=1`:              real,
		`"<sip:FAKE@x>" <REAL@x>`:                "",
		`"sip:FAKE@x" <REAL@x>`:                  "",
		`"<sip:FAKE@x>" <sip:REAL@x>;p="`:        "",
		`sip:FAKE@x;p <sip:REAL@x>`:              "",
		`"x" <sip:REAL@x>;p=a"<sip:FAKE@x>`:      "",
		`foo:REAL@x<sip:FAKE@x>`:                 "",
		"foo:REAL@x\f<sip:FAKE@x>":               "",
		`Bob"foo:REAL:1@x"<sip:FAKE@x>`:          "",
		`\"<sip:REAL:1@x>"<sip:FAKE@x>`:          "",
		`Bob"Jr"<sip:REAL@x>`:                    real,
		`<sip:REAL:pw12@x>`:                      real,
		"<sip:%2B" + real[1:] + "@x>":            real,
		`"" "<sip:REAL@x>" <sip:FAKE@x>`:         "",
		`sip:FAKE@x";"<sip:REAL@x>;"`:            "",
		`"Bob\" <sip:REAL@x>;p="<sip:FAKE@x>"`:   "",
		`"Bob\" <sip:REAL@x>;p="<sip:FAKE@x>\""`: "",
	} {
		header = strings.NewReplacer("REAL", real, "FAKE", fake).Replace(header)
		m, err := Parse("INVITE sip:10.0.0.9 SIP/2.0\r\nFrom: " + header + "\r\nP-Asserted-Identity: " + header + "\r\nRemote-Party-ID: " + header + "\r\n\r\n")
		if err != nil {
			t.Fatal(err)
		}
		s := SnapshotFrom(m, "10.0.0.5")
		if s.FromUser != want || s.PAIUser != want || s.RPIDUser != want || s.FromAsSent() != want {
			t.Errorf("%s: From %q, as sent %q, asserted %q, party %q, want %q", header, s.FromUser, s.FromAsSent(), s.PAIUser, s.RPIDUser, want)
		}
	}
	// P-Asserted-Identity can hold two values. A number in the first one counts.
	for _, second := range []string{", tel:" + fake, ",<sip:" + fake + "@x>", ` , "n" <sip:` + fake + "@x>"} {
		m, _ := Parse("INVITE sip:10.0.0.9 SIP/2.0\r\nP-Asserted-Identity: sip:" + real + "@x" + second + "\r\n\r\n")
		if got := SnapshotFrom(m, "10.0.0.5").PAIUser; got != real {
			t.Errorf("second value %s: asserted %q", second, got)
		}
	}
	m, _ := Parse("INVITE sip:10.0.0.9 SIP/2.0\r\nP-Asserted-Identity: foo:" + real + "@x, <sip:" + fake + "@x>\r\n\r\n")
	if got := SnapshotFrom(m, "10.0.0.5").PAIUser; got != "" {
		t.Errorf("first value with another scheme: asserted %q", got)
	}
}

// P-Asserted-Identity can hold a sip URI and the tel URI of the same user, in one
// header or in two. Behind a name the tel URI counts. A number in the first value
// counts itself, because a switch can show that one.
func TestAssertedNameAndNumber(t *testing.T) {
	const number, other = "+1312" + "5550188", "+1415" + "5550100"
	const tel = "<tel:" + number + ">"
	for _, tc := range []struct{ first, second, want string }{
		// RFC 3325 10.1 and 3GPP TS 24.228.
		{`"Cullen Jennings" <sip:fluffy@cisco.example>`, "tel:" + number, number},
		{`"John Doe" <sip:user1_public1@home1.example>, <tel:+1-312-555-` + "0188>", "", number},
		{"sip:alice@home1.example, tel:" + number, "", number},
		{`"Doe, <tel:` + other + `>" <sips:doe,jane@home1.example;user=ip>`, `"Doe, Jane" ` + tel, number},
		{"<sip:a555010@home1.example>", tel, number},
		{"<sip:anonymous@anonymous.invalid>", tel, number},
		{tel, "<sip:alice@home1.example>", number},

		{"<sip:alice@home1.example>", "", "alice"},
		{"<sip:alice@home1.example>", "<sip:" + number + "@home1.example>", "alice"},
		{"<sip:alice@home1.example>, " + tel, "<tel:" + other + ">", "alice"},
		{`"x, ` + tel + `" <sip:alice@home1.example>`, "", "alice"},
		{`<sip:alice@home1.example>;x="` + tel + `"`, "", "alice"},
		{"<sip:" + other + "@home1.example>", tel, other},
		{"<sip:a" + other + "@home1.example>", tel, other},
		{"<sip:a5550100@home1.example>", tel, "5550100"},
		{"<sip:911@home1.example>", tel, "911"},
		{`"Al\" <sip:` + other + "@home1.example>", `" <sip:alice@home1.example>, ` + tel, other},
		{"<foo:alice@home1.example>", tel, ""},
	} {
		if s := asserting(t, "bob", tc.first, tc.second); s.PAIUser != tc.want || s.FromIsPAIName {
			t.Errorf("%s / %s: asserted %q, From is the name %v, want %q", tc.first, tc.second, s.PAIUser, s.FromIsPAIName, tc.want)
		}
	}
	// From can show the name. 911 is not the name a911.
	for from, first := range map[string]string{"Alice": "alice", "user1_public1": "user1_public1", "bob": "", "911": "", "11": ""} {
		for _, name := range []string{"alice", "user1_public1", "a911"} {
			s := asserting(t, from, "<sip:"+name+"@home1.example>", tel)
			if want := name == first; s.FromIsPAIName != want || s.PAIUser != number {
				t.Errorf("From %s, asserted name %s: From is the name %v, asserted %q", from, name, s.FromIsPAIName, s.PAIUser)
			}
		}
	}
}

// The Kamailio and OpenSIPS adapters send two headers as one value when their
// patterns match, and else only the first header. In one value Falcon can not see
// where the first header ended, so a broken display name would hide both.
func TestAdaptersSendTwoAssertedHeaders(t *testing.T) {
	const number, other = "+1312" + "5550188", "+1415" + "5550100"
	const alice, tel, pipe = "<sip:alice@home1.example>", "<tel:" + number + ">", `"Pipe 5" Co" `
	for _, file := range []string{"kamailio/falcon.cfg", "kamailio/falcon_async.cfg", "opensips/falcon.cfg", "opensips/falcon_async.cfg"} {
		cfg, err := os.ReadFile("../../adapters/" + file)
		if err != nil {
			t.Fatal(err)
		}
		m := regexp.MustCompile(`P-Asserted-Identity\S* =~ '(.+)'`).FindAllSubmatch(cfg, -1)
		if len(m) != 2 {
			t.Fatalf("%s: %d patterns, want one for each header", file, len(m))
		}
		// Both switches ignore the case.
		name, second := regexp.MustCompile("(?i)"+string(m[0][1])), regexp.MustCompile("(?i)"+string(m[1][1]))
		for _, tc := range []struct{ first, second, want string }{
			{`"Doe, \"Al\" <tel:` + other + `>" ` + alice, `"Doe, Al" ` + tel, number},
			{"SIP:alice@home1.example;user=ip", "TEL:" + number, "alice"},
			{"sip:alice@home1.example", "tel:" + number, number},
			{pipe + alice, tel, "alice"},
			{alice, pipe + tel, "alice"},
			{"<sip:u" + other[1:] + "@home1.example>", pipe + tel, other},
			{`"Al\" <sip:` + other + "@home1.example>", `" ` + alice + ", " + tel, other},
			{"<sip:" + other + "@home1.example>", `"x`, other},
			{alice + ", <tel:" + other + ">", tel, other},
			{alice, "<tel:@>", "alice"},
		} {
			value := tc.first
			if name.MatchString(tc.first) && second.MatchString(tc.second) {
				value += "," + tc.second
			}
			if got := asserting(t, "bob", value, "").PAIUser; got != tc.want {
				t.Errorf("%s: %s / %s: asserted %q, want %q", file, tc.first, tc.second, got, tc.want)
			}
		}
	}
}

// asserting reads a call with one or two P-Asserted-Identity headers.
func asserting(t *testing.T, from, first, second string) Snapshot {
	t.Helper()
	raw := "INVITE sip:10.0.0.9 SIP/2.0\r\nFrom: <sip:" + from + "@10.0.0.5>;tag=1\r\nP-Asserted-Identity: " + first + "\r\n"
	if second != "" {
		raw += "P-Asserted-Identity: " + second + "\r\n"
	}
	m, err := Parse(raw + "\r\n")
	if err != nil {
		t.Fatal(err)
	}
	return SnapshotFrom(m, "10.0.0.5")
}

// A URI with a host and no user part names no caller. The called side keeps
// that text, because the telemetry redaction looks for it.
func TestCallerWithoutAUserPart(t *testing.T) {
	for uri, want := range map[string]string{
		`"anonymous" <sip:10.0.0.5>;tag=1`:      "",
		"<sip:203.0.113.14:5060>;tag=1":         "",
		"<sip:[2001:db8::5]>;tag=1":             "",
		"<sip:[::1]>;tag=1":                     "",
		"<sips:gw1.carrier.example>;tag=1":      "",
		"<sip:gw.carrier.example;isup-oli=0>":   "",
		"<sip:localhost:5060>":                  "",
		"sip:10.0.0.5;tag=1":                    "",
		"<sip:+13125550188>;tag=1":              "+13125550188",
		"<sip:+1.312.555.0188;user=phone>":      "+13125550188",
		"<sip:+13125550188?Subject=a.b>":        "+13125550188",
		"<tel:+13125550188;phone-context=a.b>":  "+13125550188",
		"<tel:49.30.12.34>":                     "+49301234",
		"<sip:alice>;tag=1":                     "alice",
		"<sip:+13125550188@10.0.0.5>;tag=1":     "+13125550188",
		"<sip:anonymous;phone-context=a.b@c.d>": "anonymous",
		"<sip:%2B13125550188@10.0.0.5>;tag=1":   "+13125550188",
		"<sip:+13125550188:pw12@10.0.0.5>":      "+13125550188",
		"<sip:alice:+13125550188@10.0.0.5>":     "alice",
	} {
		m, err := Parse("INVITE sip:10.0.0.9 SIP/2.0\r\nFrom: " + uri + "\r\nTo: <sip:pbx.example>\r\nP-Asserted-Identity: " + uri + "\r\nRemote-Party-ID: " + uri + "\r\n\r\n")
		if err != nil {
			t.Fatal(err)
		}
		s := SnapshotFrom(m, "10.0.0.5")
		if s.FromUser != want || s.PAIUser != want || s.RPIDUser != want {
			t.Errorf("%s: From %q, asserted %q, party %q, want %q", uri, s.FromUser, s.PAIUser, s.RPIDUser, want)
		}
		if s.ToUser != "pbx.example" {
			t.Errorf("%s: To %q", uri, s.ToUser)
		}
	}
}

// Remote-Party-ID names the calling or the called party. A gateway can send one
// of each, in any order, in two headers or in one with a comma.
func TestRemotePartyIDOfTheCalledParty(t *testing.T) {
	const calling, called = "+1312" + "5550188", "+1415" + "5550100"
	header := func(number, params string) string {
		return "Remote-Party-ID: <sip:" + number + "@10.0.0.5>" + params + "\r\n"
	}
	named := func(name, number, params string) string {
		return "Remote-Party-ID: " + name + " <sip:" + number + "@10.0.0.5>" + params + "\r\n"
	}
	rows := map[string]string{
		header(calling, ";party=calling;privacy=full") + header(called, ";party=called;npi=1"): calling,
		header(called, ";npi=1;Party=Called") + header(calling, ";party=calling"):              calling,
		header(calling, ";screen=yes"):  calling,
		header(called, ";party=called"): "",
		"":                              "",
		"Remote-Party-ID:\r\n" + header(calling, ""):                                                 calling,
		header(calling, ";party=calling;privacy=full, <sip:"+called+"@10.0.0.5>;party=called;npi=1"): calling,
		header(called, `;party=called, "Doe, Jane" <sip:`+calling+"@10.0.0.5>;party=calling"):        calling,
		header(called, ";party=called, <sip:"+called+"@10.0.0.5>;party=called"):                      "",
		header(called, ";party=called, ,") + header(calling, ""):                                     calling,
		// Only the parameter behind the address says which party it is.
		named(`"party=called"`, calling, ";party=calling"):                                         calling,
		named(`"a\";party=called"`, calling, ";screen=no, <sip:"+called+"@10.0.0.5>;party=called"): calling,
		"Remote-Party-ID: <sip:" + calling + "@10.0.0.5;party=called;user=phone>;screen=no\r\n":    calling,
		header(calling, ";party=called-name"):                                                      calling,
		header(calling, `;x-party=called;note="a, b;party=called"`):                                calling,
		header(calling, `;note="a\";party=called"`):                                                calling,
		header(called, ";party = called") + header(calling, ""):                                    calling,
		header(called, `;screen=no;party="called"`):                                                "",
		header(called, ";party=called;info=<x>") + header(calling, ""):                             calling,
		// A URI without <>.
		"Remote-Party-ID: sip:" + called + "@10.0.0.5;party=called\r\n" + header(calling, ""):                         calling,
		"Remote-Party-ID: sip:" + called + "@10.0.0.5;party=called, sip:" + calling + "@10.0.0.5;party=calling\r\n":   calling,
		"Remote-Party-ID: sip:" + calling + "@10.0.0.5;party=calling, <sip:" + called + "@10.0.0.5>;party=called\r\n": calling,
		"Remote-Party-ID: sip:" + calling + "@10.0.0.5, <sip:" + called + "@10.0.0.5>;party=called\r\n":               calling,
		"Remote-Party-ID: <sip:1312,5550188@10.0.0.5>;party=calling\r\n":                                              calling,
		// A quote or a < that does not close, as in the name 5" TV.
		named(`"5" TV"`, called, ";party=called"):                                              "",
		named(`"5" TV"`, called, ";party=called;info=<x>") + header(calling, ";party=calling"): calling,
		header(called, `;party=called, "5" TV" <sip:`+calling+"@10.0.0.5>;party=calling"):      calling,
		header(calling, `;party=calling, "5" TV" <sip:`+called+"@10.0.0.5>;party=called"):      calling,
		named(`"x>;party=called;" 5"`, calling, ";party=calling"):                              calling,
		header(called, `;note="a;party=called`) + header(calling, ""):                          calling,
		header(called, `;party=called;note="a`) + header(calling, ""):                          calling,
		"Remote-Party-ID: <sip:" + called + "@10.0.0.5;party=called\r\n" + header(calling, ""): calling,
		// A name in front of a URI without <> is no form of SIP. The list is not read.
		"Remote-Party-ID: Bob sip:" + called + "@10.0.0.5;party=called, <sip:" + calling + "@10.0.0.5>;party=calling\r\n": "",
	}
	const caller, callee, bare = "<sip:" + calling + "@10.0.0.5>", "<sip:" + called + "@10.0.0.5>", "sip:" + called + "@10.0.0.5"
	// Each of these has the caller, whatever the next header says.
	for _, value := range []string{
		"Hotel:5, Lobby " + caller + ";party=calling",
		"Ext: 101, Main " + caller + ";party=calling",
		"Hotel 5:2, Lobby " + caller + ";party=calling",
		`Hotel:5 "Bob", Jr ` + caller + ";party=calling",
		"Hotel:5, Lobby " + caller + ";party=calling, " + callee + ";party=called",
		"Smith, Bob; party=called " + caller + ";party=calling",
		`"5" TV" <sip:` + calling + "@10.0.0.5;party=called;user=phone>;party=calling",
		`"a;party=called;" <sip:` + calling + "@10.0.0.5",
		"Bob;party=called; <sip:" + calling + "@10.0.0.5",
		`"<sip:5@x>;party=called" ` + caller + ";party=calling",
		callee + `;party=called, , "Bob" ` + caller + ";party=calling",
		callee + ";party=called, " + bare + ";party=called, " + caller + ";party=calling",
		"Smith, Bob; Sons " + callee + ";party=called, " + caller + ";party=calling",
		"<sip:" + called + `@10.0.0.5;x=">;party=called, ` + caller + ";party=calling",
		"sip:1415,5550100@10.0.0.5;party=called, " + caller + ";party=calling",
		callee + ";note=a,b;party=called, " + caller + ";party=calling",
		bare + ":5060;party=called, " + caller + ";party=calling",
		"sip:" + called + "@[2001:db8::5]:5060;party=called, " + caller + ";party=calling",
		"tel:" + called + ";phone-context=+1;party=called, <tel:" + calling + ">;party=calling",
		bare + ";info=<x>;party=called, " + caller + ";party=calling",
		bare + `;note="a, b";party=called, ` + caller + ";party=calling",
	} {
		rows["Remote-Party-ID: "+value+"\r\n"] = calling
		rows["Remote-Party-ID: "+value+"\r\n"+header(called, "")] = calling
	}
	// Each of these is about the called party only, so the next header counts.
	for _, value := range []string{
		"Hotel:5 " + callee + ";party=called",
		"Hotel:5, Lobby " + callee + ";party=called",
		"Smith, Bob; Sons " + callee + ";party=called",
		"sip:fake@x " + callee + ";party=called",
		`CORP\bob ` + callee + ";party=called",
		`"a\\" ` + callee + ";party=called",
		`"a\\\" ` + callee + ";party=called",
		callee + ";party=called, ,",
		callee + ";party=called>",
		callee + ";note=a,b;party=called",
		callee + ";info=<x;party=called",
		callee + ";info=<x;party=called;y=<z>",
		callee + ";info=<x;party=called, " + caller + ";party=calling",
		"<sip:" + called + "@10.0.0.5;party=called;info=<x>",
		callee + `;info=<a">;party=called;b=<c">`,
		"<sip:" + called + `@10.0.0.5;x=">;party=called;y=">"`,
		"<sip:" + called + `@10.0.0.5;x="1">;party=called`,
		`"Bob" <sip:` + called + "@10.0.0.5;party=called",
		`"Bob\" ` + callee + ";party=called,",
		`"5" TV" ` + callee + ";party=called,",
		`"5" TV" ` + callee + `;party="called"`,
		`"5" TV" ` + callee + `;party=called;note="x"`,
		`"5" TV" ` + callee + `;party=called;screen="yes"`,
		`"5" TV" ` + callee + `;note="x";party=called`,
		"Bob " + bare + ";party=called",
		"sip:1415,5550100@10.0.0.5;party=called",
	} {
		rows["Remote-Party-ID: "+value+"\r\n"] = ""
		rows["Remote-Party-ID: "+value+"\r\n"+header(calling, "")] = calling
	}
	for headers, want := range rows {
		m, err := Parse("INVITE sip:10.0.0.9 SIP/2.0\r\n" + headers + "\r\n")
		if err != nil {
			t.Fatal(err)
		}
		if got := SnapshotFrom(m, "10.0.0.5").RPIDUser; got != want {
			t.Errorf("%q: party %q, want %q", headers, got, want)
		}
	}
}

// Only ten plain digits get a 1, and only when the call has the number with it.
// Every other spelling of a number abroad stays what it is.
func TestCallersTenDigits(t *testing.T) {
	const full = "+13125550188"
	for header, short := range map[string]bool{
		"<sip:3125550188@ex>;tag=1":                              true,
		"sip:3125550188@ex;tag=1":                                true,
		"<sip:3125550188>":                                       true,
		"<tel:3125550188;cpc=ordinary>":                          true,
		`"Bob" <sip:3125550188;verstat=No-TN-Validation@ex;x=y>`: true,
		"<sip:+3125550188@ex>":                                   false,
		"<sip:003125550188@ex>":                                  false,
		"<sip:0113125550188@ex>":                                 false,
		"<sip:(+31)25550188@ex>":                                 false,
		"<sip:(00)3125550188@ex>":                                false,
		"<sip:%2B3125550188@ex>":                                 false,
		"<sip:3125550188:x@ex>":                                  false,
		"<sip:31255501880@ex>":                                   false,
		"<sip:3125550199@ex>":                                    false,
		"<tel:3125550188;phone-context=+44>":                     false,
		"<sip:3125550188;Phone-Context=+44@ex;user=phone>":       false,
		"tel:3125550188;phone-context=+44":                       false,
		"<tel:3125550188;phone-context=+1>":                      true,
		"tel:3125550188;phone-context=+1;tag=1":                  true,
		"<sip:3125550188;Phone-Context=+1@ex;user=phone>":        true,
		"<tel:3125550188;phone-context=+1264>":                   false,
		"<sip:3125550188@ex>;phone-context=+44":                  false,
		"<sip:3125550188;x=a,b;phone-context=+44@ex>":            false,
		"<tel:3125550188;phone-context=+1;phone-context=+44>":    false,
		"<sip:3125550188@ex>, <tel:1;phone-context=+44>":         true,
		"<tel:3125550188;phone-context=+44>, <sip:3125550188@x>": false,
		"<sip:anonymous@ex>":                                     false,
	} {
		m, err := Parse("INVITE sip:x@ex SIP/2.0\r\nFrom: " + header + "\r\nP-Asserted-Identity: " + header + "\r\nRemote-Party-ID: " + header + "\r\n\r\n")
		if err != nil {
			t.Fatal(err)
		}
		s := SnapshotFrom(m, "10.0.0.5")
		if from, asserted, party := s.Callers(); from != s.FromUser || asserted != s.FromUser || party != s.FromUser {
			t.Errorf("%s without the full number: %q, %q, %q", header, from, asserted, party)
		}
		want := s.FromUser
		if short {
			want = full
		}
		s.Identity.OrigTN = full
		if from, asserted, party := s.Callers(); from != want || asserted != want || party != want {
			t.Errorf("%s: %q, %q, %q, want %q", header, from, asserted, party, want)
		}
	}

	// A signature can name the ten digits as they are, for example +47 22345678.
	norway := Snapshot{FromRaw: "<sip:4722345678@ex>", FromUser: "+4722345678", PAIUser: "+14722345678", Identity: Identity{OrigTN: "+4722345678"}}
	if from, _, _ := norway.Callers(); from != norway.FromUser {
		t.Errorf("signed as sent: %q", from)
	}

	// No area code or exchange starts with 0 or 1.
	for _, ten := range []string{"0199001234", "1199001234", "3120550188", "3121550188"} {
		s := Snapshot{FromRaw: "<sip:" + ten + "@ex>", FromUser: "+" + ten, Identity: Identity{OrigTN: "+1" + ten}}
		if from, _, _ := s.Callers(); from != s.FromUser {
			t.Errorf("%s: %q", ten, from)
		}
	}
}
