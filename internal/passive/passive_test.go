package passive

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/callerapi/falcon/internal/risk"
)

var (
	customer = netip.MustParseAddr("203.0.113.7")
	sw       = netip.MustParseAddr("198.51.100.1")
	vendor   = netip.MustParseAddr("192.0.2.9")
	t0       = time.Unix(1_797_900_000, 0)
)

const (
	caller = "+1646555" + "0100"
	callee = "+1415555" + "0123"
)

func hep(src, dst netip.Addr, sip string) []byte {
	chunk := func(b []byte, kind uint16, v []byte) []byte {
		b = binary.BigEndian.AppendUint16(b, 0)
		b = binary.BigEndian.AppendUint16(b, kind)
		b = binary.BigEndian.AppendUint16(b, uint16(len(v)+6))
		return append(b, v...)
	}
	b := []byte("HEP3\x00\x00")
	b = chunk(b, chunkSrc4, src.AsSlice())
	b = chunk(b, chunkDst4, dst.AsSlice())
	b = chunk(b, chunkProto, []byte{protoSIP})
	b = chunk(b, chunkPayload, []byte(sip))
	binary.BigEndian.PutUint16(b[4:], uint16(len(b)))
	return b
}

func msg(start, id, cseq, extra string) string {
	tag := ""
	if start[:3] == "SIP" || start[:3] == "BYE" {
		tag = ";tag=b"
	}
	return fmt.Sprintf("%s\r\nVia: SIP/2.0/UDP x\r\nf: \"A <b>\" <sip:%s@h>;tag=a\r\nTo: <sip:%s@h>%s\r\nCall-ID: %s\r\nCSeq: 1 %s\r\n%s\r\n", start, caller, callee, tag, id, cseq, extra)
}

type step struct {
	src, dst netip.Addr
	after    time.Duration
	sip      string
}

func packet(t testing.TB, src, dst netip.Addr, at time.Time, sip string) Packet {
	t.Helper()
	p, err := DecodeHEP(hep(src, dst, sip))
	if err != nil {
		t.Fatal(err)
	}
	p.At = at
	return p
}

func play(t *testing.T, steps ...step) []risk.Call {
	t.Helper()
	var got []risk.Call
	tr := NewTracker([]netip.Prefix{netip.PrefixFrom(sw, 32)}, func(c risk.Call) { got = append(got, c) })
	for _, s := range steps {
		tr.Handle(packet(t, s.src, s.dst, t0.Add(s.after), s.sip))
	}
	if n := tr.Open(); n != 0 {
		t.Errorf("%d calls left open", n)
	}
	for i := range tr.shard {
		if n := len(tr.shard[i].byPair); n != 0 {
			t.Errorf("%d pairs left", n)
		}
	}
	return got
}

const invite = "INVITE sip:x@h SIP/2.0"

// second is the same message with the next CSeq number.
func second(sip string) string { return strings.Replace(sip, "CSeq: 1", "CSeq: 2", 1) }

func TestAnsweredCallWithCredentials(t *testing.T) {
	got := play(t,
		step{customer, sw, 0, msg(invite, "1", "INVITE", "")},
		step{sw, customer, 1, msg("SIP/2.0 407 Proxy Authentication Required", "1", "INVITE", "")},
		step{customer, sw, 2, msg(invite, "1", "INVITE", "")},
		step{sw, vendor, 3, msg(invite, "v1", "INVITE", "")},
		step{vendor, sw, 4, msg("SIP/2.0 200 OK", "v1", "INVITE", "")},
		step{sw, customer, 2 * time.Second, msg("SIP/2.0 200 OK", "1", "INVITE", "")},
		step{customer, sw, 7 * time.Second, msg("BYE sip:x@h SIP/2.0", "1", "BYE", "")},
		step{sw, customer, 7 * time.Second, msg("SIP/2.0 200 OK", "1", "BYE", "")},
	)
	if len(got) != 1 {
		t.Fatalf("%d calls", len(got))
	}
	c := got[0]
	if !c.Answered || c.Seconds != 5 || c.Customer != customer.String() || c.From != caller || c.To != callee || !c.Start.Equal(t0) || !c.At.Equal(t0.Add(7*time.Second)) {
		t.Errorf("%+v", c)
	}
}

// The vendor says 603 Network Blocked, and the switch tells the customer 503.
// The reason must survive, on a B2BUA and on a proxy that keeps the Call-ID.
func TestVendorRefusalReachesTheCustomersCall(t *testing.T) {
	for _, leg := range []string{"new-id", "1"} {
		for _, refusal := range []string{"SIP/2.0 603 Network Blocked", "SIP/2.0 608 Rejected"} {
			got := play(t,
				step{customer, sw, 0, msg(invite, "1", "INVITE", "")},
				step{sw, vendor, 1, msg(invite, leg, "INVITE", "")},
				step{vendor, sw, 2, msg(refusal, leg, "INVITE", "")},
				step{sw, customer, 3, msg("SIP/2.0 503 Service Unavailable", "1", "INVITE", "")},
			)
			if len(got) != 1 || !got[0].Blocked || got[0].Answered {
				t.Errorf("%s on leg %s: %+v", refusal, leg, got)
			}
		}
	}
}

// A gateway writes its own address in From when a call shows no caller ID. Read
// as a number, 198.51.100.20 is one that can not exist.
func TestAddressInFromIsNoCaller(t *testing.T) {
	for from, want := range map[string]string{
		"<sip:198.51.100.20>;tag=a":                               "",
		`"a@b" <sip:198.51.100.20:5060>;tag=a`:                    "",
		"<sip:[::1]:5060;transport=tcp>;tag=a":                    "",
		"<sips:gw1.carrier.example>;tag=a":                        "",
		"<sip:a-gateway-with-a-name-over-32-bytes.example>;tag=a": "",
		"<sip:anonymous@198.51.100.20>;tag=a":                     "anonymous",
		"<sip:198.51.100.20@pbx.example>;tag=a":                   "198.51.100.20",
		"<sip:" + caller + ">;tag=a":                              caller,
		"<TEL:49.30.12.34>;tag=a":                                 "49.30.12.34",
		"<sip:alice>;tag=a":                                       "alice",
	} {
		sip := strings.Replace(msg(invite, "1", "INVITE", ""), fmt.Sprintf("\"A <b>\" <sip:%s@h>;tag=a", caller), from, 1)
		sip = strings.Replace(sip, "<sip:"+callee+"@h>", "<sip:192.0.2.9>", 1)
		m, ok := parse([]byte(sip))
		if !ok || string(m.from) != want || string(m.to) != "192.0.2.9" {
			t.Errorf("%s: from %q, want %q, to %q", from, m.from, want, m.to)
		}
	}

	// All calls of this customer hide the caller ID. That is no made-up number.
	e := risk.New()
	tr := NewTracker([]netip.Prefix{netip.PrefixFrom(sw, 32)}, e.Add)
	now := time.Now()
	for i := range 2 * risk.MinCalls {
		id := fmt.Sprint(i)
		for _, s := range []string{msg(invite, id, "INVITE", ""), msg("BYE sip:x@h SIP/2.0", id, "BYE", "")} {
			tr.Handle(packet(t, customer, sw, now, strings.Replace(s, "sip:"+caller+"@h", "sip:198.51.100.20", 1)))
		}
	}
	got := e.Results(now)
	if len(got) != 1 || got[0].Calls != 2*risk.MinCalls {
		t.Fatalf("%+v", got)
	}
	for _, r := range got[0].Reasons {
		if r.Family == "identity" {
			t.Errorf("%+v", r)
		}
	}
}

func TestWhatARefusalMeans(t *testing.T) {
	for _, c := range []struct {
		line, extra         string
		blocked, unassigned bool
	}{
		{"SIP/2.0 603 Decline", "", false, false},
		{"SIP/2.0 603 Decline", "Reason: SIP;cause=603;text=\"v=analytics1;url=https://x\";location=RLN\r\n", true, false},
		{"SIP/2.0 603 Decline", "Reason: SIP;cause=603;text=\"V=Analytics1\"\r\nReason: Q.850;cause=21\r\n", true, false},
		{"SIP/2.0 503 Service Unavailable", "Reason: SIP;cause=603;text=\"Network Blocked\"\r\n", true, false},
		{"SIP/2.0 503 Service Unavailable", "Reason: Q.850;cause=34\r\n", false, false},
		{"SIP/2.0 404 Not Found", "", false, true},
		{"SIP/2.0 486 Busy Here", "", false, false},
	} {
		got := play(t, step{customer, sw, 0, msg(invite, "1", "INVITE", "")}, step{sw, customer, 1, msg(c.line, "1", "INVITE", c.extra)})
		if len(got) != 1 || got[0].Blocked != c.blocked || got[0].Unassigned != c.unassigned {
			t.Errorf("%s %s: %+v", c.line, c.extra, got)
		}
	}
}

// The first vendor does not know the number and the second one says it is busy.
// A refusal of anything but the INVITE says nothing about the call.
func TestLaterAnswersOfAVendor(t *testing.T) {
	for name, c := range map[string]struct {
		last, method string
		unassigned   bool
	}{
		"busy at the second vendor": {"SIP/2.0 486 Busy Here", "INVITE", false},
		"no route at the second":    {"SIP/2.0 503 Service Unavailable", "INVITE", true},
		"a refused CANCEL":          {"SIP/2.0 608 Rejected", "CANCEL", true},
	} {
		got := play(t,
			step{customer, sw, 0, msg(invite, "1", "INVITE", "")},
			step{vendor, sw, 1, msg("SIP/2.0 404 Not Found", "v1", "INVITE", "")},
			step{vendor, sw, 2, msg(c.last, "v2", c.method, "")},
			step{sw, customer, 3, msg("SIP/2.0 503 Service Unavailable", "1", "INVITE", "")},
		)
		if len(got) != 1 || got[0].Unassigned != c.unassigned || got[0].Blocked {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// Two customers send a call with the same two numbers at the same moment. The
// refusal is about the numbers, so both have it, also when one ends first.
func TestOnePairOfNumbersFromTwoCustomers(t *testing.T) {
	other := netip.MustParseAddr("203.0.113.8")
	failed := "SIP/2.0 503 Service Unavailable"
	for _, first := range []string{"1", "2"} {
		from, second := map[string]netip.Addr{"1": customer, "2": other}, map[string]string{"1": "2", "2": "1"}[first]
		got := play(t,
			step{customer, sw, 0, msg(invite, "1", "INVITE", "")},
			step{other, sw, 1, msg(invite, "2", "INVITE", "")},
			// The vendor leg writes the called number with dashes.
			step{vendor, sw, 2, strings.Replace(msg("SIP/2.0 404 Not Found", "v", "INVITE", ""), callee, callee[:5]+"-"+callee[5:8]+"-"+callee[8:], 1)},
			step{sw, from[first], 3, msg(failed, first, "INVITE", "")},
			step{vendor, sw, 4, msg("SIP/2.0 608 Rejected", "w", "INVITE", "")},
			step{sw, from[second], 5, msg(failed, second, "INVITE", "")},
		)
		if len(got) != 2 || !got[0].Unassigned || got[0].Blocked || !got[1].Unassigned || !got[1].Blocked {
			t.Errorf("call %s ends first: %+v", first, got)
		}
	}
}

// The caller gives up at the moment the other side answers. The CANCEL has no
// effect then, and the BYE ends the call.
func TestCancelThatCrossesTheAnswer(t *testing.T) {
	got := play(t,
		step{customer, sw, 0, msg(invite, "1", "INVITE", "")},
		step{customer, sw, 9 * time.Second, msg("CANCEL sip:x@h SIP/2.0", "1", "CANCEL", "")},
		step{sw, customer, 9 * time.Second, msg("SIP/2.0 200 OK", "1", "INVITE", "")},
		step{customer, sw, 10 * time.Second, msg("BYE sip:x@h SIP/2.0", "1", "BYE", "")},
	)
	if len(got) != 1 || !got[0].Answered || got[0].Seconds != 1 {
		t.Errorf("%+v", got)
	}
}

// A scanner gets 401 and never sends the INVITE again. Its calls must not fill
// the table for as long as a phone can ring. A phone that does send it again can.
func TestAChallengeNobodyAnswersIsClosedSoon(t *testing.T) {
	for _, again := range []bool{false, true} {
		var got []risk.Call
		tr := NewTracker([]netip.Prefix{netip.PrefixFrom(sw, 32)}, func(c risk.Call) { got = append(got, c) })
		tr.Handle(packet(t, customer, sw, t0, msg(invite, "1", "INVITE", "")))
		tr.Handle(packet(t, sw, customer, t0, msg("SIP/2.0 401 Unauthorized", "1", "INVITE", "")))
		tr.Sweep(t0.Add(quietMax))
		if tr.Open() != 1 {
			t.Fatal("closed too early")
		}
		if again {
			tr.Handle(packet(t, customer, sw, t0, msg(invite, "1", "INVITE", "")))
		}
		tr.Sweep(t0.Add(quietMax + time.Second))
		if want := map[bool]int{true: 1}[again]; tr.Open() != want || len(got) != 1-want {
			t.Errorf("sent again %v: %d open, %+v", again, tr.Open(), got)
		}
	}
}

// The switch sends the 401 again when the ACK is lost. The phone has sent its
// credentials by then, and it can ring for longer than quietMax.
func TestALateCopyOfTheChallenge(t *testing.T) {
	var got []risk.Call
	tr := NewTracker([]netip.Prefix{netip.PrefixFrom(sw, 32)}, func(c risk.Call) { got = append(got, c) })
	tr.Handle(packet(t, customer, sw, t0, msg(invite, "1", "INVITE", "")))
	tr.Handle(packet(t, sw, customer, t0, msg("SIP/2.0 401 Unauthorized", "1", "INVITE", "")))
	tr.Handle(packet(t, customer, sw, t0, second(msg(invite, "1", "INVITE", ""))))
	tr.Handle(packet(t, sw, customer, t0.Add(time.Second), msg("SIP/2.0 401 Unauthorized", "1", "INVITE", "")))
	tr.Sweep(t0.Add(time.Minute))
	tr.Handle(packet(t, sw, customer, t0.Add(70*time.Second), second(msg("SIP/2.0 200 OK", "1", "INVITE", ""))))
	tr.Handle(packet(t, customer, sw, t0.Add(80*time.Second), msg("BYE sip:x@h SIP/2.0", "1", "BYE", "")))
	if len(got) != 1 || !got[0].Answered || got[0].Seconds != 10 {
		t.Errorf("%+v", got)
	}
	// Credentials can be wrong, and then nobody comes back.
	tr.Handle(packet(t, customer, sw, t0, msg(invite, "2", "INVITE", "")))
	tr.Handle(packet(t, sw, customer, t0, msg("SIP/2.0 407 Proxy Authentication Required", "2", "INVITE", "")))
	tr.Handle(packet(t, customer, sw, t0, second(msg(invite, "2", "INVITE", ""))))
	tr.Handle(packet(t, sw, customer, t0, second(msg("SIP/2.0 407 Proxy Authentication Required", "2", "INVITE", ""))))
	if tr.Sweep(t0.Add(quietMax + time.Second)); tr.Open() != 0 {
		t.Error("still open")
	}
}

// Copies can come in the wrong order, and some phones keep the CSeq number when
// they send their credentials. A phone that rings is no failed call then, and one
// that gave up is not open for as long as a phone can ring.
func TestCopiesInTheWrongOrder(t *testing.T) {
	first, no := msg(invite, "1", "INVITE", ""), msg("SIP/2.0 401 Unauthorized", "1", "INVITE", "")
	ringing, cancel := msg("SIP/2.0 180 Ringing", "1", "INVITE", ""), msg("CANCEL sip:x@h SIP/2.0", "1", "CANCEL", "")
	trying := msg("SIP/2.0 100 Trying", "1", "INVITE", "")
	for name, c := range map[string]struct {
		sip   []string
		rings bool
	}{
		"the first INVITE and its 401 after the second":  {[]string{first, no, second(first), first, no}, true},
		"the first INVITE after the second 401":          {[]string{first, no, second(first), second(no), first}, false},
		"the first INVITE after the second and a CANCEL": {[]string{first, no, second(first), first, second(cancel)}, false},
		"one number, the 401 again before it rings":      {[]string{first, no, first, no, ringing}, true},
		"one number, the 401 again while it rings":       {[]string{first, no, first, ringing, no}, true},
		"it rings and the caller gives up":               {[]string{first, ringing, cancel}, false},
		"the switch tries, and then it wants a password": {[]string{first, trying, no}, false},
		"it rings, then the credentials are wrong":       {[]string{first, ringing, no, second(first), second(no)}, false},
	} {
		var got []risk.Call
		tr := NewTracker([]netip.Prefix{netip.PrefixFrom(sw, 32)}, func(c risk.Call) { got = append(got, c) })
		for _, sip := range c.sip {
			src, dst := customer, sw
			if strings.HasPrefix(sip, "SIP") {
				src, dst = sw, customer
			}
			tr.Handle(packet(t, src, dst, t0, sip))
		}
		tr.Sweep(t0.Add(quietMax + time.Second))
		if open := tr.Open() == 1; open != c.rings {
			t.Errorf("%s: open %v, %+v", name, open, got)
		}
	}
}

// Two callers with a name and no number ring the same phone. What a vendor says
// about one call is not about the other. A hidden caller can have another word on
// the vendor leg, or only an address.
func TestNamesAreNotOneCaller(t *testing.T) {
	other := netip.MustParseAddr("203.0.113.8")
	from := func(name, sip string) string {
		return strings.Replace(sip, "<sip:"+caller+"@h>", "<sip:"+name+">", 1)
	}
	for _, x := range []struct {
		one, two, leg string
		want          [2]bool
	}{
		{"alice@h", "bob@h", "alice@v", [2]bool{true, false}},
		{"1001@h", "1002@h", "1002@v", [2]bool{false, true}},
		{"line7@h", "desk7@h", "line7@v", [2]bool{true, false}},
		{"198.51.100.20", "bob@h", "Anonymous@anonymous.invalid", [2]bool{true, false}},
	} {
		got := play(t,
			step{customer, sw, 0, from(x.one, msg(invite, "1", "INVITE", ""))},
			step{other, sw, 1, from(x.two, msg(invite, "2", "INVITE", ""))},
			step{vendor, sw, 2, from(x.leg, msg("SIP/2.0 608 Rejected", "v", "INVITE", ""))},
			step{sw, customer, 3, msg("SIP/2.0 503 Service Unavailable", "1", "INVITE", "")},
			step{sw, other, 4, msg("SIP/2.0 503 Service Unavailable", "2", "INVITE", "")},
		)
		if len(got) != 2 || [2]bool{got[0].Blocked, got[1].Blocked} != x.want {
			t.Errorf("%s and %s, refused %s: %+v", x.one, x.two, x.leg, got)
		}
	}
}

// The customer writes its own INVITE, so a name in it proves nothing.
func TestOrigidCountsAndACustomerCanNotNameItself(t *testing.T) {
	claims := base64.RawURLEncoding.EncodeToString([]byte(`{"attest":"A","origid":"de305d54-75b4","iat":1}`))
	// The div PASSporT of a forwarded call comes first and has no origid.
	div := "Identity: e30." + base64.RawURLEncoding.EncodeToString([]byte(`{"div":{"tn":"1"},"iat":1}`)) + ".sig;ppt=div"
	for _, between := range []string{"\r\nIdentity: ", ", "} {
		got := play(t,
			step{customer, sw, 0, msg(invite, "1", "INVITE", "X-Falcon-Customer: acme\r\n"+div+between+"e30."+claims+".sig;info=<https://x>;alg=ES256\r\n")},
			step{sw, customer, 1, msg("SIP/2.0 487 Request Terminated", "1", "INVITE", "")},
		)
		if len(got) != 1 || got[0].Origin != "de305d54-75b4" || got[0].Customer != customer.String() {
			t.Errorf("%q between them: %+v", between, got)
		}
	}
}

func TestLostByeIsClosedBySweep(t *testing.T) {
	var got []risk.Call
	tr := NewTracker([]netip.Prefix{netip.PrefixFrom(sw, 32)}, func(c risk.Call) { got = append(got, c) })
	tr.Handle(packet(t, customer, sw, t0, msg(invite, "1", "INVITE", "")))
	tr.Sweep(t0.Add(time.Minute))
	if len(got) != 0 {
		t.Fatal("closed too early")
	}
	tr.Sweep(t0.Add(ringMax + time.Second))
	if len(got) != 1 || got[0].Answered || tr.Open() != 0 {
		t.Errorf("%+v", got)
	}
	// A call that was answered can take longer than that.
	tr.Handle(packet(t, customer, sw, t0, msg(invite, "2", "INVITE", "")))
	tr.Handle(packet(t, sw, customer, t0, msg("SIP/2.0 200 OK", "2", "INVITE", "")))
	tr.Sweep(t0.Add(talkMax))
	if len(got) != 1 || tr.Open() != 1 {
		t.Fatal("an answered call was closed too early")
	}
	tr.Sweep(t0.Add(talkMax + time.Second))
	if len(got) != 2 || !got[1].Answered || tr.Open() != 0 {
		t.Errorf("%+v", got)
	}
}

// Copies get lost. The answer to the BYE ends the call as well, or it would
// stay open for four hours and then count as four hours of talk.
func TestLostByeEndsWithItsAnswer(t *testing.T) {
	got := play(t,
		step{customer, sw, 0, msg(invite, "1", "INVITE", "")},
		step{sw, customer, time.Second, msg("SIP/2.0 200 OK", "1", "INVITE", "")},
		step{sw, customer, 21 * time.Second, msg("SIP/2.0 200 OK", "1", "BYE", "")},
	)
	if len(got) != 1 || !got[0].Answered || got[0].Seconds != 20 {
		t.Errorf("%+v", got)
	}
}

// A fax offer or a hold is a re-INVITE inside the call. When it is refused
// the call goes on, so it must not end the record after a few seconds.
func TestRefusedReInviteDoesNotEndTheCall(t *testing.T) {
	reinvite := strings.Replace(msg(invite, "1", "INVITE", ""), "@h>\r\nCall-ID", "@h>;tag=b\r\nCall-ID", 1)
	for name, refusal := range map[string][]step{
		"from the far end":  {{sw, customer, 5 * time.Second, reinvite}, {customer, sw, 5 * time.Second, msg("SIP/2.0 488 Not Acceptable Here", "1", "INVITE", "")}},
		"from the customer": {{customer, sw, 5 * time.Second, reinvite}, {sw, customer, 5 * time.Second, msg("SIP/2.0 491 Request Pending", "1", "INVITE", "")}},
	} {
		steps := append([]step{
			{customer, sw, 0, msg(invite, "1", "INVITE", "")},
			{sw, customer, 2 * time.Second, msg("SIP/2.0 200 OK", "1", "INVITE", "")},
		}, refusal...)
		steps = append(steps, step{customer, sw, 62 * time.Second, msg("BYE sip:x@h SIP/2.0", "1", "BYE", "")})
		if got := play(t, steps...); len(got) != 1 || !got[0].Answered || got[0].Seconds != 60 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// 422 asks for a longer session timer. The phone sends the INVITE again with
// the same Call-ID, like after 407, and that is one call.
func TestSessionTimerAnswerIsNotAFailedCall(t *testing.T) {
	got := play(t,
		step{customer, sw, 0, msg(invite, "1", "INVITE", "")},
		step{sw, customer, 0, msg("SIP/2.0 422 Session Interval Too Small", "1", "INVITE", "")},
		step{customer, sw, time.Second, msg(invite, "1", "INVITE", "")},
		step{sw, customer, 2 * time.Second, msg("SIP/2.0 200 OK", "1", "INVITE", "")},
		step{customer, sw, 12 * time.Second, msg("BYE sip:x@h SIP/2.0", "1", "BYE", "")},
	)
	if len(got) != 1 || !got[0].Answered || got[0].Seconds != 10 {
		t.Errorf("%+v", got)
	}
}

func TestListenerUsesItsOwnClockAndPeers(t *testing.T) {
	var got []risk.Call
	tr := NewTracker([]netip.Prefix{netip.PrefixFrom(sw, 32)}, func(c risk.Call) { got = append(got, c) })
	l := Listener{Peers: []netip.Prefix{netip.PrefixFrom(sw, 32)}, Key: "k", Tracker: tr}
	long := strings.ReplaceAll(msg(invite, "1", "INVITE", ""), caller, strings.Repeat("9", 20_000))
	withKey := func(sip string) []byte {
		// Chunk 9 carries a stale 1999 timestamp; Falcon must ignore it.
		b := append(hep(customer, sw, sip), 0, 0, 0, 9, 0, 10, 0x38, 0, 0, 0, 0, 0, 0, chunkKey, 0, 7, 'k')
		binary.BigEndian.PutUint16(b[4:], uint16(len(b)))
		return b
	}
	l.handle(withKey(long), vendor)         // not a peer
	l.handle(hep(customer, sw, long), sw)   // no key
	l.handle([]byte("OPTIONS sip:x@h"), sw) // not HEP
	if s := l.Stats(); s["refused"] != 2 || s["not_sip"] != 1 || s["open_calls"] != 0 {
		t.Fatalf("%v", s)
	}
	l.handle(withKey(long), sw)
	l.handle(withKey(msg("BYE sip:x@h SIP/2.0", "1", "BYE", "")), sw)
	if len(got) != 1 || time.Since(got[0].At) > time.Minute || len(got[0].From) != 32 {
		t.Errorf("%+v", got)
	}
}

func FuzzHandle(f *testing.F) {
	f.Add(hep(customer, sw, msg(invite, "1", "INVITE", "Identity: a.b.c\r\n")))
	f.Add([]byte("HEP3\x00\x0c\x00\x00\x00\x0f\x00\x06"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if p, err := DecodeHEP(b); err == nil {
			NewTracker([]netip.Prefix{netip.PrefixFrom(sw, 32)}, func(risk.Call) {}).Handle(p)
		}
	})
}

// One call as a switch in the middle copies it: both legs, 14 messages.
func BenchmarkCall(b *testing.B) {
	e := risk.New()
	tr := NewTracker([]netip.Prefix{netip.PrefixFrom(sw, 32)}, e.Add)
	now := time.Now()
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		a, v := fmt.Sprintf("a%d", i), fmt.Sprintf("v%d", i)
		for _, s := range []step{
			{customer, sw, 0, msg(invite, a, "INVITE", "")}, {sw, customer, 0, msg("SIP/2.0 100 Trying", a, "INVITE", "")},
			{sw, vendor, 0, msg(invite, v, "INVITE", "")}, {vendor, sw, 0, msg("SIP/2.0 100 Trying", v, "INVITE", "")},
			{vendor, sw, 0, msg("SIP/2.0 180 Ringing", v, "INVITE", "")}, {sw, customer, 0, msg("SIP/2.0 180 Ringing", a, "INVITE", "")},
			{vendor, sw, 0, msg("SIP/2.0 200 OK", v, "INVITE", "")}, {sw, customer, 0, msg("SIP/2.0 200 OK", a, "INVITE", "")},
			{customer, sw, 0, msg("ACK sip:x@h SIP/2.0", a, "ACK", "")}, {sw, vendor, 0, msg("ACK sip:x@h SIP/2.0", v, "ACK", "")},
			{customer, sw, 9, msg("BYE sip:x@h SIP/2.0", a, "BYE", "")}, {sw, vendor, 9, msg("BYE sip:x@h SIP/2.0", v, "BYE", "")},
			{vendor, sw, 9, msg("SIP/2.0 200 OK", v, "BYE", "")}, {sw, customer, 9, msg("SIP/2.0 200 OK", a, "BYE", "")},
		} {
			tr.Handle(packet(b, s.src, s.dst, now, s.sip))
		}
	}
}
