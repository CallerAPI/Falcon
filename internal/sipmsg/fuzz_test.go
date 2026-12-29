package sipmsg

import (
	"strings"
	"testing"
)

// FuzzParse asserts the parser never panics and that a parsed message
// round-trips into a snapshot without panicking either.
func FuzzParse(f *testing.F) {
	f.Add("INVITE sip:+14155550123@x SIP/2.0\r\nVia: SIP/2.0/UDP 1.2.3.4;branch=z9hG4bK1\r\nFrom: <sip:+13125550188@y>;tag=1\r\nTo: <sip:+14155550123@x>\r\nCall-ID: a@b\r\nCSeq: 1 INVITE\r\nIdentity: eyJhbGciOiJFUzI1NiJ9.e30.sig;info=<https://c/k.pem>\r\nContent-Length: 0\r\n\r\n")
	f.Add("SIP/2.0 200 OK\r\n\r\n")
	f.Add("INVITE\r\n:\r\n \r\n\t\r\nX:\r\n\r\nbody")
	f.Add("")
	f.Add("\x00\xff\xfe")
	f.Fuzz(func(t *testing.T, raw string) {
		m, err := Parse(raw)
		if err != nil {
			return
		}
		s := SnapshotFrom(m, "203.0.113.9")
		_ = s.Called("")
		_ = s.Called(raw)
		_, _, _ = s.Callers()
		_ = m.Get("to")
		_ = m.All("via")
	})
}

// FuzzName puts any text in the quoted name and in a quoted parameter. The
// caller stays the address between them.
func FuzzName(f *testing.F) {
	f.Add(`<sip:+14155550100@x>`)
	f.Add(`a" <sip:+14155550100@x>;p="\`)
	f.Fuzz(func(t *testing.T, name string) {
		if strings.ContainsAny(name, "\r\n") {
			return
		}
		name = `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(name) + `"`
		for _, from := range []string{name + " <sip:+442079460018@y>;p=" + name + ";tag=1", "sip:+442079460018@y;p=" + name + ";tag=1"} {
			m, err := Parse("INVITE sip:10.0.0.9 SIP/2.0\r\nFrom: " + from + "\r\n\r\n")
			if err != nil {
				t.Fatal(err)
			}
			if got := SnapshotFrom(m, "10.0.0.5").FromUser; got != "+442079460018" {
				t.Errorf("%s: caller %q", from, got)
			}
		}
	})
}
