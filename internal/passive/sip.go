package passive

import (
	"bytes"
	"encoding/base64"

	"github.com/callerapi/falcon/internal/sipmsg"
)

// message is the few fields a call record needs. The scorer on the call path
// parses the whole message. This one runs on every copied message, so it
// reads only what it uses.
type message struct {
	method string // request method, empty on a response
	status int
	reason []byte
	// headers is the Reason headers of a refusal. One can say that a network
	// blocked the call on analytics (ATIS-1000099).
	headers  []byte
	callID   []byte
	from, to []byte // user part
	toTag    bool
	cseq     []byte // method in CSeq
	seq      uint32 // number in CSeq
	origid   string // of the first PASSporT that has one
}

func parse(b []byte) (m message, ok bool) {
	line, rest := cutLine(b)
	if bytes.HasPrefix(line, []byte("SIP/2.0 ")) {
		if len(line) < 11 {
			return m, false
		}
		for _, c := range line[8:11] {
			if c < '0' || c > '9' {
				return m, false
			}
			m.status = m.status*10 + int(c-'0')
		}
		m.reason = bytes.TrimSpace(line[11:])
	} else {
		method, _, found := bytes.Cut(line, []byte(" "))
		if !found || !bytes.HasSuffix(line, []byte("SIP/2.0")) {
			return m, false
		}
		m.method = method2(method)
	}
	for len(rest) > 0 {
		line, rest = cutLine(rest)
		if len(line) == 0 {
			break
		}
		name, value, found := bytes.Cut(line, []byte(":"))
		if !found {
			continue
		}
		name, value = bytes.TrimSpace(name), bytes.TrimSpace(value)
		switch {
		case is(name, "call-id", 'i'):
			m.callID = value
		case is(name, "from", 'f'):
			// A gateway writes its address here when a call has no caller ID.
			if part, host := user(value); !host {
				m.from = part
			}
		case is(name, "to", 't'):
			m.to, _ = user(value)
			m.toTag = bytes.Contains(value, []byte(";tag="))
		case is(name, "cseq", 0):
			if i := bytes.LastIndexByte(value, ' '); i >= 0 {
				m.cseq = value[i+1:]
			}
			m.seq = 0
			for i := 0; i < len(value) && value[i] >= '0' && value[i] <= '9'; i++ {
				m.seq = m.seq*10 + uint32(value[i]-'0')
			}
		case is(name, "reason", 0):
			if m.status >= 300 {
				m.headers = append(append(m.headers, ' '), value...)
			}
		case is(name, "identity", 'y'):
			// A forwarded call has a div PASSporT too, which has no origid. The
			// two can stand in one header with a comma between them.
			for one := range bytes.SplitSeq(value, []byte(",")) {
				if m.origid == "" && m.method == "INVITE" {
					m.origid = origid(one)
				}
			}
		}
	}
	return m, len(m.callID) > 0
}

// method2 returns a constant for the methods that matter, so a request does
// not allocate.
func method2(b []byte) string {
	switch string(b) {
	case "INVITE":
		return "INVITE"
	case "BYE":
		return "BYE"
	case "CANCEL":
		return "CANCEL"
	}
	return "other"
}

func is(name []byte, full string, short byte) bool {
	if len(name) == 1 {
		return short != 0 && name[0]|0x20 == short
	}
	return len(name) == len(full) && bytes.EqualFold(name, []byte(full))
}

func cutLine(b []byte) (line, rest []byte) {
	i := bytes.IndexByte(b, '\n')
	if i < 0 {
		return b, nil
	}
	return bytes.TrimSuffix(b[:i], []byte("\r")), b[i+1:]
}

// user returns the user part of the SIP or tel URI in a From or To value, cut
// to 32 bytes, because the sender picks its length and it is kept. host reports
// a SIP URI that has only an address or a domain, as in <sip:10.0.0.5>.
func user(v []byte) (part []byte, host bool) {
	// A display name may hold anything, so start after it.
	if i := bytes.LastIndexByte(v, '<'); i >= 0 {
		v = v[i+1:]
	}
	scheme, v, ok := bytes.Cut(v, []byte(":"))
	if !ok {
		return nil, false
	}
	i := bytes.IndexAny(v, "@;>")
	at := i >= 0 && v[i] == '@'
	if i >= 0 {
		v = v[:i]
	}
	host = !at && !bytes.EqualFold(scheme, []byte("tel")) && sipmsg.IsHost(string(v))
	return v[:min(len(v), 32)], host
}

// origid reads the origid claim of a PASSporT. The signature is not checked
// here: the origid only splits a customer into parts, it proves nothing.
func origid(identity []byte) string {
	_, rest, ok := bytes.Cut(identity, []byte("."))
	if !ok {
		return ""
	}
	claims, _, ok := bytes.Cut(rest, []byte("."))
	if !ok || len(claims) > 4096 {
		return ""
	}
	out := make([]byte, base64.RawURLEncoding.DecodedLen(len(claims)))
	n, err := base64.RawURLEncoding.Decode(out, claims)
	if err != nil {
		return ""
	}
	_, v, ok := bytes.Cut(out[:n], []byte(`"origid":"`))
	if !ok {
		return ""
	}
	v, _, ok = bytes.Cut(v, []byte(`"`))
	if !ok || len(v) > 64 {
		return ""
	}
	return string(v)
}
