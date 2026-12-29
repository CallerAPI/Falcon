package share

import (
	"regexp"
	"strings"

	"github.com/callerapi/falcon/internal/score"
	"github.com/callerapi/falcon/internal/store"
)

// Kinds of telemetry rows. An evidence row is a call with a signal. A
// sample is a clean call sent in full for header analytics. CallerAPI
// counts a sample from the hourly rollup, not from its row.
const (
	KindEvidence = "evidence"
	KindSample   = "sample"
)

// Evidence reports whether a call carries a signal worth a full row: a
// decision other than allow, a honeypot hit, a failed verification, or a
// voice category. Every other call is clean. Clean inbound calls travel as
// hourly counts.
func Evidence(ev store.Event) bool {
	return ev.Action != score.ActionAllow ||
		ev.Honeypot ||
		ev.Verstat == "TN-Validation-Failed" ||
		(ev.VoiceCategory != "" && ev.VoiceCategory != "none")
}

// Rollup is one hour of clean calls for one key: a signer code, a sending
// tool, a calling number, or the install itself (dim install, empty key).
// Callees is the distinct called numbers of a caller over the 24 hours that
// end with the bucket. Only the count leaves the host.
type Rollup struct {
	Hour        string `json:"hour"`
	Dim         string `json:"dim"`
	Key         string `json:"key"`
	Label       string `json:"label,omitempty"`
	SPC         string `json:"spc,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Calls       int    `json:"calls"`
	Verified    int    `json:"verified,omitempty"`
	Completed   int    `json:"completed,omitempty"`
	Answered    int    `json:"answered,omitempty"`
	TalkSeconds int    `json:"talk_seconds,omitempty"`
	Callees     int    `json:"callees,omitempty"`
	// Flagged is the calls that came from a customer the operator's own
	// Falcon has at review or act.
	Flagged   int    `json:"flagged,omitempty"`
	FirstSeen string `json:"first_seen,omitempty"`
	LastSeen  string `json:"last_seen,omitempty"`
}

// phoneNumber matches seven digits in a row, seven digits behind a plus, and
// groups of three, three and four digits, as in 415-555-0123. Versions and IP
// addresses stay: no dot may stand before the groups, as in 192.168.100.200
// with a port behind it, and no colon between them, as in an IPv6 address.
var phoneNumber = regexp.MustCompile(`\d{7}|\B\+\d(?:\W*\d){6}|(?:^|[^\d.])(?:1\W{0,3})?\d{3}[^\w:]{1,3}\d{3}[^\w:]{1,3}\d{4}`)

// SafeLabel drops a label that holds a phone number. A signer name or a
// User-Agent has no reason to carry one. A byte that is not UTF-8 can stand
// between two digits or in place of the punctuation. A longer label is cut to
// what CallerAPI stores.
func SafeLabel(s string) string {
	whole := strings.ReplaceAll(strings.ToValidUTF8(s, ""), "\uFFFD", "")
	if phoneNumber.MatchString(s) || phoneNumber.MatchString(whole) {
		return ""
	}
	return clip(s, maxText)
}
