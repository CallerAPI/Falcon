// Package cdr reads call detail records from a file, so a carrier can score
// its customers on yesterday's calls before it connects anything.
package cdr

import (
	"bufio"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/callerapi/falcon/internal/risk"
)

// Fields are the names a column can be mapped to, with the headings that are
// recognised without a map. Case, spaces, and punctuation do not matter. The
// first match wins: where a file has both, duration counts the ringing too.
var fields = map[string][]string{
	"customer": {"customer", "customername", "customerid", "account", "accountid", "accountcode", "trunk", "ingresstrunk", "client"},
	"from":     {"from", "cli", "ani", "src", "caller", "callerid", "callingnumber", "calleridnumber", "sourcenumber"},
	"to":       {"to", "cld", "dnis", "dst", "callee", "callednumber", "destinationnumber", "dialednumber"},
	"start":    {"start", "starttime", "calldate", "startstamp", "setuptime", "connecttime", "date", "datetime", "timestamp"},
	"seconds":  {"seconds", "billsec", "billseconds", "billedseconds", "chargedquantity", "duration", "durationsec", "durations"},
	"code":     {"code", "sipcode", "responsecode", "sipresponse", "hangupcause", "disconnectcause", "releasecode", "causecode"},
	"reason":   {"reason", "disconnectreason", "hangupreason", "sipreason"},
	"origid":   {"origid", "originationid"},
}

// Reader yields one call per record.
type Reader struct {
	csv     *csv.Reader
	col     map[string]int
	Skipped int
	Rows    int
}

func plain(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, strings.ToLower(s))
}

// NewReader reads the heading. columns maps a field name to the heading in
// the file and wins over the names Falcon knows.
func NewReader(r io.Reader, columns map[string]string) (*Reader, error) {
	br := bufio.NewReaderSize(r, 1<<20)
	head, _ := br.Peek(4096)
	c := csv.NewReader(br)
	c.ReuseRecord, c.LazyQuotes, c.FieldsPerRecord = true, true, -1
	line, _, _ := strings.Cut(string(head), "\n")
	for _, sep := range []rune{';', '\t', '|'} {
		if strings.Count(line, string(sep)) > strings.Count(line, string(c.Comma)) {
			c.Comma = sep
		}
	}
	heading, err := c.Read()
	if err != nil {
		return nil, fmt.Errorf("no heading: %w", err)
	}
	at := map[string]int{}
	for i, h := range heading {
		if h = plain(strings.TrimPrefix(h, "\ufeff")); h != "" {
			if _, dup := at[h]; !dup {
				at[h] = i
			}
		}
	}
	out := &Reader{csv: c, col: map[string]int{}}
	for f, h := range columns {
		i, ok := at[plain(h)]
		if _, known := fields[f]; !known || !ok {
			return nil, fmt.Errorf("cannot map %s to the column %q", f, h)
		}
		out.col[f] = i
	}
	for f, names := range fields {
		if _, done := out.col[f]; done {
			continue
		}
		for _, n := range names {
			if i, ok := at[n]; ok {
				out.col[f] = i
				break
			}
		}
	}
	for _, f := range []string{"customer", "from", "to", "seconds"} {
		if _, ok := out.col[f]; !ok {
			return nil, fmt.Errorf("no %s column. Name it with -map %s=HEADING", f, f)
		}
	}
	return out, nil
}

// Next returns the next call, or io.EOF.
func (r *Reader) Next() (risk.Call, error) {
	for {
		rec, err := r.csv.Read()
		if errors.Is(err, io.EOF) {
			return risk.Call{}, io.EOF
		}
		if err != nil {
			var bad *csv.ParseError
			if errors.As(err, &bad) {
				r.Skipped++
				continue
			}
			return risk.Call{}, err
		}
		r.Rows++
		get := func(f string) string {
			if i, ok := r.col[f]; ok && i < len(rec) {
				return strings.TrimSpace(rec[i])
			}
			return ""
		}
		c := risk.Call{Customer: strings.Clone(get("customer")), From: strings.Clone(get("from")), To: strings.Clone(get("to")), Origin: strings.Clone(get("origid"))}
		sec, ok := seconds(get("seconds"))
		if c.Customer == "" || c.To == "" || !ok {
			r.Skipped++
			continue
		}
		c.Seconds, c.Answered = sec, sec > 0
		c.At = when(get("start"))
		if !c.Answered {
			// FreeSWITCH writes the name of the ISDN cause.
			cause, rest, _ := strings.Cut(get("code"), " ")
			c.Unassigned = cause == "UNALLOCATED_NUMBER" || cause == "INVALID_NUMBER_FORMAT"
			code, _ := strconv.Atoi(cause)
			if code == 1 || code == 28 {
				c.Unassigned = true // the ISDN causes unallocated and invalid format
			}
			c.Refused(code, rest+" "+get("reason"))
		}
		return c, nil
	}
}

// seconds reads 75, 75.4, 01:15, or 00:01:15.
func seconds(s string) (int, bool) {
	if s == "" {
		return 0, true
	}
	total := 0.0
	for _, part := range strings.Split(s, ":") {
		v, err := strconv.ParseFloat(part, 64)
		if err != nil || !(v >= 0 && v <= 1e7) { // NaN is a number to ParseFloat
			return 0, false
		}
		total = total*60 + v
	}
	if total > 0 && total < 1 {
		return 1, true // it was answered
	}
	return int(total + 0.5), true
}

var layouts = []string{time.RFC3339, "2006-01-02 15:04:05", "2006-01-02T15:04:05", "2006-01-02 15:04:05.000", "01/02/2006 15:04:05", "2006/01/02 15:04:05"}

func when(s string) time.Time {
	whole, _, _ := strings.Cut(s, ".")
	if n, err := strconv.ParseInt(whole, 10, 64); err == nil && n > 1e9 {
		for n > 1e12 { // milliseconds or microseconds
			n /= 1000
		}
		return time.Unix(n, 0)
	}
	// Databases write the offset right after the time, or after a space.
	for _, zone := range []string{"", "Z07:00", "Z0700", "Z07", " Z07:00", " Z0700", " UTC"} {
		for _, l := range layouts {
			if t, err := time.Parse(l+zone, s); err == nil {
				return t
			}
		}
	}
	return time.Time{}
}
