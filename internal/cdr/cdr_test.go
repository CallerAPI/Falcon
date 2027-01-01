package cdr

import (
	"io"
	"strings"
	"testing"
	"time"

	"github.com/callerapi/falcon/internal/risk"
)

func all(t *testing.T, text string, columns map[string]string) ([]risk.Call, *Reader) {
	t.Helper()
	r, err := NewReader(strings.NewReader(text), columns)
	if err != nil {
		t.Fatal(err)
	}
	var out []risk.Call
	for {
		c, err := r.Next()
		if err == io.EOF {
			return out, r
		}
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
}

func TestReadsHeadingsAndSeparators(t *testing.T) {
	got, r := all(t, "\ufeffAccount ID;CLI;CLD;Connect Time;Duration;Disconnect Cause\n"+
		"acme;16465550100;14155550123;2026-12-22 10:00:00;00:01:15;16\n"+
		"acme;16465550100;14155550124;2026-12-22 10:00:01;0;1\n"+
		"acme;16465550100;14155550125;2026-12-22 10:00:02;oops;1\n", nil)
	if len(got) != 2 || r.Skipped != 1 {
		t.Fatalf("%d calls, %d skipped", len(got), r.Skipped)
	}
	if c := got[0]; c.Customer != "acme" || !c.Answered || c.Seconds != 75 || c.At.Hour() != 10 {
		t.Errorf("%+v", c)
	}
	if c := got[1]; c.Answered || !c.Unassigned {
		t.Errorf("%+v", c)
	}
}

// Asterisk and FreeSWITCH write both lengths, and duration counts the ringing.
func TestRingingIsNotTalk(t *testing.T) {
	got, _ := all(t, "accountcode,src,dst,duration,billsec,hangup_cause\n"+
		"acme,6465550100,4155550123,28,0,NO_ANSWER\n"+
		"acme,6465550100,4155550124,2,0,UNALLOCATED_NUMBER\n"+
		"acme,6465550100,4155550125,2,0,404 Not Found\n"+
		"acme,6465550100,4155550126,40,31,NORMAL_CLEARING\n"+
		"acme,6465550100,4155550127,2,0,603 Network Blocked\n", nil)
	if len(got) != 5 || got[0].Answered || got[0].Unassigned || !got[1].Unassigned || !got[2].Unassigned || got[3].Seconds != 31 || !got[4].Blocked {
		t.Errorf("%+v", got)
	}
}

func TestSecondsAndTimesOfOtherSystems(t *testing.T) {
	for in, want := range map[string]int{"75.4": 75, "0.4": 1, "0.0": 0, "": 0, "NaN": -1, "-1": -1, "inf": -1} {
		got, ok := seconds(in)
		if !ok {
			got = -1
		}
		if got != want {
			t.Errorf("seconds %q: %d, want %d", in, got, want)
		}
	}
	want := time.Date(2026, 12, 22, 10, 0, 7, 0, time.UTC)
	for _, in := range []string{
		"2026-12-22 10:00:07", "2026-12-22T10:00:07Z", "2026-12-22 11:00:07+01:00", "2026-12-22 05:00:07.25-05",
		"2026-12-22 11:00:07 +0100", "1797933607", "1797933607000", "1797933607000000",
		"2026-12-22 11:00:07 +01:00", "2026-12-22 11:00:07+0100", "2026-12-22 10:00:07 UTC", "1797933607.5",
	} {
		if got := when(in); !got.Truncate(time.Second).Equal(want) {
			t.Errorf("time %q: %v", in, got)
		}
	}
}

func TestMapWinsAndNamesWhatIsMissing(t *testing.T) {
	got, _ := all(t, "who,a,b,len,why\nx,1,14155550123,0,Network Blocked\n", map[string]string{"customer": "who", "from": "a", "to": "b", "seconds": "len", "reason": "why"})
	if len(got) != 1 || !got[0].Blocked {
		t.Errorf("%+v", got)
	}
	if _, err := NewReader(strings.NewReader("a,b\n"), nil); err == nil || !strings.Contains(err.Error(), "-map") {
		t.Errorf("got %v", err)
	}
}
