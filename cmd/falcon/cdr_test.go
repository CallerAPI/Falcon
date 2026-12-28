package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The list holds +1 and ten digits. A US switch often writes the ten digits
// only, and an empty line in the list is not the caller ID of a hidden caller.
func TestSpamListReadsNumbersAsTheSwitchWritesThem(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		f := filepath.Join(dir, name)
		if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return f
	}
	list := write("spam.csv", "phone\n\"+12125550100\",Other\n525512345678,Other\n5215512345679,Other\n\n")
	for from, want := range map[string]bool{"+12125550100": true, "12125550100": true, "2125550100": true, "2125550101": false, "5215512345678": true, "5215512345679": true, "": false} {
		rows := "customer,from,to,seconds,origid\n"
		for i := range 300 {
			rows += fmt.Sprintf("acme,%s,1415555%04d,60,one\n", from, i*7)
		}
		var out strings.Builder
		if err := cdrMain([]string{"-spam-list", list, write("calls.csv", rows)}, &out); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(out.String(), "on the spam list"); got != want || !strings.Contains(out.String(), "300 call records, 0 skipped, 1 customers") {
			t.Errorf("caller ID %q, listed %v:\n%s", from, got, out.String())
		}
	}
}
