package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/callerapi/falcon/internal/cdr"
	"github.com/callerapi/falcon/internal/feed"
	"github.com/callerapi/falcon/internal/risk"
)

// cdrMain scores the customers in a file of call records. It opens no
// socket, starts no server, and writes nothing but its report.
func cdrMain(args []string, w io.Writer) error {
	fl := flag.NewFlagSet("cdr", flag.ContinueOnError)
	asJSON := fl.Bool("json", false, "print JSON")
	list := fl.String("spam-list", "", "file with one spam number per line")
	columns := map[string]string{}
	fl.Func("map", "FIELD=HEADING for customer, from, to, start, seconds, code, reason, origid. Repeat it per field", func(s string) error {
		f, h, ok := strings.Cut(s, "=")
		if !ok {
			return errors.New("want FIELD=HEADING")
		}
		columns[f] = h
		return nil
	})
	fl.Usage = func() {
		fmt.Fprintln(fl.Output(), "usage: falcon cdr [-map FIELD=HEADING] [-spam-list FILE] [-json] FILE.csv   (- reads standard input)")
		fl.PrintDefaults()
	}
	if err := fl.Parse(args); err != nil {
		return err
	}
	if fl.NArg() != 1 {
		fl.Usage()
		return errors.New("one file, please")
	}
	in := io.Reader(os.Stdin)
	if fl.Arg(0) != "-" {
		f, err := os.Open(fl.Arg(0))
		if err != nil {
			return err
		}
		defer f.Close()
		in = f
	}
	listed, err := numbers(*list)
	if err != nil {
		return err
	}
	r, err := cdr.NewReader(in, columns)
	if err != nil {
		return err
	}
	b := risk.NewBatch()
	for {
		c, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		from := risk.E164(c.From)
		c.Listed = listed[from] || listed[feed.WithoutMexican1(from)]
		b.Add(c)
	}
	res := b.Results()
	if *asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"records": r.Rows, "skipped": r.Skipped, "origid_calls_not_split": b.Unsplit, "customers": res})
	}
	return report(w, r, res, b.Unsplit)
}

func numbers(path string) (map[string]bool, error) {
	out := map[string]bool{}
	if path == "" {
		return out, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		n, _, _ := strings.Cut(sc.Text(), ",")
		if n = strings.Trim(n, "\ufeff\"' \t"); n != "" {
			out[risk.E164(n)] = true
		}
	}
	return out, sc.Err()
}

func report(w io.Writer, r *cdr.Reader, res []risk.DayResult, unsplit int) error {
	p := bufio.NewWriter(w)
	customers := 0
	for _, x := range res {
		if x.Origin == "" {
			customers++
		}
	}
	fmt.Fprintf(p, "%d call records, %d skipped, %d customers\n", r.Rows, r.Skipped, customers)
	if unsplit > 0 {
		fmt.Fprintf(p, "Too many different origids to score each one: %d calls count for their customer only\n", unsplit)
	}
	fmt.Fprintln(p)
	fmt.Fprintf(p, "%-6s %-9s %-34s %10s %8s %9s\n", "SCORE", "ACTION", "CUSTOMER", "CALLS", "ANSWERED", "CALLERS")
	for _, x := range res {
		name := x.Customer
		if x.Origin != "" {
			name += " / " + x.Origin
		}
		if len(name) > 34 {
			name = name[:31] + "..."
		}
		fmt.Fprintf(p, "%-6d %-9s %-34s %10d %7.0f%% %9d\n", x.Value, x.Level, name, x.Calls, 100*float64(x.Answered)/float64(max(x.Calls, 1)), x.CallerIDs)
		if x.Level != risk.LevelAct && x.Level != risk.LevelReview && x.Level != risk.LevelWatch {
			continue
		}
		if !x.WorstHour.IsZero() {
			fmt.Fprintf(p, "       worst hour from %s\n", x.WorstHour.Format("2006-01-02 15:04"))
		}
		if lead := x.Lead(x.ScoredCalls); lead != "" {
			fmt.Fprintf(p, "       %s:\n", lead)
		}
		for _, why := range x.Reasons {
			fmt.Fprintf(p, "       %s\n", why.Detail)
		}
	}
	return p.Flush()
}
