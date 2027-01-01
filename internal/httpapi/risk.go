package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/callerapi/falcon/internal/alerts"
	"github.com/callerapi/falcon/internal/risk"
	"github.com/callerapi/falcon/internal/store"
)

// handleRisk lists every customer with calls in the last hour, worst first.
func (s *Server) handleRisk(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	out := map[string]any{"data": s.Risk.Results(time.Now()), "window_seconds": int(risk.Window.Seconds()), "engine": s.Risk.Stats()}
	if s.Passive != nil {
		out["passive"] = s.Passive.Stats()
	}
	writeJSON(w, http.StatusOK, out)
}

// finishedCall is one record of POST /v1/calls.
type finishedCall struct {
	Customer string    `json:"customer"`
	Origin   string    `json:"origid"`
	From     string    `json:"from"`
	To       string    `json:"to"`
	EndedAt  time.Time `json:"ended_at"`
	Seconds  int       `json:"seconds"`
	Code     int       `json:"sip_code"`
	Reason   string    `json:"sip_reason"`
}

// maxCallsBody holds about 50,000 records.
const maxCallsBody = 16 << 20

// handleCalls takes finished calls from a switch that can not send a copy of
// its SIP: a JSON array, posted after the calls have ended.
func (s *Server) handleCalls(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var in []finishedCall
	if err := json.NewDecoder(io.LimitReader(r.Body, maxCallsBody)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "send a JSON array of calls, up to 16 MB"})
		return
	}
	taken, now := 0, time.Now()
	for _, c := range in {
		// A clock that runs ahead must not open a window in the future. A call
		// from before the window can not count, so it is not reported as taken.
		// Nobody talks for more than a day.
		if c.Customer = strings.TrimSpace(c.Customer); c.Customer == "" || c.To == "" || c.Seconds < 0 || c.Seconds > 24*3600 || c.EndedAt.After(now.Add(time.Minute)) || (!c.EndedAt.IsZero() && !risk.InWindow(c.EndedAt, now)) {
			continue
		}
		call := risk.Call{
			Customer: clipStr(c.Customer, 64), Origin: clipStr(c.Origin, 64), From: clipStr(c.From, 32), To: clipStr(c.To, 32),
			At: c.EndedAt, Answered: c.Seconds > 0, Seconds: c.Seconds,
			Listed: s.ListedNumber(c.From), Trap: s.TrapNumber(c.To),
		}
		if !call.Answered {
			call.Refused(c.Code, c.Reason)
		}
		s.Risk.Add(call)
		taken++
	}
	writeJSON(w, http.StatusOK, map[string]int{"taken": taken, "skipped": len(in) - taken})
}

// ListedNumber reports whether a caller ID is on the spam feed or denied by
// a rule of the operator. TrapNumber reports a trap number.
func (s *Server) ListedNumber(n string) bool {
	n = risk.E164(n)
	if s.Feed != nil && s.Cfg.FeedEnabled() && s.Feed.Contains(n) {
		return true
	}
	if idx := s.ruleIndex(); idx != nil {
		if hit, ok := idx.Match(n, "", ""); ok && hit.Kind == "deny" {
			return true
		}
	}
	return false
}

func (s *Server) TrapNumber(n string) bool { return s.ruleIndex().IsHoneypot(risk.E164(n)) }

func riskName(r risk.Result) string {
	if r.Origin != "" {
		return fmt.Sprintf("%s, origid %s", r.Customer, r.Origin)
	}
	return r.Customer
}

func riskWhy(r risk.Result) string {
	why := make([]string, 0, len(r.Reasons)+1)
	if lead := r.Lead(r.Calls); lead != "" {
		why = append(why, lead)
	}
	for _, x := range r.Reasons {
		why = append(why, x.Detail)
	}
	return strings.Join(why, ". ") + "."
}

// Inbound reports a call that a carrier brought: it goes to a number of one of
// your customers, and none of them owns the caller. It is the rule of direction
// for a call that names no customer.
func (s *Server) Inbound(from, to string) bool {
	customers := s.customerList(context.Background())
	owned := func(n string) bool {
		// The list or the switch can leave the country code out.
		full := risk.E164(n)
		return slices.ContainsFunc(customers, func(c store.Customer) bool {
			return c.Owns(n) || full != n && c.Owns(full) || strings.HasPrefix(full, "+1") && slices.ContainsFunc(c.DIDs, func(d string) bool {
				d = strings.TrimSpace(d) // with a country code it can look like ten digits of another number
				return !strings.HasPrefix(d, "+") && !strings.HasPrefix(d, "00") && store.Customer{DIDs: []string{d}}.Owns(full[2:])
			})
		})
	}
	return owned(to) && !owned(from)
}

// WatchRisk alerts on a customer that needs a person, until ctx ends and the
// alert it was sending is stored. The alert watcher sends each key at most once
// an hour.
func (s *Server) WatchRisk(ctx context.Context, every time.Duration) {
	// A webhook that does not answer takes ten seconds for each alert, and the
	// score must not wait for it. A minute that finds the last one still
	// sending is left out, because the next one has the same customers.
	due, done := make(chan []risk.Result), make(chan struct{})
	defer func() { close(due); <-done }()
	go func() {
		defer close(done)
		for results := range due {
			s.riskAlerts(ctx, results)
		}
	}()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			results := s.Risk.Results(now)
			s.Risk.Mark(results)
			s.Risk.Sweep(now)
			select {
			case due <- results:
			default:
			}
		}
	}
}

// FlaggedNumbers returns the bad calling numbers of customers that were at
// review or act in an hour, for telemetry.
func (s *Server) FlaggedNumbers(hour time.Time) []store.RollupRow {
	counts := s.Risk.Numbers.Hour(hour)
	out := make([]store.RollupRow, 0, len(counts))
	for _, n := range counts {
		out = append(out, store.RollupRow{
			Dim: "caller", Key: n.Number, Calls: n.Calls, Flagged: n.Calls, Completed: n.Calls,
			Answered: n.Answered, TalkSeconds: n.TalkSeconds, Callees: n.Called, FirstSeen: n.First, LastSeen: n.Last,
		})
	}
	return out
}

func (s *Server) riskAlerts(ctx context.Context, results []risk.Result) {
	if s.Alerts == nil {
		return
	}
	for _, r := range results {
		if ctx.Err() != nil {
			return // each webhook can take ten seconds, and Falcon stops
		}
		severity, action := "warning", "review_customer"
		switch r.Level {
		case risk.LevelAct:
			severity, action = "critical", "suspend_outbound_and_review"
		case risk.LevelReview:
		default:
			continue
		}
		s.Alerts.FireNow(ctx, alerts.Fired{
			// The level is in the key, so a customer that gets worse alerts again.
			Key: "customer_risk:" + string(r.Level) + ":" + r.Customer + ":" + r.Origin, Severity: severity,
			Title:  fmt.Sprintf("Customer %s scores %d of 100", riskName(r), r.Value),
			Detail: riskWhy(r),
			Data: map[string]any{
				"kind": "customer_risk", "customer_id": r.Customer, "origid": r.Origin, "score": r.Value, "level": r.Level,
				"reasons": r.Reasons, "calls": r.Calls, "part": r.Part, "part_calls": r.PartCalls, "top_callers": r.Callers, "suggested_action": action,
			},
		})
	}
}

func (s *Server) riskInsights(add adder) {
	n := 0
	for _, r := range s.Risk.Results(time.Now()) {
		if n == 3 {
			return
		}
		// One kind of evidence alone is watch, also above a review.
		if r.Level != risk.LevelAct && r.Level != risk.LevelReview {
			continue
		}
		sev := sevWarning
		if r.Level == risk.LevelAct {
			sev = sevCritical
		}
		if add(Insight{Key: "customer_risk:" + r.Customer + ":" + r.Origin, Severity: sev, Title: fmt.Sprintf("Customer %s scores %d of 100", riskName(r), r.Value), Detail: riskWhy(r)}) {
			n++
		}
	}
}
