package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// handleStream is server-sent events: one "screen" message per screened
// request, plus a comment every 15 seconds to keep proxies awake.
func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "streaming unsupported"})
		return
	}
	// The page asks for the calls it missed when it sees the first bytes. So
	// every later call must already come by the stream.
	ch, unsubscribe := s.hub.subscribe()
	defer unsubscribe()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, "retry: 3000\n\n")
	flusher.Flush()

	ping := time.NewTicker(15 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case msg, ok := <-ch:
			if !ok {
				return
			}
			_, _ = fmt.Fprintf(w, "event: screen\ndata: %s\n\n", msg)
			flusher.Flush()
		case <-ping.C:
			_, _ = fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

// CallChanged tells the open pages that a stored call got more: a recording or
// a transcript (voice), or the mark of a false answer (fas).
func (s *Server) CallChanged(kind string, eventID int64, callID string) {
	if b, err := json.Marshal(map[string]any{"type": kind, "event_id": eventID, "call_id": callID}); err == nil {
		s.hub.publish(b)
	}
}
