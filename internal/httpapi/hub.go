package httpapi

import "sync"

// streamWait is how many messages wait for one client. Calls are stored in
// batches, so a batch of a busy switch arrives here at the same moment.
const streamWait = 1024

// hub fans one screened event out to every open /v1/stream. The stream of a
// client that is too slow ends, rather than slowing the screen path. The page
// then connects again and asks for what it missed. A message that is dropped
// while the stream goes on would be lost.
type hub struct {
	mu   sync.Mutex
	subs map[chan []byte]struct{}
}

func newHub() *hub {
	return &hub{subs: map[chan []byte]struct{}{}}
}

func (h *hub) subscribe() (<-chan []byte, func()) {
	ch := make(chan []byte, streamWait)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		delete(h.subs, ch)
		h.mu.Unlock()
	}
}

func (h *hub) publish(msg []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs {
		select {
		case ch <- msg:
		default:
			delete(h.subs, ch)
			close(ch)
		}
	}
}

func (h *hub) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs)
}
