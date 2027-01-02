package proxy

import (
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/agentproto/consigne/internal/audit"
)

const (
	defaultRefusalWindow = time.Minute
	sessionRefusal       = "session missing, unknown, expired or revoked"
)

// refusalLog coalesces the session refusals, which a client can repeat at will: the first one is written at
// once, the following ones are counted and reported by one line when the window closes. The state is the same
// size however many requests arrive.
type refusalLog struct {
	mu      sync.Mutex
	open    bool
	dropped int
	timer   *time.Timer
}

// refuseSession answers 401 and records it in the journal.
func (h *Handler) refuseSession(w http.ResponseWriter, sess, auth, method string) {
	refuse(w, 401, sessionRefusal)
	l := &h.refusals
	l.mu.Lock()
	if l.open {
		l.dropped++
		l.mu.Unlock()
		return
	}
	l.open = true
	l.timer = time.AfterFunc(h.refusalWindow(), h.closeRefusalWindow)
	l.mu.Unlock()
	h.E.Audit.Record(audit.Event{Session: sess, Host: truncate(auth, 260), Method: truncate(method, 16), Result: "deny", Reason: sessionRefusal})
}

func (h *Handler) refusalWindow() time.Duration {
	if h.RefusalWindow > 0 {
		return h.RefusalWindow
	}
	return defaultRefusalWindow
}

// closeRefusalWindow writes the count of the window that ends. A window with refusals is followed by another
// one, so that there is never more than one line per window.
func (h *Handler) closeRefusalWindow() {
	l := &h.refusals
	l.mu.Lock()
	n := l.dropped
	l.dropped = 0
	if n == 0 {
		l.open = false
	} else {
		l.timer = time.AfterFunc(h.refusalWindow(), h.closeRefusalWindow)
	}
	l.mu.Unlock()
	h.recordRefusalCount(n)
}

// FlushRefusals writes the pending count, for use when the listener stops.
func (h *Handler) FlushRefusals() {
	l := &h.refusals
	l.mu.Lock()
	if l.timer != nil {
		l.timer.Stop()
	}
	n := l.dropped
	l.dropped, l.open = 0, false
	l.mu.Unlock()
	h.recordRefusalCount(n)
}

func (h *Handler) recordRefusalCount(n int) {
	if n == 0 {
		return
	}
	h.E.Audit.Record(audit.Event{Result: "deny", Reason: fmt.Sprintf("%s: %d more refusals since the last line", sessionRefusal, n)})
}
