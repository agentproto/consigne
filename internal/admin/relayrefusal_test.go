package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/agentproto/consigne/internal/engine"
	"github.com/agentproto/consigne/internal/proxy"
)

func relayStatus(h *proxy.Handler, path, session string) (int, string) {
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if session != "" {
		req.Header.Set("X-Broker-Session", session)
	}
	h.ServeHTTP(rr, req)
	return rr.Code, rr.Body.String()
}

// Without a valid session, an existing route and a missing one get the same answer, locked or not.
func TestRelayChecksSessionBeforeRoute(t *testing.T) {
	k := newCore(t)
	k.Listen = "127.0.0.1:1"
	k.E.SetRoutesOnly(map[string]engine.Route{"acme~prod~key": {Scheme: "https", Authority: "prod.example.com:443"}})
	h := &proxy.Handler{E: k.E, RelayOnly: true}
	check := func(state string) {
		for _, sess := range []string{"", "sess_unknown"} {
			c1, b1 := relayStatus(h, "/relay/acme~prod~key/x", sess)
			c2, b2 := relayStatus(h, "/relay/acme~prod~none/x", sess)
			if c1 != 401 || c2 != 401 || b1 != b2 {
				t.Errorf("%s, session %q: existing %d %q, missing %d %q", state, sess, c1, b1, c2, b2)
			}
		}
	}
	check("unlocked")
	k.Lock()
	check("locked")
}

// Session refusals are journaled: one line at once, then one line with the count of the others.
func TestRelaySessionRefusalsAreJournaledCoalesced(t *testing.T) {
	k := newCore(t)
	k.Listen = "127.0.0.1:1"
	h := &proxy.Handler{E: k.E, RelayOnly: true, RefusalWindow: time.Hour}
	logBuf.Reset()
	for i := 0; i < 20; i++ {
		relayStatus(h, "/relay/acme~prod~key/x", "sess_unknown")
	}
	if n := strings.Count(logBuf.String(), "\n"); n != 1 {
		t.Fatalf("20 refusals in one window: %d lines, want 1: %s", n, logBuf.String())
	}
	h.FlushRefusals()
	log := logBuf.String()
	if n := strings.Count(log, "\n"); n != 2 || !strings.Contains(log, "19 more refusals") || strings.Contains(log, "sess_unknown") {
		t.Fatalf("journal after flush: %s", log)
	}
}
