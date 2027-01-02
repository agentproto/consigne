package admin

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/agentproto/consigne/internal/proxy"
)

// The handler behind serve --listen-remote answers /relay/<route>/… only, and still demands a session.
func TestRelayOnlyHandler(t *testing.T) {
	k := newCore(t)
	k.Listen = "127.0.0.1:1"
	k.AddOpts("acme/prod/KEY", []byte(canaryValue(t)), ruleFor("prod.example.com"), AddOpts{Env: "A_KEY"})
	h := &proxy.Handler{E: k.E, RelayOnly: true}
	do := func(method, target string, host string) int {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(method, target, nil)
		if host != "" {
			req.Host = host
		}
		h.ServeHTTP(rr, req)
		return rr.Code
	}
	if c := do("CONNECT", "http://example.com:443", "example.com:443"); c != 404 {
		t.Fatalf("CONNECT on the remote listener: %d", c)
	}
	if c := do("GET", "http://example.com/x", ""); c != 404 {
		t.Fatalf("absolute form on the remote listener: %d", c)
	}
	if c := do("GET", "/anything", ""); c != 404 {
		t.Fatalf("non-relay path on the remote listener: %d", c)
	}
	if c := do("GET", "/relay/acme~prod~key/", ""); c != 401 {
		t.Fatalf("relay without a session must be refused by the engine (401), got %d", c)
	}

	// WebSocket / protocol upgrades are disabled on the remote relay listener: explicit 403 refusal.
	rr := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/relay/acme~prod~key/ws", nil)
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	h.ServeHTTP(rr, req)
	if rr.Code != 403 {
		t.Fatalf("WebSocket on the remote listener: %d, want 403 (%s)", rr.Code, rr.Body)
	}
	if !strings.Contains(rr.Body.String(), "websocket and protocol upgrades are disabled on the remote relay listener") {
		t.Fatalf("WebSocket refusal reason = %q", rr.Body)
	}
}
