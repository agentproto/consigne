package admin

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/agentproto/consigne/internal/proxy"
)

// A locked vault must refuse every relay request (fail-closed). Depending on whether the session survived the
// lock, the refusal is the early 401 (unknown session) or the engine's 503 (vault locked): both are refusals,
// never a 200, and the body is never relayed.
func TestLockedVaultRefusesRelay(t *testing.T) {
	k := newCore(t)
	k.Listen = "127.0.0.1:1"
	if _, err := k.AddOpts("acme/prod/KEY", []byte(canaryValue(t)), ruleFor("prod.example.com"), AddOpts{}); err != nil {
		t.Fatal(err)
	}
	sess := k.E.NewSession("t", time.Hour)
	ts := httptest.NewServer(&proxy.Handler{E: k.E, RelayOnly: true})
	defer ts.Close()

	get := func() int {
		r, _ := http.NewRequest("GET", ts.URL+"/relay/acme~prod~key/x", nil)
		r.Header.Set("X-Broker-Session", sess.ID)
		resp, err := http.DefaultTransport.RoundTrip(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	// Unlocked, the request passes the policy and only fails on the (deliberately absent) upstream.
	if c := get(); c == 401 || c == 403 {
		t.Fatalf("unlocked vault refused a valid session: %d", c)
	}

	k.Lock()
	if c := get(); c != 401 && c != 503 {
		t.Fatalf("locked vault answered %d, want 401 or 503 (fail-closed)", c)
	}
}
