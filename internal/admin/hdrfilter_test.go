package admin

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/agentproto/consigne/internal/engine"
	"github.com/agentproto/consigne/internal/model"
	"github.com/agentproto/consigne/internal/proxy"
)

// The proxy forwards only the credentials the policy consumed: the caller's own Authorization and Cookie
// are dropped, while the injected token still reaches the upstream. The upstream records what it received.
func TestProxyDropsForeignCredentials(t *testing.T) {
	// Upstream first: the rule must allow its exact authority (host:port).
	type recv struct{ auth, cookie, key string }
	seen := make(chan recv, 8)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- recv{auth: r.Header.Get("Authorization"), cookie: r.Header.Get("Cookie"), key: r.Header.Get("X-Api-Key")}
		w.WriteHeader(200)
	}))
	defer up.Close()
	_, port, err := net.SplitHostPort(strings.TrimPrefix(up.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	authority := "prod.example.com:" + port

	k := newCore(t)
	k.Listen = "127.0.0.1:1"
	k.E.PlainUpstream = true // test-only: reach the upstream over plain HTTP
	value := canaryValue(t)
	if _, err := k.AddOpts("acme/prod/KEY", []byte(value), ruleFor(authority), AddOpts{Env: "A_KEY"}); err != nil {
		t.Fatal(err)
	}
	rawValue := canaryValue(t) + "-raw"
	if _, err := k.AddOpts("acme/prod/RAW", []byte(rawValue), model.Rule{
		AllowedOrigins: []string{"https://" + authority}, Methods: []string{"GET"},
		Locations: []model.Location{{Type: "header", Name: "x-api-key", Scheme: "raw"}}, MaxOccurrences: 1,
	}, AddOpts{}); err != nil {
		t.Fatal(err)
	}
	fake, rawFake := fakeOf(t, k, "acme/prod/KEY"), fakeOf(t, k, "acme/prod/RAW")
	// Same routes the core derived (plain http for the test upstream), with the host resolved to the test
	// server. SetRoutes installs the overrides; SetRoutesOnly must come last, it replaces the route table.
	k.E.SetRoutes(nil, map[string]string{"prod.example.com": "127.0.0.1"})
	k.E.SetRoutesOnly(map[string]engine.Route{
		"acme~prod~key": {Scheme: "http", Authority: authority},
		"acme~prod~raw": {Scheme: "http", Authority: authority},
	})

	h := &proxy.Handler{E: k.E}
	ts := httptest.NewServer(h)
	defer ts.Close()
	sess := k.E.NewSession("t", time.Hour)

	get := func(route string, hdr map[string]string) int {
		r, err := http.NewRequest("GET", ts.URL+"/relay/"+route+"/x", nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("X-Broker-Session", sess.ID)
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		resp, err := http.DefaultTransport.RoundTrip(r)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Logf("%s: %d %s\nAUDIT: %s", route, resp.StatusCode, strings.TrimSpace(string(b)), logBuf.String())
		}
		return resp.StatusCode
	}
	next := func(t *testing.T) recv {
		t.Helper()
		select {
		case r := <-seen:
			return r
		case <-time.After(5 * time.Second):
			t.Fatal("upstream not reached")
			return recv{}
		}
	}

	// 1. The declared credential is injected; the caller's unrelated Cookie is not relayed.
	if code := get("acme~prod~key", map[string]string{"Authorization": "Bearer " + fake, "Cookie": "sid=caller-session-cookie"}); code != 200 {
		t.Fatalf("declared fake token: %d, want 200", code)
	}
	got := next(t)
	if got.auth != "Bearer "+value {
		t.Fatalf("upstream Authorization = %q, want the injected value", got.auth)
	}
	if got.cookie != "" {
		t.Fatalf("upstream received a foreign Cookie: %q", got.cookie)
	}

	// 2. Credentials the policy did not use are dropped, not forwarded as-is.
	get("acme~prod~key", map[string]string{"Authorization": "Bearer a-token-nobody-declared", "Cookie": "a=b; c=d"})
	got = next(t)
	if got.auth == "Bearer a-token-nobody-declared" {
		t.Fatalf("a foreign Authorization reached the upstream: %q", got.auth)
	}
	if got.cookie != "" {
		t.Fatalf("a foreign Cookie reached the upstream: %q", got.cookie)
	}

	// 3. A secret declared on another header (raw X-Api-Key) still works.
	if code := get("acme~prod~raw", map[string]string{"X-Api-Key": rawFake, "Cookie": "drop=me"}); code != 200 {
		t.Fatalf("declared X-Api-Key: %d, want 200", code)
	}
	got = next(t)
	if got.key != rawValue {
		t.Fatalf("declared X-Api-Key not injected: %q", got.key)
	}
	if got.cookie != "" {
		t.Fatalf("foreign Cookie reached the upstream on the raw path: %q", got.cookie)
	}
}
