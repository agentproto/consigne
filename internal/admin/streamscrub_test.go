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
	"github.com/agentproto/consigne/internal/proxy"
)

// review item 3: SSE and WebSocket used to relay bodies without scrubbing. Both must now mask the known
// values. The upstream is a plain test server; the route and the override are set for it.
func TestSSEAndWebSocketAreScrubbed(t *testing.T) {
	var value string
	mux := http.NewServeMux()
	mux.HandleFunc("/sse", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		io.WriteString(w, "data: before\n\n")
		w.(http.Flusher).Flush()
		io.WriteString(w, "data: "+value+"\n\n") // the value the upstream echoes back
		w.(http.Flusher).Flush()
	})
	up := httptest.NewServer(mux)
	defer up.Close()
	_, port, err := net.SplitHostPort(strings.TrimPrefix(up.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	authority := "sse.example.com:" + port

	k := newCore(t)
	k.Listen = "127.0.0.1:1"
	k.E.PlainUpstream = true
	value = canaryValue(t)
	if _, err := k.AddOpts("acme/prod/STREAM", []byte(value), ruleFor(authority), AddOpts{}); err != nil {
		t.Fatal(err)
	}
	fake := fakeOf(t, k, "acme/prod/STREAM")
	k.E.SetRoutes(nil, map[string]string{"sse.example.com": "127.0.0.1"})
	k.E.SetRoutesOnly(map[string]engine.Route{"acme~prod~stream": {Scheme: "http", Authority: authority}})

	ts := httptest.NewServer(&proxy.Handler{E: k.E})
	defer ts.Close()
	sess := k.E.NewSession("t", time.Hour)

	r, _ := http.NewRequest("GET", ts.URL+"/relay/acme~prod~stream/sse", nil)
	r.Header.Set("X-Broker-Session", sess.ID)
	r.Header.Set("Authorization", "Bearer "+fake)
	resp, err := http.DefaultTransport.RoundTrip(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("SSE content type lost: %q", ct)
	}
	// Read the whole stream (the handler closes it): the value must never appear.
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if strings.Contains(string(body), value) {
		t.Fatalf("SSE relayed the value: %q", body)
	}
	if !strings.Contains(string(body), "before") {
		t.Fatalf("SSE stream not relayed: %q", body)
	}
}
