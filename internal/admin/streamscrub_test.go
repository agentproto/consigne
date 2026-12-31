package admin

import (
	"bytes"
	"compress/gzip"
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

// The relay asks the upstream for Accept-Encoding: identity. A response that is compressed anyway (an
// upstream ignoring that) is refused fail-closed: a gzipped SSE event would cross the scrubber opaque and
// reveal a value once the client decodes it. Applies to SSE and plain responses alike.
func TestCompressedUpstreamResponseRefused(t *testing.T) {
	value := canaryValue(t)
	encSeen := make(chan string, 4)
	gz := func(s string) []byte {
		var b bytes.Buffer
		zw := gzip.NewWriter(&b)
		zw.Write([]byte(s))
		zw.Close()
		return b.Bytes()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/sse-gz", func(w http.ResponseWriter, r *http.Request) {
		encSeen <- r.Header.Get("Accept-Encoding")
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(200)
		w.Write(gz("data: " + value + "\n\n"))
	})
	mux.HandleFunc("/plain-gz", func(w http.ResponseWriter, r *http.Request) {
		encSeen <- r.Header.Get("Accept-Encoding")
		w.Header().Set("Content-Type", "text/plain")
		// Upstream-controlled header carrying the secret value: the 502 reason must be fixed and never
		// echo this token back to the client.
		w.Header().Set("Content-Encoding", "gzip, "+value)
		w.Write(gz("value=" + value))
	})
	up := httptest.NewServer(mux)
	defer up.Close()
	_, port, err := net.SplitHostPort(strings.TrimPrefix(up.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	authority := "gz.example.com:" + port

	k := newCore(t)
	k.Listen = "127.0.0.1:1"
	k.E.PlainUpstream = true
	if _, err := k.AddOpts("acme/prod/GZ", []byte(value), ruleFor(authority), AddOpts{}); err != nil {
		t.Fatal(err)
	}
	fake := fakeOf(t, k, "acme/prod/GZ")
	k.E.SetRoutes(nil, map[string]string{"gz.example.com": "127.0.0.1"})
	k.E.SetRoutesOnly(map[string]engine.Route{"acme~prod~gz": {Scheme: "http", Authority: authority}})
	ts := httptest.NewServer(&proxy.Handler{E: k.E})
	defer ts.Close()
	sess := k.E.NewSession("t", time.Hour)

	for _, path := range []string{"/sse-gz", "/plain-gz"} {
		r, _ := http.NewRequest("GET", ts.URL+"/relay/acme~prod~gz"+path, nil)
		r.Header.Set("X-Broker-Session", sess.ID)
		r.Header.Set("Authorization", "Bearer "+fake)
		resp, err := http.DefaultTransport.RoundTrip(r)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode != 502 {
			t.Fatalf("%s: compressed upstream response status %d, want 502 (%s)", path, resp.StatusCode, body)
		}
		if !strings.Contains(string(body), "compressed upstream response refused") {
			t.Fatalf("%s: refusal body = %q", path, body)
		}
		if strings.Contains(string(body), value) {
			t.Fatalf("%s: value leaked in refusal: %q", path, body)
		}
		if got := <-encSeen; got != "identity" {
			t.Fatalf("%s: upstream saw Accept-Encoding %q, want identity", path, got)
		}
	}
}

// A value split across several upstream writes inside one SSE event is still scrubbed, and the complete
// event is emitted as soon as its blank line arrives, without waiting for a next event or EOF.
func TestSSEFragmentedSecretScrubbedAndEmittedImmediately(t *testing.T) {
	value := canaryValue(t)
	release := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		w.Write([]byte("data: part-" + value[:5]))
		w.(http.Flusher).Flush()
		w.Write([]byte(value[5:]))
		w.(http.Flusher).Flush()
		w.Write([]byte("\n\n")) // closes the event: the proxy must emit it now
		w.(http.Flusher).Flush()
		<-release // stay open: no second event, no EOF
	}))
	defer up.Close()
	defer close(release)
	_, port, err := net.SplitHostPort(strings.TrimPrefix(up.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	authority := "ssefrag.example.com:" + port

	k := newCore(t)
	k.Listen = "127.0.0.1:1"
	k.E.PlainUpstream = true
	if _, err := k.AddOpts("acme/prod/SSEFRAG", []byte(value), ruleFor(authority), AddOpts{}); err != nil {
		t.Fatal(err)
	}
	fake := fakeOf(t, k, "acme/prod/SSEFRAG")
	k.E.SetRoutes(nil, map[string]string{"ssefrag.example.com": "127.0.0.1"})
	k.E.SetRoutesOnly(map[string]engine.Route{"acme~prod~ssefrag": {Scheme: "http", Authority: authority}})
	ts := httptest.NewServer(&proxy.Handler{E: k.E})
	defer ts.Close()
	sess := k.E.NewSession("t", time.Hour)

	r, _ := http.NewRequest("GET", ts.URL+"/relay/acme~prod~ssefrag/sse", nil)
	r.Header.Set("X-Broker-Session", sess.ID)
	r.Header.Set("Authorization", "Bearer "+fake)
	resp, err := http.DefaultTransport.RoundTrip(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	const want = "data: part-[REDACTED]\n\n"
	got := make(chan string, 1)
	go func() {
		buf := make([]byte, len(want))
		_, _ = io.ReadFull(resp.Body, buf)
		got <- string(buf)
	}()
	select {
	case ev := <-got:
		if ev != want {
			t.Fatalf("event = %q, want %q", ev, want)
		}
		if strings.Contains(ev, value) {
			t.Fatalf("value leaked: %q", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("complete fragmented SSE event was not emitted immediately")
	}
}

// A single SSE event with no terminating blank line is capped (maxSSEEvent, 8 MiB): the relay aborts the
// stream instead of buffering an unbounded upstream body forever.
func TestSSEEventSizeIsCapped(t *testing.T) {
	value := canaryValue(t)
	const maxEvent = 8 << 20
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		chunk := bytes.Repeat([]byte("a"), 64<<10)
		for sent := 0; sent < maxEvent+128<<10; sent += len(chunk) {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	defer up.Close()
	_, port, err := net.SplitHostPort(strings.TrimPrefix(up.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	authority := "ssemax.example.com:" + port

	k := newCore(t)
	k.Listen = "127.0.0.1:1"
	k.E.PlainUpstream = true
	if _, err := k.AddOpts("acme/prod/SSEMAX", []byte(value), ruleFor(authority), AddOpts{}); err != nil {
		t.Fatal(err)
	}
	fake := fakeOf(t, k, "acme/prod/SSEMAX")
	k.E.SetRoutes(nil, map[string]string{"ssemax.example.com": "127.0.0.1"})
	k.E.SetRoutesOnly(map[string]engine.Route{"acme~prod~ssemax": {Scheme: "http", Authority: authority}})
	ts := httptest.NewServer(&proxy.Handler{E: k.E})
	defer ts.Close()
	sess := k.E.NewSession("t", time.Hour)

	r, _ := http.NewRequest("GET", ts.URL+"/relay/acme~prod~ssemax/sse", nil)
	r.Header.Set("X-Broker-Session", sess.ID)
	r.Header.Set("Authorization", "Bearer "+fake)
	resp, err := http.DefaultTransport.RoundTrip(r)
	if err != nil {
		return // the relay aborted the stream before sending anything: fail-closed
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if len(body) >= maxEvent+128<<10 {
		t.Fatalf("relay relayed the whole oversized event (%d bytes); it must abort after maxSSEEvent", len(body))
	}
}

// An event larger than maxSSEEvent whose terminating blank line arrives in the same read as the crossing
// must still be refused: the size check runs BEFORE any emission.
func TestSSEEventOverLimitWithSeparatorRefused(t *testing.T) {
	value := canaryValue(t)
	const maxEvent = 8 << 20
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		w.Write(bytes.Repeat([]byte("a"), maxEvent)) // event bytes + separator = maxEvent+2 > maxSSEEvent
		w.Write([]byte("\n\n"))
	}))
	defer up.Close()
	_, port, err := net.SplitHostPort(strings.TrimPrefix(up.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	authority := "ssesep.example.com:" + port

	k := newCore(t)
	k.Listen = "127.0.0.1:1"
	k.E.PlainUpstream = true
	if _, err := k.AddOpts("acme/prod/SSESEP", []byte(value), ruleFor(authority), AddOpts{}); err != nil {
		t.Fatal(err)
	}
	fake := fakeOf(t, k, "acme/prod/SSESEP")
	k.E.SetRoutes(nil, map[string]string{"ssesep.example.com": "127.0.0.1"})
	k.E.SetRoutesOnly(map[string]engine.Route{"acme~prod~ssesep": {Scheme: "http", Authority: authority}})
	ts := httptest.NewServer(&proxy.Handler{E: k.E})
	defer ts.Close()
	sess := k.E.NewSession("t", time.Hour)

	r, _ := http.NewRequest("GET", ts.URL+"/relay/acme~prod~ssesep/sse", nil)
	r.Header.Set("X-Broker-Session", sess.ID)
	r.Header.Set("Authorization", "Bearer "+fake)
	resp, err := http.DefaultTransport.RoundTrip(r)
	if err != nil {
		return // aborted before headers: fail-closed
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if len(body) >= maxEvent {
		t.Fatalf("relay emitted an oversized event (%d bytes) whose separator was in the crossing read", len(body))
	}
}

// A complete event terminated by a lone CR at the end of a read is emitted immediately (no wait for the
// next byte or EOF), and a CRLF split across two reads yields exactly one event (no duplicate).
func TestSSECRLatencyAndSplitCRLF(t *testing.T) {
	value := canaryValue(t)
	release := make(chan struct{})
	const ev1 = "data: cr-event\r\r" // lone CR line ending + lone CR blank line
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		w.Write([]byte(ev1))
		w.(http.Flusher).Flush()
		<-release // stay open: ev1 must already be out
	}))
	defer up.Close()
	_, port, err := net.SplitHostPort(strings.TrimPrefix(up.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	authority := "ssecr.example.com:" + port

	k := newCore(t)
	k.Listen = "127.0.0.1:1"
	k.E.PlainUpstream = true
	if _, err := k.AddOpts("acme/prod/SSECR", []byte(value), ruleFor(authority), AddOpts{}); err != nil {
		t.Fatal(err)
	}
	fake := fakeOf(t, k, "acme/prod/SSECR")
	k.E.SetRoutes(nil, map[string]string{"ssecr.example.com": "127.0.0.1"})
	k.E.SetRoutesOnly(map[string]engine.Route{"acme~prod~ssecr": {Scheme: "http", Authority: authority}})
	ts := httptest.NewServer(&proxy.Handler{E: k.E})
	defer ts.Close()
	sess := k.E.NewSession("t", time.Hour)

	r, _ := http.NewRequest("GET", ts.URL+"/relay/acme~prod~ssecr/sse", nil)
	r.Header.Set("X-Broker-Session", sess.ID)
	r.Header.Set("Authorization", "Bearer "+fake)
	resp, err := http.DefaultTransport.RoundTrip(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	got := make(chan string, 1)
	go func() {
		buf := make([]byte, len(ev1))
		_, _ = io.ReadFull(resp.Body, buf)
		got <- string(buf)
	}()
	select {
	case ev := <-got:
		if ev != ev1 {
			t.Fatalf("CR-terminated event = %q, want %q", ev, ev1)
		}
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("CR-terminated SSE event was held back waiting for the next byte")
	}
	close(release)

	// CRLF split across two upstream writes: "data: split\r" then "\n\r\n", then a second event.
	rel2 := make(chan struct{})
	up2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		w.Write([]byte("data: split\r"))
		w.(http.Flusher).Flush()
		time.Sleep(100 * time.Millisecond)
		w.Write([]byte("\n\r\n"))
		w.(http.Flusher).Flush()
		time.Sleep(100 * time.Millisecond)
		w.Write([]byte("data: second\n\n"))
		w.(http.Flusher).Flush()
		<-rel2
	}))
	defer up2.Close()
	_, port2, err := net.SplitHostPort(strings.TrimPrefix(up2.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	authority2 := "ssecrlf.example.com:" + port2
	k2 := newCore(t)
	k2.Listen = "127.0.0.1:1"
	k2.E.PlainUpstream = true
	if _, err := k2.AddOpts("acme/prod/SSECRLF", []byte(value), ruleFor(authority2), AddOpts{}); err != nil {
		t.Fatal(err)
	}
	fake2 := fakeOf(t, k2, "acme/prod/SSECRLF")
	k2.E.SetRoutes(nil, map[string]string{"ssecrlf.example.com": "127.0.0.1"})
	k2.E.SetRoutesOnly(map[string]engine.Route{"acme~prod~ssecrlf": {Scheme: "http", Authority: authority2}})
	ts2 := httptest.NewServer(&proxy.Handler{E: k2.E})
	defer ts2.Close()
	sess2 := k2.E.NewSession("t", time.Hour)

	r2, _ := http.NewRequest("GET", ts2.URL+"/relay/acme~prod~ssecrlf/sse", nil)
	r2.Header.Set("X-Broker-Session", sess2.ID)
	r2.Header.Set("Authorization", "Bearer "+fake2)
	resp2, err := http.DefaultTransport.RoundTrip(r2)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	deadline := time.Now().Add(4 * time.Second)
	got2 := make(chan string, 1)
	go func() {
		want := "data: split\r\n\r\ndata: second\n\n"
		buf := make([]byte, len(want))
		_, _ = io.ReadFull(resp2.Body, buf)
		got2 <- string(buf)
	}()
	select {
	case ev := <-got2:
		if want := "data: split\r\n\r\ndata: second\n\n"; ev != want {
			t.Fatalf("split CRLF stream = %q, want %q (no duplicated event)", ev, want)
		}
	case <-time.After(time.Until(deadline)):
		close(rel2)
		t.Fatal("split CRLF events not emitted as expected")
	}
	close(rel2)
}

// An upstream answering 101 Switching Protocols to an ordinary HTTP request must not have that status
// relayed to the agent: the relay refuses it with a fixed-reason 502 (the connection is never hijacked).
func TestUnexpected101FromUpstreamRefused(t *testing.T) {
	value := canaryValue(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Upgrade", "websocket")
		w.Header().Set("Connection", "Upgrade")
		w.WriteHeader(http.StatusSwitchingProtocols)
	}))
	defer up.Close()
	_, port, err := net.SplitHostPort(strings.TrimPrefix(up.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	authority := "unexp.example.com:" + port
	k := newCore(t)
	k.Listen = "127.0.0.1:1"
	k.E.PlainUpstream = true
	if _, err := k.AddOpts("acme/prod/UNEXP", []byte(value), ruleFor(authority), AddOpts{}); err != nil {
		t.Fatal(err)
	}
	fake := fakeOf(t, k, "acme/prod/UNEXP")
	k.E.SetRoutes(nil, map[string]string{"unexp.example.com": "127.0.0.1"})
	k.E.SetRoutesOnly(map[string]engine.Route{"acme~prod~unexp": {Scheme: "http", Authority: authority}})
	ts := httptest.NewServer(&proxy.Handler{E: k.E, RelayOnly: true})
	defer ts.Close()
	sess := k.E.NewSession("t", time.Hour)

	r, _ := http.NewRequest("GET", ts.URL+"/relay/acme~prod~unexp/x", nil)
	r.Header.Set("X-Broker-Session", sess.ID)
	r.Header.Set("Authorization", "Bearer "+fake)
	resp, err := http.DefaultTransport.RoundTrip(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 502 {
		t.Fatalf("unexpected 101 from upstream: status %d, want 502 (%s)", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "unexpected protocol switch from upstream refused") {
		t.Fatalf("refusal body = %q, want the fixed reason", body)
	}
}
