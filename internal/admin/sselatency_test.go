package admin

import (
	"bufio"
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

// SSE events must go out as they arrive, not be held back until the next one: the scrubber keeps the
// longest pattern minus one byte, so a short event would stall if the pipe waited for more data.
func TestSSEEventsAreNotHeldBack(t *testing.T) {
	value := "QA-CANARY-sse-latency-8f21"
	release := make(chan struct{})
	const event = "data: hi\n\n" // 10 bytes: far shorter than the 25-byte pattern carry of `value`
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		io.WriteString(w, event)
		w.(http.Flusher).Flush()
		<-release // hold the connection open: the second event is not coming yet
	}))
	defer up.Close()
	defer close(release)
	_, port, err := net.SplitHostPort(strings.TrimPrefix(up.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	authority := "sse.example.com:" + port

	k := newCore(t)
	k.Listen = "127.0.0.1:1"
	k.E.PlainUpstream = true
	// A long secret makes the scrubber's carry buffer non-trivial: that is exactly the stalling risk.
	if _, err := k.AddOpts("acme/prod/STREAM", []byte(value), ruleFor(authority), AddOpts{}); err != nil {
		t.Fatal(err)
	}
	fake := fakeOf(t, k, "acme/prod/STREAM")
	k.E.SetRoutes(nil, map[string]string{"sse.example.com": "127.0.0.1"})
	k.E.SetRoutesOnly(map[string]engine.Route{"acme~prod~stream": {Scheme: "http", Authority: authority}})
	ts := httptest.NewServer(&proxy.Handler{E: k.E})
	defer ts.Close()
	sess := k.E.NewSession("t", time.Hour)

	conn, err := net.Dial("tcp", strings.TrimPrefix(ts.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	// A raw request: the body of the response is read incrementally, without waiting for the end of stream.
	conn.Write([]byte("GET /relay/acme~prod~stream/sse HTTP/1.1\r\nHost: sse.example.com\r\nX-Broker-Session: " + sess.ID + "\r\nAuthorization: Bearer " + fake + "\r\n\r\n"))
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("response: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	type res struct {
		line string
		err  error
	}
	got := make(chan res, 1)
	go func() {
		// Read the exact complete event off the body (http handles chunked framing). The upstream stays
		// open and sends nothing more: the full event must arrive anyway, immediately.
		buf := make([]byte, len(event))
		_, err := io.ReadFull(resp.Body, buf)
		got <- res{string(buf), err}
	}()
	select {
	case r := <-got:
		if r.err != nil {
			t.Fatalf("reading the complete event: %v", r.err)
		}
		if r.line != event {
			t.Fatalf("first SSE event = %q, want the complete event %q", r.line, event)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the complete short SSE event was held back (waiting for more data)")
	}
}
