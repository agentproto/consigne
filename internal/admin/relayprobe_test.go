package admin

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/agentproto/consigne/internal/proxy"
)

// Consequences of the review, checked on the real server (not only on the isolated filter).
func TestRelayOnlyServerHardening(t *testing.T) {
	k := newCore(t)
	k.Listen = "127.0.0.1:1"
	k.AddOpts("acme/prod/KEY", []byte(canaryValue(t)), ruleFor("prod.example.com"), AddOpts{Env: "A_KEY"})
	sess := k.E.NewSession("t", time.Hour)
	srv := proxy.NewServer(&proxy.Handler{E: k.E, RelayOnly: true})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(proxy.Listen(l))
	defer srv.Close()
	addr := l.Addr().String()

	raw := func(t *testing.T, req string) (int, string) {
		t.Helper()
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write([]byte(req)); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatalf("no response: %v", err)
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, resp.Header.Get("Content-Type")
	}

	// 1. `OPTIONS *` must not be answered on the remote listener (net/http's general handler is off).
	if code, _ := raw(t, "OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n"); code != 404 {
		t.Fatalf("OPTIONS * on the remote listener: %d, want 404", code)
	}

	// 2. The remote listener serves the relay only, still requiring a session.
	if code, _ := raw(t, "GET /relay/acme~prod~key/ HTTP/1.1\r\nHost: x\r\n\r\n"); code != 401 {
		t.Fatalf("relay without a session: %d, want 401", code)
	}
	// An unknown session is refused before the body is read: the answer comes even while the body is stalled.
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "POST /relay/acme~prod~key/ HTTP/1.1\r\nHost: x\r\nX-Broker-Session: sess_unknown\r\nContent-Length: 1000\r\n\r\npartial")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("unknown session with a stalled body: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("unknown session with a stalled body: %d, want 401 (refused without reading the body)", resp.StatusCode)
	}

	// 3. A valid session reaching the relay is served (the hardening did not break the legitimate path).
	if code, _ := raw(t, "GET /relay/acme~prod~key/ HTTP/1.1\r\nHost: x\r\nX-Broker-Session: "+sess.ID+"\r\n\r\n"); code == 401 || code == 404 {
		t.Fatalf("valid session on the relay: %d (must reach the upstream decision)", code)
	}
}
