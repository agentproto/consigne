package admin

import (
	"bufio"
	"encoding/base64"
	"fmt"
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

// review item 3, WebSocket: frames used to be relayed raw in both directions. The engine's scrubber must
// now mask the known value on the way to the agent (upstream -> client), as for every other response.
func TestWebSocketFramesAreScrubbed(t *testing.T) {
	upCh := make(chan string, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			w.WriteHeader(400)
			return
		}
		conn, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		brw.Flush()
		// The upstream "echoes" the value inside a text frame (no masking: server frames are not masked).
		v := waitValue(upCh)
		conn.Write(wsTextFrame("TOKEN=" + v))
		time.Sleep(200 * time.Millisecond)
	}))
	defer up.Close()
	_, port, err := net.SplitHostPort(strings.TrimPrefix(up.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	authority := "ws.example.com:" + port

	k := newCore(t)
	k.Listen = "127.0.0.1:1"
	k.E.PlainUpstream = true
	value := canaryValue(t)
	if _, err := k.AddOpts("acme/prod/WS", []byte(value), ruleFor(authority), AddOpts{}); err != nil {
		t.Fatal(err)
	}
	fake := fakeOf(t, k, "acme/prod/WS")
	upCh <- value // hand the value to the upstream
	k.E.SetRoutes(nil, map[string]string{"ws.example.com": "127.0.0.1"})
	k.E.SetRoutesOnly(map[string]engine.Route{"acme~prod~ws": {Scheme: "http", Authority: authority}})

	ts := httptest.NewServer(&proxy.Handler{E: k.E})
	defer ts.Close()
	sess := k.E.NewSession("t", time.Hour)

	conn, err := net.Dial("tcp", strings.TrimPrefix(ts.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	fmt.Fprintf(conn, "GET /relay/acme~prod~ws/ HTTP/1.1\r\nHost: ws.example.com\r\nX-Broker-Session: %s\r\nAuthorization: Bearer %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\n\r\n",
		sess.ID, fake, key)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if resp.StatusCode != 101 {
		t.Fatalf("handshake status %d, want 101", resp.StatusCode)
	}
	frame, _ := io.ReadAll(io.LimitReader(br, 4096))
	if strings.Contains(string(frame), value) {
		t.Fatalf("WebSocket relayed the value in clear: %q", frame)
	}
	if !strings.Contains(string(frame), "TOKEN=") {
		t.Fatalf("WebSocket frame not relayed at all: %q", frame)
	}
}

// waitValue hands the secret over to the upstream handler (a channel, so the closure needs no capture).
func waitValue(ch chan string) string { return <-ch }

// wsTextFrame builds an unmasked server text frame.
func wsTextFrame(s string) []byte {
	b := []byte{0x81}
	n := len(s)
	switch {
	case n < 126:
		b = append(b, byte(n))
	case n < 65536:
		b = append(b, 126, byte(n>>8), byte(n))
	default:
		panic("frame too large for this test")
	}
	return append(b, []byte(s)...)
}

// The other direction: the frames the agent sends reach the upstream (and are scrubbed if they ever carry
// a value). This proves the scrubbing pipe does not corrupt or swallow a client frame.
func TestWebSocketClientFrameReachesUpstream(t *testing.T) {
	gotCh := make(chan string, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		brw.Flush()
		conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 256)
		n, rerr := conn.Read(buf) // the raw conn: brw may have buffered nothing, but stay explicit
		if rerr != nil {
			gotCh <- "ERR:" + rerr.Error()
			return
		}
		gotCh <- string(buf[:n])
		time.Sleep(100 * time.Millisecond)
	}))
	defer up.Close()
	_, port, err := net.SplitHostPort(strings.TrimPrefix(up.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	authority := "ws.example.com:" + port

	k := newCore(t)
	k.Listen = "127.0.0.1:1"
	k.E.PlainUpstream = true
	if _, err := k.AddOpts("acme/prod/WS2", []byte(canaryValue(t)), ruleFor(authority), AddOpts{}); err != nil {
		t.Fatal(err)
	}
	fake := fakeOf(t, k, "acme/prod/WS2")
	k.E.SetRoutes(nil, map[string]string{"ws.example.com": "127.0.0.1"})
	k.E.SetRoutesOnly(map[string]engine.Route{"acme~prod~ws2": {Scheme: "http", Authority: authority}})
	ts := httptest.NewServer(&proxy.Handler{E: k.E})
	defer ts.Close()
	sess := k.E.NewSession("t", time.Hour)

	conn, err := net.Dial("tcp", strings.TrimPrefix(ts.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	fmt.Fprintf(conn, "GET /relay/acme~prod~ws2/ HTTP/1.1\r\nHost: ws.example.com\r\nX-Broker-Session: %s\r\nAuthorization: Bearer %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\n\r\n",
		sess.ID, fake, key)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("handshake: %v %v", resp, err)
	}
	conn.Write(wsTextFrame("hello-from-agent"))
	select {
	case got := <-gotCh:
		if !strings.Contains(got, "hello-from-agent") {
			t.Fatalf("client frame did not reach the upstream intact: %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("upstream never received the client frame")
	}
}
