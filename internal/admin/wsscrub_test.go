package admin

import (
	"bufio"
	"encoding/base64"
	"encoding/binary"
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

// dialWSRelayResp starts an upstream, a relay secret/route pointing at it and performs the WebSocket
// handshake through the proxy, returning the raw connection, the buffered reader and the handshake response.
func dialWSRelayResp(t *testing.T, route, secretName, value, upURL string) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	_, port, err := net.SplitHostPort(strings.TrimPrefix(upURL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	authority := "ws.example.com:" + port
	k := newCore(t)
	k.Listen = "127.0.0.1:1"
	k.E.PlainUpstream = true
	if _, err := k.AddOpts(secretName, []byte(value), ruleFor(authority), AddOpts{}); err != nil {
		t.Fatal(err)
	}
	fake := fakeOf(t, k, secretName)
	k.E.SetRoutes(nil, map[string]string{"ws.example.com": "127.0.0.1"})
	k.E.SetRoutesOnly(map[string]engine.Route{route: {Scheme: "http", Authority: authority}})
	ts := httptest.NewServer(&proxy.Handler{E: k.E})
	t.Cleanup(ts.Close)
	sess := k.E.NewSession("t", time.Hour)

	conn, err := net.Dial("tcp", strings.TrimPrefix(ts.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(8 * time.Second))
	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	// Offer permessage-deflate like a real browser: the relay must strip it before forwarding.
	fmt.Fprintf(conn, "GET /relay/%s/ HTTP/1.1\r\nHost: ws.example.com\r\nX-Broker-Session: %s\r\nAuthorization: Bearer %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n",
		route, sess.ID, fake, key)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	return conn, br, resp
}

// dialWSRelay performs the handshake and requires a 101 without any forwarded extension.
func dialWSRelay(t *testing.T, route, secretName, value, upURL string) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, br, resp := dialWSRelayResp(t, route, secretName, value, upURL)
	if resp.StatusCode != 101 {
		t.Fatalf("handshake status %d, want 101", resp.StatusCode)
	}
	if ext := resp.Header.Get("Sec-Websocket-Extensions"); ext != "" {
		t.Fatalf("relay forwarded a WebSocket extension negotiation: %q", ext)
	}
	return conn, br
}

// readWSFrame decodes one frame from the agent side and returns fin/opcode/payload and the length marker
// as encoded on the wire (0..125 direct, 126 = 16-bit, 127 = 64-bit).
func readWSFrame(t *testing.T, r io.Reader) (fin bool, opcode byte, payload []byte, lenMarker byte) {
	t.Helper()
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		t.Fatalf("frame header: %v", err)
	}
	fin = hdr[0]&0x80 != 0
	opcode = hdr[0] & 0x0f
	if hdr[1]&0x80 != 0 {
		t.Fatalf("server->agent frame unexpectedly masked: %x", hdr)
	}
	lenMarker = hdr[1] & 0x7f
	l := uint64(lenMarker)
	switch lenMarker {
	case 126:
		var b [2]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			t.Fatal(err)
		}
		l = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			t.Fatal(err)
		}
		l = binary.BigEndian.Uint64(b[:])
	}
	payload = make([]byte, int(l))
	if _, err := io.ReadFull(r, payload); err != nil {
		t.Fatalf("frame payload (%d bytes): %v", l, err)
	}
	return fin, opcode, payload, lenMarker
}

func serverUpgrade(w http.ResponseWriter) (net.Conn, *bufio.ReadWriter, bool) {
	conn, brw, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return nil, nil, false
	}
	brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
	brw.Flush()
	return conn, brw, true
}

// review item 3, WebSocket: frames used to be relayed raw in both directions. Upstream -> agent frames are
// now decoded, scrubbed, and re-encoded: the frame length on the wire matches the scrubbed payload.
func TestWebSocketFramesAreScrubbed(t *testing.T) {
	value := canaryValue(t)
	upCh := make(chan string, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			w.WriteHeader(400)
			return
		}
		conn, brw, ok := serverUpgrade(w)
		if !ok {
			return
		}
		defer conn.Close()
		brw.Write(wsTextFrame("TOKEN=" + waitValue(upCh))) // unmasked server text frame
		brw.Flush()
		time.Sleep(200 * time.Millisecond)
	}))
	defer up.Close()
	upCh <- value
	_, br := dialWSRelay(t, "acme~prod~ws", "acme/prod/WS", value, up.URL)

	fin, op, payload, _ := readWSFrame(t, br)
	if !fin || op != 1 {
		t.Fatalf("frame fin=%v opcode=%d, want fin=true opcode=1", fin, op)
	}
	if strings.Contains(string(payload), value) {
		t.Fatalf("WebSocket relayed the value in clear: %q", payload)
	}
	if want := "TOKEN=[REDACTED]"; string(payload) != want {
		t.Fatalf("payload = %q, want %q", payload, want)
	}
}

// A secret split between a first text frame and continuation frames must still be scrubbed: the codec
// reassembles the fragmented message before scrubbing and emits a valid final frame.
func TestWebSocketFragmentedFramesAreScrubbed(t *testing.T) {
	value := canaryValue(t)
	upCh := make(chan string, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, brw, ok := serverUpgrade(w)
		if !ok {
			return
		}
		defer conn.Close()
		v := waitValue(upCh)
		brw.Write(wsFrameWith(0x01, false, "TOKEN="+v[:6])) // text, FIN=0
		brw.Write(wsFrameWith(0x00, false, v[6:14]))        // continuation, FIN=0
		brw.Write(wsFrameWith(0x00, true, v[14:]+" tail"))  // continuation, FIN=1
		brw.Write(wsTextFrame("after-fragment"))            // a second message on the same connection
		brw.Flush()
		time.Sleep(300 * time.Millisecond)
	}))
	defer up.Close()
	upCh <- value
	_, br := dialWSRelay(t, "acme~prod~wsfrag", "acme/prod/WSFRAG", value, up.URL)

	var msg []byte
	for {
		fin, op, payload, _ := readWSFrame(t, br)
		if op != 0 && op != 1 {
			t.Fatalf("unexpected opcode %d in relayed message", op)
		}
		msg = append(msg, payload...)
		if strings.Contains(string(msg), value) {
			t.Fatalf("fragmented message leaked the value: %q", msg)
		}
		if fin {
			break
		}
	}
	if want := "TOKEN=[REDACTED] tail"; string(msg) != want {
		t.Fatalf("reassembled scrubbed message = %q, want %q", msg, want)
	}
	// The pump must stay alive after a fragmented message: a following message arrives on the same conn.
	fin, op, payload, _ := readWSFrame(t, br)
	if !fin || op != 1 || string(payload) != "after-fragment" {
		t.Fatalf("second message after fragmented one: fin=%v op=%d payload=%q", fin, op, payload)
	}
}

// The client's extension offer is stripped from the upstream request, and an upstream response that still
// negotiates an extension is refused with a 502 at a fixed reason (no upstream header value echoed).
func TestWebSocketExtensionNegotiationRefused(t *testing.T) {
	value := canaryValue(t)
	seenExt := make(chan string, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenExt <- r.Header.Get("Sec-Websocket-Extensions")
		conn, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		// Upstream negotiates deflate anyway and smuggles the secret value in the header: neither the
		// extension nor any header value may reach the client.
		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Extensions: permessage-deflate; leak=" + value + "\r\nContent-Encoding: gzip, " + value + "\r\n\r\n")
		brw.Flush()
		time.Sleep(200 * time.Millisecond)
	}))
	defer up.Close()
	_, _, resp := dialWSRelayResp(t, "acme~prod~wsext", "acme/prod/WSEXT", value, up.URL)
	if got := <-seenExt; got != "" {
		t.Fatalf("upstream received WebSocket extension offer %q, want it stripped", got)
	}
	if resp.StatusCode != 502 {
		t.Fatalf("upstream extension negotiation: status %d, want 502", resp.StatusCode)
	}
	if resp.Header.Get("Sec-Websocket-Extensions") != "" || resp.Header.Get("Content-Encoding") != "" {
		t.Fatalf("refusal forwarded upstream headers: ext=%q enc=%q", resp.Header.Get("Sec-Websocket-Extensions"), resp.Header.Get("Content-Encoding"))
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if !strings.Contains(string(body), "websocket extension negotiation or encoded upgrade response refused") {
		t.Fatalf("refusal body = %q, want the fixed reason", body)
	}
	if strings.Contains(string(body), value) {
		t.Fatalf("502 echoed the upstream header value (the secret): %q", body)
	}
}

// When scrubbing changes the payload length across the 125-byte boundary, the re-encoded frame must switch
// from the 16-bit length form to the 7-bit form (and the decoder must still read the exact payload).
func TestWebSocketLengthIsRecalculated(t *testing.T) {
	value := canaryValue(t)
	upCh := make(chan string, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, brw, ok := serverUpgrade(w)
		if !ok {
			return
		}
		defer conn.Close()
		v := waitValue(upCh)
		orig := strings.Repeat("a", 100) + v // 126 bytes: encoded with the 16-bit form
		brw.Write(wsTextFrame(orig))
		brw.Flush()
		time.Sleep(200 * time.Millisecond)
	}))
	defer up.Close()
	upCh <- value
	_, br := dialWSRelay(t, "acme~prod~wslen", "acme/prod/WSLEN", value, up.URL)

	fin, op, payload, marker := readWSFrame(t, br)
	if !fin || op != 1 {
		t.Fatalf("frame fin=%v opcode=%d, want fin=true opcode=1", fin, op)
	}
	if want := strings.Repeat("a", 100) + "[REDACTED]"; string(payload) != want {
		t.Fatalf("payload = %q, want %d a's + [REDACTED]", payload, 100)
	}
	if marker != 110 {
		t.Fatalf("relayed frame length marker = %d, want 110 encoded in the 7-bit form (payload is 110 bytes)", marker)
	}
}

// A short frame (shorter than the longest masked pattern) must be delivered immediately, not held back
// waiting for the next frame or for the upstream to close.
func TestWebSocketShortFrameNotHeldBack(t *testing.T) {
	value := canaryValue(t)
	release := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, brw, ok := serverUpgrade(w)
		if !ok {
			return
		}
		defer conn.Close()
		brw.Write(wsTextFrame("short-payload")) // 13 bytes, far shorter than the pattern carry
		brw.Flush()
		<-release // hold the connection open: no second frame is coming yet
	}))
	defer up.Close()
	defer close(release)
	_, br := dialWSRelay(t, "acme~prod~wslat", "acme/prod/WSLAT", value, up.URL)

	got := make(chan string, 1)
	go func() {
		_, _, payload, _ := readWSFrame(t, br)
		got <- string(payload)
	}()
	select {
	case p := <-got:
		if p != "short-payload" {
			t.Fatalf("payload = %q", p)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("short WebSocket frame was held back waiting for more data")
	}
}

// waitValue hands the secret over to the upstream handler (a channel, so the closure needs no capture).
func waitValue(ch chan string) string { return <-ch }

// wsTextFrame builds an unmasked server text frame.
func wsTextFrame(s string) []byte { return wsFrameWith(0x01, true, s) }

// wsFrameWith builds an unmasked server frame with the given first byte flags (fin bit set separately),
// using the 7-bit / 16-bit length form.
func wsFrameWith(opcode byte, fin bool, s string) []byte {
	b0 := opcode
	if fin {
		b0 |= 0x80
	}
	b := []byte{b0}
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

// The other direction: the frames the agent sends reach the upstream. This proves the scrubbing pipe does
// not corrupt or swallow a client frame.
func TestWebSocketClientFrameReachesUpstream(t *testing.T) {
	gotCh := make(chan string, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, ok := serverUpgrade(w)
		if !ok {
			return
		}
		defer conn.Close()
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
	conn, _ := dialWSRelay(t, "acme~prod~ws2", "acme/prod/WS2", canaryValue(t), up.URL)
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
