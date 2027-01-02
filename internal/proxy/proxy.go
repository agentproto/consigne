// Package proxy: HTTP relay (/relay/<route>/…), absolute-form HTTP proxy, CONNECT tunnel (blind or intercepted).
// The real value is only placed at the last moment, on the wire (injectConn), never in a Go header (string).
package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"github.com/agentproto/consigne/internal/audit"
	"github.com/agentproto/consigne/internal/engine"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	maxBody   = 8 << 20
	maxHeader = 32 << 10 // headers < 64 KB write buffer: a marker is never split between two writes
	maxDecode = 256 << 20
)

type Handler struct {
	E    *engine.Engine
	Test func(w http.ResponseWriter, r *http.Request) bool // test adapter (testadapter build only)
	// RelayOnly serves nothing but /relay/<route>/… : no absolute-form proxying, no CONNECT, no test routes.
	// It is the handler of the optional non-loopback listener (serve --listen-remote).
	RelayOnly bool
	// RefusalWindow is the span over which session refusals share one journal line (zero: one minute).
	RefusalWindow time.Duration
	refusals      refusalLog
	tr            *http.Transport
	once          sync.Once
}

type ctxKey int

const (
	keyInj ctxKey = iota
	keyPeek
)

func (h *Handler) transport() *http.Transport {
	h.once.Do(func() {
		h.tr = &http.Transport{
			DisableCompression: true, DisableKeepAlives: true, Proxy: nil, ForceAttemptHTTP2: false,
			TLSNextProto:          map[string]func(string, *tls.Conn) http.RoundTripper{},
			DialContext:           h.dialPlain,
			DialTLSContext:        h.dialTLS,
			ResponseHeaderTimeout: 90 * time.Second, WriteBufferSize: 64 << 10,
		}
	})
	return h.tr
}

// NewServer builds the server: no persistent connection, raw Host kept, bounded headers and reads.
// ReadHeaderTimeout bounds a client that stalls in its headers; ReadTimeout bounds the whole request
// (headers + body) so that a stalled body cannot hold a connection: the body is read before the policy
// decision, so on a remote listener that wait must be bounded too (see docs/LIMITS.md).
func NewServer(h *Handler) *http.Server {
	s := &http.Server{Handler: h, ReadHeaderTimeout: 15 * time.Second, ReadTimeout: 60 * time.Second, MaxHeaderBytes: maxHeader,
		ErrorLog: log.New(io.Discard, "", 0),
		// `OPTIONS *` would otherwise be answered "200 OK" by net/http's general handler, before the
		// handler runs: on the remote listener that would be a path served without a session.
		DisableGeneralOptionsHandler: true,
		ConnContext:                  func(ctx context.Context, c net.Conn) context.Context { return context.WithValue(ctx, keyPeek, c) }}
	s.SetKeepAlivesEnabled(false)
	return s
}

// MaxConns is the number of client connections the server accepts at once (each one is short: keep-alives
// are off). Beyond that, the excess is held by a bounded semaphore instead of an unbounded goroutine.
const MaxConns = 128

// Listen returns a listener that admits at most MaxConns connections at a time (bounded before any read:
// the semaphore is taken in Accept, so a client that never sends anything still consumes one slot, and an
// excess client simply waits in the kernel backlog). The release happens when the connection closes.
func Listen(l net.Listener) net.Listener {
	return &limListener{Listener: l, sem: make(chan struct{}, MaxConns)}
}

type limListener struct {
	net.Listener
	sem chan struct{}
}

func (l *limListener) Accept() (net.Conn, error) {
	l.sem <- struct{}{}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &limConn{Conn: c, release: func() { <-l.sem }}, nil
}

type limConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

// PeekListener wraps connections to read the raw Host header(s) (Go hides them in absolute form).
func PeekListener(l net.Listener) net.Listener { return peekListener{l} }

type peekListener struct{ net.Listener }

func (p peekListener) Accept() (net.Conn, error) {
	c, err := p.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &peekConn{Conn: c}, nil
}

type peekConn struct {
	net.Conn
	mu    sync.Mutex
	buf   []byte
	done  bool
	hosts []string
}

func (c *peekConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	if !c.done && n > 0 {
		c.buf = append(c.buf, p[:n]...)
		if i := bytes.Index(c.buf, []byte("\r\n\r\n")); i >= 0 || len(c.buf) > maxHeader {
			c.done = true
			end := len(c.buf)
			if i >= 0 {
				end = i
			}
			for _, ln := range strings.Split(string(c.buf[:end]), "\r\n")[1:] {
				if k, v, ok := strings.Cut(ln, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "host") {
					c.hosts = append(c.hosts, strings.TrimSpace(v))
				}
			}
			c.buf = nil
		}
	}
	c.mu.Unlock()
	return n, err
}

func (c *peekConn) rawHosts() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.hosts...)
}

// ---------- entry ----------

func refuse(w http.ResponseWriter, status int, reason string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Connection", "close")
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"refused":true,"reason":%q}`+"\n", reason)
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// `OPTIONS *` is answered by net/http itself, before this handler ("200 OK"), on every listener:
	// RelayOnly must not expose that path, and nothing else is expected to use it.
	if r.Method == http.MethodOptions && r.RequestURI == "*" {
		refuse(w, 404, "this listener does not answer OPTIONS *")
		return
	}
	if h.RelayOnly && (r.Method == http.MethodConnect || r.URL.IsAbs() || !strings.HasPrefix(r.RequestURI, "/relay/")) {
		refuse(w, 404, "this listener only serves /relay/<route>/…")
		return
	}
	// The remote listener is HTTP only: no WebSocket/upgrade, so no extension negotiation can make a
	// payload opaque to the scrubber. SSE streams remain available.
	if h.RelayOnly && (r.Header.Get("Upgrade") != "" || strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade")) {
		refuse(w, 403, "websocket and protocol upgrades are disabled on the remote relay listener")
		return
	}
	if h.Test != nil && !r.URL.IsAbs() && strings.HasPrefix(r.URL.Path, "/_test/") && h.Test(w, r) {
		return
	}
	if r.Method == http.MethodConnect {
		h.connect(w, r)
		return
	}
	sess := engine.SessionID(r.Header)
	switch {
	case r.URL.IsAbs():
		if r.URL.Scheme != "http" {
			refuse(w, 400, "only http:// is accepted in absolute form (use CONNECT for https)")
			return
		}
		auth := engine.NormAuthority("http", r.URL.Host)
		if pc, ok := r.Context().Value(keyPeek).(*peekConn); ok {
			for _, hv := range pc.rawHosts() {
				if engine.NormAuthority("http", hv) != auth {
					h.E.Evaluate(denyProbe(sess, auth, r.Method))
					refuse(w, 400, "Host differs from the contacted host")
					return
				}
			}
		}
		h.serve(w, r, sess, "http", auth, targetOf(r.RequestURI))
	case strings.HasPrefix(r.RequestURI, "/relay/"):
		rest := strings.TrimPrefix(r.RequestURI, "/relay/")
		name, target, _ := strings.Cut(rest, "/")
		if i := strings.IndexByte(name, '?'); i >= 0 {
			name, target = name[:i], "/?"+name[i+1:]
		} else {
			target = "/" + target
		}
		// Session first: the answer must not depend on whether the route (a secret name) exists.
		if !h.E.SessionOK(sess) {
			h.refuseSession(w, sess, "", r.Method)
			return
		}
		rt, ok := h.E.Route(name)
		if !ok {
			refuse(w, 404, "unknown route")
			return
		}
		h.serve(w, r, sess, rt.Scheme, engine.NormAuthority(rt.Scheme, rt.Authority), target)
	default:
		refuse(w, 400, "proxy request expected (/relay/<route>/… or absolute form)")
	}
}

// denyProbe: logs a refusal without going through the policy (host inconsistency).
func denyProbe(sess, auth, method string) *engine.Req {
	return &engine.Req{Session: "", Authority: auth, Method: method, Header: http.Header{}, Scheme: "http"}
}

func targetOf(requestURI string) string {
	if i := strings.Index(requestURI, "://"); i >= 0 {
		rest := requestURI[i+3:]
		if j := strings.IndexAny(rest, "/?"); j >= 0 {
			if rest[j] == '?' {
				return "/" + rest[j:]
			}
			return rest[j:]
		}
		return "/"
	}
	return requestURI
}

var hop = map[string]bool{"Connection": true, "Keep-Alive": true, "Proxy-Authenticate": true, "Proxy-Authorization": true, "Proxy-Connection": true, "Te": true, "Trailer": true, "Transfer-Encoding": true, "Upgrade": true, "X-Broker-Session": true, "Content-Length": true, "Accept-Encoding": true, "Host": true}

// plainAuth: credentials the caller sends itself, which are never relayed upstream.
var plainAuth = map[string]bool{"Authorization": true, "Cookie": true}

// cleanHeader: the headers actually sent upstream. src is the header of the decision (fake tokens already
// replaced by placeholders); used names the Authorization/Cookie headers the policy consumed for this
// request (an injected token, a re-signed V4 header), which are the only credentials relayed.
func cleanHeader(src http.Header, used map[string]bool) (http.Header, bool) {
	h := http.Header{}
	upgrade := strings.EqualFold(src.Get("Upgrade"), "websocket") && strings.Contains(strings.ToLower(src.Get("Connection")), "upgrade")
	extra := map[string]bool{}
	for _, c := range strings.Split(src.Get("Connection"), ",") {
		extra[http.CanonicalHeaderKey(strings.TrimSpace(c))] = true
	}
	for k, v := range src {
		if hop[k] || (extra[k] && !(upgrade && (k == "Upgrade"))) || strings.EqualFold(k, "Sec-WebSocket-Extensions") {
			continue
		}
		// Authorization and Cookie: only the ones the policy used for this request reach the upstream
		// (an injected fake token, a re-signed V4 header). Any other credential of the caller is dropped.
		if plainAuth[k] && !used[k] {
			continue
		}
		h[k] = append([]string(nil), v...)
	}
	// No upstream compression: responses are scrubbed in clear, so we only accept identity. Any response
	// that still comes back with a Content-Encoding is refused (relayResponse, fail-closed).
	h.Set("Accept-Encoding", "identity")
	if upgrade {
		h.Set("Connection", "Upgrade")
		h.Set("Upgrade", "websocket")
	}
	return h, upgrade
}

func hostHeader(scheme, auth string) string {
	h, p, _ := net.SplitHostPort(auth)
	if (scheme == "https" && p == "443") || (scheme == "http" && p == "80") {
		if strings.Contains(h, ":") {
			return "[" + h + "]"
		}
		return h
	}
	return auth
}

func (h *Handler) serve(w http.ResponseWriter, r *http.Request, sess, scheme, auth, target string) {
	// Authenticate before touching the body: an unknown, expired or revoked session is refused without
	// reading (nor buffering) anything it sent. The full decision is still taken after the body is read.
	if !h.E.SessionOK(sess) {
		h.refuseSession(w, sess, auth, r.Method)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil || len(body) > maxBody {
		refuse(w, 413, "body too large or unreadable")
		return
	}
	// The decision is taken on the headers as sent (it must see the caller's credentials to decide); the
	// headers actually forwarded are then cleaned against that decision (see cleanHeader).
	dec := h.E.Evaluate(&engine.Req{Session: sess, Scheme: scheme, Authority: auth, Method: r.Method, Target: target, Header: r.Header, Body: body})
	if !dec.Allow {
		refuse(w, dec.Status, dec.Reason)
		return
	}
	// What goes on the wire: the headers of the decision (raw ones carried over, fake tokens already
	// replaced by placeholders), minus the caller's own Authorization/Cookie that the policy did not use.
	outHdr, upgrade := cleanHeader(dec.Header, dec.UsedAuth)
	outScheme := scheme
	if h.E.PlainUpstream {
		outScheme = "http"
	}
	u, err := url.Parse(outScheme + "://" + auth + target)
	if err != nil {
		refuse(w, 400, "invalid path")
		return
	}
	ctx := context.WithValue(r.Context(), keyInj, dec.Injections)
	var rd io.Reader = http.NoBody
	if len(body) > 0 {
		rd = bytes.NewReader(body)
	}
	out, err := http.NewRequestWithContext(ctx, r.Method, u.String(), rd)
	if err != nil {
		refuse(w, 400, "invalid request")
		return
	}
	out.Header = outHdr
	out.Host = hostHeader(outScheme, auth)
	out.ContentLength = int64(len(body))
	resp, err := h.transport().RoundTrip(out)
	if err != nil {
		h.E.Audit.Record(audit.Event{Session: sess, Host: auth, Method: r.Method, Result: "error", Reason: "transport: " + truncate(err.Error(), 160)})
		refuse(w, 502, "upstream error")
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusSwitchingProtocols && upgrade {
		h.upgrade(w, resp)
		return
	}
	h.relayResponse(w, resp)
}

// hasNonIdentityEncoding reports whether the response declares a Content-Encoding other than "identity".
func hasNonIdentityEncoding(hdr http.Header) bool {
	for _, v := range hdr.Values("Content-Encoding") {
		for _, e := range strings.Split(v, ",") {
			if e = strings.ToLower(strings.TrimSpace(e)); e != "" && e != "identity" {
				return true
			}
		}
	}
	return false
}

func (h *Handler) relayResponse(w http.ResponseWriter, resp *http.Response) {
	// The only legitimate 101 is the WebSocket upgrade handled before this function (and never on the remote
	// listener). An upstream answering 101 to an ordinary request is refused instead of passed through.
	if resp.StatusCode == http.StatusSwitchingProtocols {
		refuse(w, 502, "unexpected protocol switch from upstream refused")
		return
	}
	// Requests ask for Accept-Encoding: identity. If the upstream compresses anyway, an encoded body would
	// cross the scrubber opaque (a compressed SSE event could reveal a value once decoded by the client):
	// refuse it rather than relay something we cannot scrub.
	if hasNonIdentityEncoding(resp.Header) {
		// Fixed reason: never echo upstream-controlled header bytes into the refusal body.
		refuse(w, 502, "compressed upstream response refused")
		return
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	sse := strings.HasPrefix(ct, "text/event-stream")
	wh := w.Header()
	for k, vs := range resp.Header {
		if hop[k] || k == "Content-Length" || k == "Content-Encoding" {
			continue
		}
		for _, v := range vs {
			wh.Add(k, h.E.ScrubString(v))
		}
	}
	wh.Del("Content-Length")
	w.WriteHeader(resp.StatusCode)
	rc := http.NewResponseController(w)
	if sse {
		h.relaySSE(w, resp, rc)
		return
	}
	body := h.E.ScrubReader(io.LimitReader(resp.Body, maxDecode))
	buf := make([]byte, 32<<10)
	for {
		n, err := body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return // the agent left: closing the context cuts the upstream
			}
			rc.Flush()
		}
		if err == io.EOF {
			return
		}
		if err != nil { // upstream cut mid-stream: the agent must see it (no "clean" end)
			panic(http.ErrAbortHandler)
		}
	}
}

// maxSSEEvent bounds a single SSE event (bytes until its terminating blank line): beyond that the relay
// aborts instead of buffering an unbounded upstream stream.
const maxSSEEvent = 8 << 20

// relaySSE forwards each complete SSE event immediately: the raw bytes are buffered until the blank line
// that ends the event, then scrubbed as a whole (so a value split between two reads inside the event is
// caught) and written + flushed before waiting for the next event. Nothing is held back after a complete
// event, even when the event is shorter than the longest masked pattern. The separator is detected
// incrementally (one cursor over the pending event, no rescan of the whole buffer per read).
func (h *Handler) relaySSE(w http.ResponseWriter, resp *http.Response, rc *http.ResponseController) {
	buf := make([]byte, 32<<10)
	var pending []byte
	i, lineStart := 0, 0
	skipLF := false // a CR ended the previous read: a following LF belongs to the same CRLF
	emit := func(ev []byte) bool {
		if len(ev) == 0 {
			return true
		}
		if _, err := io.WriteString(w, h.E.ScrubString(string(ev))); err != nil {
			return false
		}
		rc.Flush()
		return true
	}
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			pending = append(pending, buf[:n]...)
			if skipLF {
				skipLF = false
				if i < len(pending) && pending[i] == '\n' {
					if i == 0 { // CR already ended/emitted the previous event: drop the LF half of CRLF
						pending = pending[1:]
					} else {
						i++
						lineStart++
					}
				}
			}
			for i < len(pending) {
				b := pending[i]
				if b != '\r' && b != '\n' {
					i++
					continue
				}
				nl := 1
				if b == '\r' {
					if i+1 < len(pending) && pending[i+1] == '\n' {
						nl = 2
					} else if i+1 == len(pending) {
						// A lone CR at the end of this read ends the line now (no waiting for the next
						// byte); if a LF arrives next, skipLF swallows it as the second half of CRLF.
						skipLF = true
					}
				}
				next := i + nl
				if i == lineStart { // empty line: the event ending here is complete
					if next > maxSSEEvent {
						panic(http.ErrAbortHandler) // event too large even if its separator is already here
					}
					if !emit(pending[:next]) {
						return
					}
					pending = pending[next:]
					i, lineStart = 0, 0
					continue
				}
				lineStart = next
				i = next
			}
			if len(pending) > maxSSEEvent {
				panic(http.ErrAbortHandler) // single event too large (no separator yet): fail closed
			}
		}
		if err == io.EOF {
			emit(pending) // trailing bytes without a final blank line: still delivered, scrubbed
			return
		}
		if err != nil {
			panic(http.ErrAbortHandler) // upstream cut mid-stream: the agent must see it
		}
	}
}

func (h *Handler) upgrade(w http.ResponseWriter, resp *http.Response) {
	// Any negotiated extension (permessage-deflate, …) would make the payload opaque to the scrubber, and
	// an encoded 101 response is not something we relay: refuse with a FIXED reason (no upstream value echoed).
	if resp.Header.Get("Sec-WebSocket-Extensions") != "" || hasNonIdentityEncoding(resp.Header) {
		refuse(w, 502, "websocket extension negotiation or encoded upgrade response refused")
		return
	}
	rwc, ok := resp.Body.(io.ReadWriteCloser)
	hj, ok2 := w.(http.Hijacker)
	if !ok || !ok2 {
		refuse(w, 502, "upgrade not possible")
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	defer rwc.Close()
	var sb strings.Builder
	fmt.Fprintf(&sb, "HTTP/1.1 101 Switching Protocols\r\n")
	for k, vs := range resp.Header {
		if strings.EqualFold(k, "Sec-WebSocket-Extensions") || strings.EqualFold(k, "Content-Encoding") {
			continue
		}
		for _, v := range vs {
			fmt.Fprintf(&sb, "%s: %s\r\n", k, h.E.ScrubString(v))
		}
	}
	sb.WriteString("\r\n")
	brw.WriteString(sb.String())
	brw.Flush()
	done := make(chan struct{}, 2)
	// The upstream -> agent direction goes through a frame codec (wsRelayUpstream): each frame (or complete
	// fragmented message) is decoded, scrubbed, re-encoded with recalculated lengths and written at once.
	// The agent -> upstream direction is NOT scrubbed (a request/response WebSocket would deadlock on a
	// pattern carry across frames); docs/LIMITS.md says so.
	go func() { _, _ = io.Copy(rwc, brw); done <- struct{}{} }()
	go func() { _ = h.wsRelayUpstream(conn, rwc); done <- struct{}{} }()
	<-done
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
