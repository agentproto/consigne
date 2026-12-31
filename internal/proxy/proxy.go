// Package proxy: HTTP relay (/relay/<route>/…), absolute-form HTTP proxy, CONNECT tunnel (blind or intercepted).
// The real value is only placed at the last moment, on the wire (injectConn), never in a Go header (string).
package proxy

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/tls"
	"errors"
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
	tr        *http.Transport
	once      sync.Once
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
		if hop[k] || (extra[k] && !(upgrade && (k == "Upgrade"))) {
			continue
		}
		// Authorization and Cookie: only the ones the policy used for this request reach the upstream
		// (an injected fake token, a re-signed V4 header). Any other credential of the caller is dropped.
		if plainAuth[k] && !used[k] {
			continue
		}
		h[k] = append([]string(nil), v...)
	}
	h.Set("Accept-Encoding", "gzip, deflate")
	if upgrade {
		h.Set("Connection", "Upgrade")
		h.Set("Upgrade", "websocket")
	}
	return h, upgrade
}

// usedAuth: the Authorization/Cookie header names the decision actually consumed for this request: the
// declared locations (header type) of each injected secret, and Authorization for a re-signed secret.
func usedAuth(inj []engine.Injection) map[string]bool {
	used := map[string]bool{}
	for _, i := range inj {
		if i.Secret == nil {
			continue
		}
		if i.Secret.Sign != "" { // re-signed request (AWS SigV4, OVH): the header is rewritten by the engine
			used["Authorization"] = true
			continue
		}
		for _, loc := range i.Secret.Rule.Locations {
			if loc.Type == "header" {
				used[http.CanonicalHeaderKey(loc.Name)] = true
			}
		}
	}
	return used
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
		refuse(w, 401, "session missing, unknown, expired or revoked")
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
	outHdr, upgrade := cleanHeader(dec.Header, usedAuth(dec.Injections))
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

func (h *Handler) relayResponse(w http.ResponseWriter, resp *http.Response) {
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	sse := strings.HasPrefix(ct, "text/event-stream")
	var body io.Reader = resp.Body
	decoded := false
	// Response encodings are only decoded for plain responses; SSE is text and arrives uncompressed here.
	if !sse {
		encs := []string{}
		for _, v := range resp.Header.Values("Content-Encoding") {
			for _, e := range strings.Split(v, ",") {
				if e = strings.ToLower(strings.TrimSpace(e)); e != "" && e != "identity" {
					encs = append(encs, e)
				}
			}
		}
		for i := len(encs) - 1; i >= 0; i-- {
			var err error
			switch encs[i] {
			case "gzip", "x-gzip":
				body, err = gzip.NewReader(body)
			case "deflate":
				br := newPeekReader(body)
				if br.looksZlib() {
					body, err = zlib.NewReader(br)
				} else {
					body = flate.NewReader(br)
				}
			default:
				err = errors.New("unsupported encoding")
			}
			if err != nil {
				refuse(w, 502, "response encoding unreadable or unsupported (fail-closed)")
				return
			}
			decoded = true
		}
	}
	// Scrub both plain responses and SSE: ScrubReader is a streaming reader (it only retains the longest
	// pattern - 1 bytes to catch a value split between two reads), so events still go out one by one, and
	// the loop below flushes after each read: at most one event of latency, not the whole stream.
	body = h.E.ScrubReader(io.LimitReader(body, maxDecode))
	wh := w.Header()
	for k, vs := range resp.Header {
		if hop[k] || k == "Content-Length" || (decoded && k == "Content-Encoding") || (!sse && k == "Content-Encoding" && decoded) {
			continue
		}
		for _, v := range vs {
			wh.Add(k, h.E.ScrubString(v))
		}
	}
	wh.Del("Content-Length")
	w.WriteHeader(resp.StatusCode)
	rc := http.NewResponseController(w)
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

func (h *Handler) upgrade(w http.ResponseWriter, resp *http.Response) {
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
		for _, v := range vs {
			fmt.Fprintf(&sb, "%s: %s\r\n", k, h.E.ScrubString(v))
		}
	}
	sb.WriteString("\r\n")
	brw.WriteString(sb.String())
	brw.Flush()
	done := make(chan struct{}, 2)
	// The upstream -> agent direction is scrubbed like every other response. The agent -> upstream direction
	// is NOT scrubbed: ScrubReader retains the longest pattern minus one byte to catch a value split between
	// two reads, so a request/response WebSocket (a frame, then a wait) would block until the next frame and
	// deadlock. Frame-aware scrubbing (per frame, preserving the mask and payload length) is the correct fix
	// and is not implemented here; docs/LIMITS.md says so. What matters for leaks is the upstream echo.
	go func() { _, _ = io.Copy(rwc, brw); done <- struct{}{} }()
	go func() { _, _ = io.Copy(conn, h.E.ScrubReader(rwc)); done <- struct{}{} }()
	<-done
}

// peekReader: detects the zlib header of a "deflate" (some servers send raw deflate).
type peekReader struct {
	r   io.Reader
	buf []byte
}

func newPeekReader(r io.Reader) *peekReader { return &peekReader{r: r} }
func (p *peekReader) looksZlib() bool {
	b := make([]byte, 2)
	n, _ := io.ReadFull(p.r, b)
	p.buf = b[:n]
	return n == 2 && b[0]&0x0f == 8 && (int(b[0])<<8|int(b[1]))%31 == 0
}
func (p *peekReader) Read(b []byte) (int, error) {
	if len(p.buf) > 0 {
		n := copy(b, p.buf)
		p.buf = p.buf[n:]
		return n, nil
	}
	return p.r.Read(b)
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
