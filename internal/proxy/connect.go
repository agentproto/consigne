package proxy

import (
	"crypto/tls"
	"errors"
	"github.com/agentproto/consigne/internal/audit"
	"github.com/agentproto/consigne/internal/engine"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

func (h *Handler) connect(w http.ResponseWriter, r *http.Request) {
	sess := engine.SessionID(r.Header)
	auth := engine.NormAuthority("https", r.Host)
	host, _, err := net.SplitHostPort(auth)
	if err != nil {
		refuse(w, 400, "cible CONNECT invalide")
		return
	}
	// état et session : mêmes règles que pour une requête ordinaire
	probe := h.E.Evaluate(&engine.Req{Session: sess, Scheme: "https", Authority: auth, Method: "CONNECT", Header: http.Header{}})
	if !probe.Allow {
		if probe.Status == 401 {
			w.Header().Set("Proxy-Authenticate", `Basic realm="consigne"`)
			refuse(w, 407, probe.Reason)
			return
		}
		refuse(w, probe.Status, probe.Reason)
		return
	}
	isIP := net.ParseIP(host) != nil
	switch {
	case h.E.HostHasRule(auth) && isIP:
		refuse(w, 403, "adresse IP brute refusée pour un hôte à règle")
	case h.E.HostHasRule(auth):
		h.mitm(w, r, sess, auth, host)
	case !h.E.BlindAllowed(sess, auth):
		h.E.Audit.Record(audit.Event{Session: sess, Host: auth, Method: "CONNECT", Result: "deny", Reason: "hôte sans règle (session fermée)"})
		refuse(w, 403, "hôte sans règle (session fermée)")
	default:
		h.blind(w, r, auth, sess)
	}
}

// blind : tunnel non déchiffré (hôte sans règle en mode « ouvert »).
func (h *Handler) blind(w http.ResponseWriter, r *http.Request, auth, sess string) {
	up, err := h.dialRaw(r.Context(), auth, h.E.Unknown == "closed" || h.E.SessionStrict(sess))
	if err != nil {
		refuse(w, 502, "destination injoignable ou refusée")
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		up.Close()
		return
	}
	c, _, err := hj.Hijack()
	if err != nil {
		up.Close()
		return
	}
	c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	var wg sync.WaitGroup
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		io.Copy(dst, src)
		if t, ok := dst.(*net.TCPConn); ok {
			t.CloseWrite()
		}
	}
	wg.Add(2)
	go cp(up, c)
	go cp(c, up)
	wg.Wait()
	up.Close()
	c.Close()
}

// mitm : interception TLS pour un hôte à règle. SNI et Host intérieur doivent égaler l'hôte du CONNECT.
func (h *Handler) mitm(w http.ResponseWriter, r *http.Request, sess, auth, host string) {
	if h.E.CA == nil {
		refuse(w, 503, "autorité locale indisponible")
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		refuse(w, 500, "interception impossible")
		return
	}
	conn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"},
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if !strings.EqualFold(chi.ServerName, host) {
				h.E.Audit.Record(audit.Event{Session: sess, Host: auth, Method: "CONNECT", Result: "deny", Reason: "SNI différent de l'hôte du CONNECT"})
				return nil, errors.New("SNI différent de l'hôte du CONNECT")
			}
			return h.E.CA.Leaf(host)
		}}
	tc := tls.Server(conn, cfg)
	tc.SetDeadline(time.Now().Add(15 * time.Second))
	if err := tc.Handshake(); err != nil {
		conn.Close()
		return
	}
	tc.SetDeadline(time.Time{})
	inner := http.HandlerFunc(func(w2 http.ResponseWriter, r2 *http.Request) {
		if r2.URL.IsAbs() || r2.Method == http.MethodConnect {
			refuse(w2, 400, "forme de requête invalide dans le tunnel")
			return
		}
		if engine.NormAuthority("https", r2.Host) != auth {
			h.E.Audit.Record(audit.Event{Session: sess, Host: auth, Method: r2.Method, Result: "deny", Reason: "Host différent de l'hôte du CONNECT"})
			refuse(w2, 400, "Host différent de l'hôte du CONNECT")
			return
		}
		h.serve(w2, r2, sess, "https", auth, r2.RequestURI)
	})
	srv := &http.Server{Handler: inner, ReadHeaderTimeout: 15 * time.Second, MaxHeaderBytes: maxHeader, ErrorLog: nil}
	srv.SetKeepAlivesEnabled(false)
	srv.Serve(newOneConn(tc))
}

type oneConn struct {
	c    net.Conn
	once sync.Once
	took bool
	mu   sync.Mutex
	done chan struct{}
}

func newOneConn(c net.Conn) *oneConn {
	o := &oneConn{done: make(chan struct{})}
	o.c = &notifyConn{Conn: c, o: o}
	return o
}
func (o *oneConn) Accept() (net.Conn, error) {
	o.mu.Lock()
	if !o.took {
		o.took = true
		o.mu.Unlock()
		return o.c, nil
	}
	o.mu.Unlock()
	<-o.done
	return nil, net.ErrClosed
}
func (o *oneConn) Close() error   { o.once.Do(func() { close(o.done) }); return nil }
func (o *oneConn) Addr() net.Addr { return o.c.LocalAddr() }

type notifyConn struct {
	net.Conn
	o *oneConn
}

func (n *notifyConn) Close() error { n.o.Close(); return n.Conn.Close() }
