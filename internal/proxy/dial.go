package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"github.com/agentproto/consigne/internal/engine"
	"github.com/agentproto/consigne/internal/model"
	"github.com/agentproto/consigne/internal/secmem"
	"net"
	"time"
)

// resolve : adresse imposée, sinon DNS ; refuse loopback/privé/lien-local sauf autorisation (anti-rebond DNS, anti-SSRF).
func (h *Handler) resolve(ctx context.Context, authority string, strict bool) ([]string, error) {
	host, port, err := net.SplitHostPort(authority)
	if err != nil {
		return nil, err
	}
	if ip, ok := h.E.Override(host); ok {
		return []string{net.JoinHostPort(ip, port)}, nil
	}
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		as, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		for _, a := range as {
			ips = append(ips, a.IP)
		}
	}
	if len(ips) == 0 {
		return nil, errors.New("aucune adresse")
	}
	for _, ip := range ips {
		if (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsLinkLocalMulticast()) && strict && !h.E.AllowPrivate(authority) {
			return nil, errors.New("destination privée refusée")
		}
	}
	var out []string
	for _, ip := range ips {
		out = append(out, net.JoinHostPort(ip.String(), port))
	}
	return out, nil
}

func (h *Handler) dialRaw(ctx context.Context, authority string, strict bool) (net.Conn, error) {
	addrs, err := h.resolve(ctx, authority, strict)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	var last error
	for _, a := range addrs {
		c, err := d.DialContext(ctx, "tcp", a)
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, last
}

func (h *Handler) dialPlain(ctx context.Context, _, addr string) (net.Conn, error) {
	c, err := h.dialRaw(ctx, engine.NormAuthority("http", addr), true)
	if err != nil {
		return nil, err
	}
	return wrapInject(ctx, c), nil
}

func (h *Handler) dialTLS(ctx context.Context, _, addr string) (net.Conn, error) {
	raw, err := h.dialRaw(ctx, engine.NormAuthority("https", addr), true)
	if err != nil {
		return nil, err
	}
	host, _, _ := net.SplitHostPort(addr)
	tc := tls.Client(raw, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
	hc, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := tc.HandshakeContext(hc); err != nil {
		raw.Close()
		return nil, err
	}
	return wrapInject(ctx, tc), nil
}

func wrapInject(ctx context.Context, c net.Conn) net.Conn {
	inj, _ := ctx.Value(keyInj).([]engine.Injection)
	if len(inj) == 0 {
		return c
	}
	return &injectConn{Conn: c, inj: inj}
}

// injectConn remplace, à l'écriture, chaque marqueur par la vraie valeur (bearer/raw) ou base64(user:valeur) (basic).
// La copie contenant la valeur vit dans un tampon secmem, effacé juste après l'écriture.
type injectConn struct {
	net.Conn
	inj []engine.Injection
}

func (c *injectConn) Write(p []byte) (int, error) {
	hit := false
	for _, in := range c.inj {
		if bytes.Contains(p, []byte(in.Placeholder)) {
			hit = true
		}
	}
	if !hit {
		return c.Conn.Write(p)
	}
	tmp := secmem.New(len(p) + 4096)
	defer tmp.Wipe()
	cur := append(tmp.Bytes()[:0], p...)
	for _, in := range c.inj {
		ph := []byte(in.Placeholder)
		i := bytes.Index(cur, ph)
		if i < 0 {
			continue
		}
		val := in.Secret.Value.Bytes()
		var rep []byte
		var repBuf *secmem.Buf
		if in.Scheme == "basic" {
			raw := secmem.New(len(in.User) + 1 + len(val))
			copy(raw.Bytes(), in.User+":")
			copy(raw.Bytes()[len(in.User)+1:], val)
			repBuf = secmem.New(base64.StdEncoding.EncodedLen(raw.Len()))
			base64.StdEncoding.Encode(repBuf.Bytes(), raw.Bytes())
			raw.Wipe()
			rep = repBuf.Bytes()
		} else if in.Scheme == "part" {
			rep = model.PartBytes(val, in.Part) // tranche de la valeur (secmem), sans copie
		} else {
			rep = val
		}
		if len(cur)-len(ph)+len(rep) > cap(tmp.Bytes()) {
			repBuf.Wipe()
			return 0, errors.New("tampon d'injection insuffisant")
		}
		tail := secmem.New(len(cur) - i - len(ph))
		copy(tail.Bytes(), cur[i+len(ph):])
		cur = append(append(cur[:i], rep...), tail.Bytes()...)
		tail.Wipe()
		repBuf.Wipe()
	}
	_, err := c.Conn.Write(cur)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}
