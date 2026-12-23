// Package engine: core state (unlocked secrets, routes, sessions) and policy decision.
package engine

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"github.com/agentproto/consigne/internal/audit"
	"github.com/agentproto/consigne/internal/ca"
	"github.com/agentproto/consigne/internal/model"
	"github.com/agentproto/consigne/internal/secmem"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Route (relay mode): /relay/<name>/… -> origin.
type Route struct{ Scheme, Authority string }

type Session struct {
	ID      string
	Label   string
	Expires time.Time
	Revoked bool
	// Closed: hosts without a rule are refused for this session (otherwise: global Engine.Unknown handling).
	Closed bool
	// Allow: exceptions in a closed session (host, host:port or *.suffix); relayed without decryption.
	Allow []string
	// Secrets: identifiers (SecretMeta.ID) of the secrets the session may use (nil = all). The other fake tokens
	// are not recognized. An identifier survives a rename but not a deletion followed by a recreation.
	Secrets map[string]bool
	// Spaces: when non-nil, the session was opened for these spaces only; a request to the host of a secret
	// of another space is refused.
	Spaces map[string]bool
	// Strict: the session's blind tunnels refuse private and link-local addresses.
	Strict bool
	// Agent: opened on the agent lane; subject to the space gate (Engine.Gate).
	Agent bool
	// Caller: the peer identity the daemon attested when the session was opened (agent lane).
	Caller Caller
}

// Caller: identity of the process that opened a session, as attested by the kernel on the Unix socket.
// OK is false when the socket gives no credentials.
type Caller struct {
	UID int
	OK  bool
}

type Engine struct {
	mu        sync.RWMutex
	locked    bool
	fault     string
	secrets   map[string]*model.Secret
	routes    map[string]Route
	overrides map[string]string // name -> IP (forced resolution: tests and internal hosts)
	sessions  map[string]*Session
	CA        *ca.CA
	Audit     *audit.Log
	// Unknown: handling of a host without a rule — "open" (relayed, CONNECT as a blind tunnel) or "closed" (refused).
	Unknown string
	// Gate (optional): may the agent-lane session labelled `label` have the secret `secret` injected? It is
	// consulted on every request, so an expired or revoked grant cuts sessions that are already open. It is called
	// with the engine lock held and must not call back into the engine.
	Gate func(label string, caller Caller, secret string) (ok bool, reason string)
	// HostOK (optional): may the secret be injected for this host:port? (allowed hosts of its space). Same
	// constraints as Gate.
	HostOK func(secret, authority string) bool
	// PlainUpstream: (tests only) the upstream of an intercepted session is reached over plain HTTP.
	PlainUpstream bool
}

func New(a *audit.Log) *Engine {
	e := &Engine{locked: true, secrets: map[string]*model.Secret{}, routes: map[string]Route{}, overrides: map[string]string{}, sessions: map[string]*Session{}, Audit: a, Unknown: "open"}
	if a != nil {
		a.Guard = e.containsSecret
		a.LabelGuard = e.LabelLeaks
		a.Labeler = e.SessionLabel
	}
	return e
}

// ---------- states ----------

func (e *Engine) Locked() bool      { e.mu.RLock(); defer e.mu.RUnlock(); return e.locked }
func (e *Engine) SetFault(k string) { e.mu.Lock(); e.fault = k; e.mu.Unlock() }

// Install replaces the secrets (unlock or test configuration). The old ones are wiped.
func (e *Engine) Install(secrets []*model.Secret) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, s := range e.secrets {
		s.Wipe()
	}
	e.secrets = map[string]*model.Secret{}
	for _, s := range secrets {
		e.secrets[s.Name] = s
	}
	e.locked = false
}

// Lock wipes all values, masking patterns and the CA from memory.
func (e *Engine) Lock() {
	e.mu.Lock()
	for _, s := range e.secrets {
		s.Wipe()
	}
	e.secrets = map[string]*model.Secret{}
	e.locked = true
	for id, s := range e.sessions { // locking revokes scoped sessions (agent path): no resurrection at unlock
		if s.Secrets != nil {
			delete(e.sessions, id)
		}
	}
	if e.CA != nil {
		e.CA.Wipe()
		e.CA = nil
	}
	e.mu.Unlock()
	e.audit(audit.Event{Result: "lock"})
}

func (e *Engine) SetRoutes(r map[string]Route, ov map[string]string) {
	e.mu.Lock()
	e.routes, e.overrides = r, ov
	e.sessions = map[string]*Session{}
	e.fault = ""
	e.mu.Unlock()
}

// SetRoutesOnly replaces the relay routes without touching sessions (production: routes derived from the rules).
func (e *Engine) SetRoutesOnly(r map[string]Route) {
	e.mu.Lock()
	e.routes = r
	e.mu.Unlock()
}

func (e *Engine) Route(name string) (Route, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	r, ok := e.routes[name]
	return r, ok
}

// Override returns the forced address for a hostname.
func (e *Engine) Override(host string) (string, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	ip, ok := e.overrides[strings.ToLower(host)]
	return ip, ok
}

func (e *Engine) audit(ev audit.Event) {
	if e.Audit != nil {
		e.Audit.Record(ev)
	}
}

// ---------- sessions ----------

func (e *Engine) NewSession(label string, ttl time.Duration) *Session {
	return e.NewSessionOpts(label, ttl, false, nil)
}

func (e *Engine) NewSessionOpts(label string, ttl time.Duration, closed bool, allow []string) *Session {
	return e.NewSessionScoped(label, ttl, closed, allow, nil)
}

// NewSessionScoped: like NewSessionOpts, limited to these secret identifiers (nil = all). Purges expired
// or revoked sessions.
func (e *Engine) NewSessionScoped(label string, ttl time.Duration, closed bool, allow []string, secrets []string) *Session {
	b := make([]byte, 16)
	rand.Read(b)
	s := &Session{ID: "sess_" + hex.EncodeToString(b), Label: label, Expires: time.Now().Add(ttl), Closed: closed, Allow: allow}
	if secrets != nil {
		s.Secrets = map[string]bool{}
		for _, n := range secrets {
			s.Secrets[n] = true
		}
	}
	e.mu.Lock()
	now := time.Now()
	for id, o := range e.sessions {
		if o.Revoked || now.After(o.Expires) {
			delete(e.sessions, id)
		}
	}
	e.sessions[s.ID] = s
	e.mu.Unlock()
	return s
}

// SessionScope: the scope (secret identifiers) of a session, or nil if it has no scope or is unknown.
func (e *Engine) SessionScope(id string) map[string]bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if s := e.sessions[id]; s != nil {
		return s.Secrets
	}
	return nil
}

// SetSpaces marks a session as limited to these spaces (see Session.Spaces).
func (e *Engine) SetSpaces(id string, spaces []string) {
	e.mu.Lock()
	if s := e.sessions[id]; s != nil {
		s.Spaces = map[string]bool{}
		for _, sp := range spaces {
			s.Spaces[sp] = true
		}
	}
	e.mu.Unlock()
}

// SetSpaceHooks installs the space policy hooks (see Gate and HostOK).
func (e *Engine) SetSpaceHooks(gate func(label string, caller Caller, secret string) (bool, string), hostOK func(secret, authority string) bool) {
	e.mu.Lock()
	e.Gate, e.HostOK = gate, hostOK
	e.mu.Unlock()
}

// SetAgent marks a session as opened on the agent lane (see Session.Agent).
func (e *Engine) SetAgent(id string, c Caller) {
	e.mu.Lock()
	if s := e.sessions[id]; s != nil {
		s.Agent, s.Caller = true, c
	}
	e.mu.Unlock()
}

// SetStrict marks a session: its blind tunnels refuse private and local addresses.
func (e *Engine) SetStrict(id string) {
	e.mu.Lock()
	if s := e.sessions[id]; s != nil {
		s.Strict = true
	}
	e.mu.Unlock()
}

// SessionStrict: does the session impose the refusal of private addresses?
func (e *Engine) SessionStrict(id string) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	s := e.sessions[id]
	return s != nil && s.Strict
}

// RevokeScoped revokes the scoped sessions that carry this secret (secret deletion).
func (e *Engine) RevokeScoped(secretID string) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var ids []string
	for id, s := range e.sessions {
		if s.Secrets != nil && s.Secrets[secretID] {
			s.Revoked = true
			ids = append(ids, id)
		}
	}
	return ids
}

// RevokeAll revokes all the listed sessions.
func (e *Engine) RevokeIDs(ids []string) {
	e.mu.Lock()
	for _, id := range ids {
		if s := e.sessions[id]; s != nil {
			s.Revoked = true
		}
	}
	e.mu.Unlock()
}

func (e *Engine) Revoke(id string) {
	e.mu.Lock()
	if s := e.sessions[id]; s != nil {
		s.Revoked = true
	}
	e.mu.Unlock()
}

// SessionOK: the session exists and is neither revoked nor expired.
func (e *Engine) SessionOK(id string) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	s := e.sessions[id]
	return s != nil && !s.Revoked && time.Now().Before(s.Expires)
}

func (e *Engine) SessionCount() int { e.mu.RLock(); defer e.mu.RUnlock(); return len(e.sessions) }

// ActiveSessionCount: sessions neither revoked nor expired.
func (e *Engine) ActiveSessionCount() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	n := 0
	for _, s := range e.sessions {
		if !s.Revoked && time.Now().Before(s.Expires) {
			n++
		}
	}
	return n
}
func (e *Engine) SecretCount() int { e.mu.RLock(); defer e.mu.RUnlock(); return len(e.secrets) }

// SessionID extracts the session: X-Broker-Session header, otherwise Proxy-Authorization Basic (name "session").
func SessionID(h http.Header) string {
	if v := h.Get("X-Broker-Session"); v != "" {
		return v
	}
	if pa := h.Get("Proxy-Authorization"); strings.HasPrefix(pa, "Basic ") {
		if raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(pa, "Basic ")); err == nil {
			if u, p, ok := strings.Cut(string(raw), ":"); ok && (u == "session" || u == "") {
				return p
			}
		}
	}
	return ""
}

// ---------- hosts ----------

// NormAuthority: lowercase "host:port", default port according to the scheme.
func NormAuthority(scheme, a string) string {
	a = strings.ToLower(strings.TrimSpace(a))
	if i := strings.Index(a, "://"); i >= 0 {
		if u, err := url.Parse(a); err == nil {
			scheme, a = u.Scheme, u.Host
		}
	}
	h, p, err := net.SplitHostPort(a)
	if err != nil {
		h, p = strings.Trim(a, "[]"), ""
	}
	if p == "" {
		if scheme == "https" {
			p = "443"
		} else {
			p = "80"
		}
	}
	return net.JoinHostPort(h, p)
}

// HostHasRule: a secret rule targets this host:port (so the host is interceptable).
func (e *Engine) HostHasRule(authority string) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.hostHasRuleLocked(authority)
}

func (e *Engine) hostHasRuleLocked(authority string) bool {
	for _, s := range e.secrets {
		for _, o := range s.Rule.AllowedOrigins {
			if OriginMatches(o, authority) {
				return true
			}
		}
	}
	return false
}

// OriginMatches: the authority (normalized host:port) is covered by the rule's origin. An origin may start with
// "*." (https://*.amazonaws.com): any proper subdomain, same port; the bare domain is not covered.
func OriginMatches(origin, authority string) bool {
	for _, sch := range []string{"https", "http"} {
		n := NormAuthority(sch, origin)
		if n == authority {
			return true
		}
		h, p, _ := net.SplitHostPort(n)
		if strings.HasPrefix(h, "*.") {
			ah, ap, _ := net.SplitHostPort(authority)
			if ap == p && len(ah) > len(h)-1 && strings.HasSuffix(ah, h[1:]) {
				return true
			}
		}
	}
	return false
}

func (e *Engine) knownHostLocked(authority string) bool {
	if e.hostHasRuleLocked(authority) {
		return true
	}
	h, _, _ := net.SplitHostPort(authority)
	if _, ok := e.overrides[h]; ok {
		return true
	}
	for _, r := range e.routes {
		if NormAuthority(r.Scheme, r.Authority) == authority {
			return true
		}
	}
	return false
}

// AllowPrivate: the destination may be a private/local address (forced resolution or explicit rule).
func (e *Engine) AllowPrivate(authority string) bool {
	h, _, _ := net.SplitHostPort(authority)
	if _, ok := e.Override(h); ok {
		return true
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, s := range e.secrets {
		if s.Rule.AllowPrivate {
			for _, o := range s.Rule.AllowedOrigins {
				if OriginMatches(o, authority) {
					return true
				}
			}
		}
	}
	return false
}

// ---------- response masking ----------

// Patterns: forms of all the real values, for scrubbing responses and the log (no copy).
func (e *Engine) Patterns() [][]byte {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var out [][]byte
	for _, s := range e.secrets {
		for _, p := range s.Patterns {
			out = append(out, p.Bytes())
		}
	}
	return out
}

// SessionLabel returns the label a session was opened with ("" if unknown).
func (e *Engine) SessionLabel(id string) string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if s := e.sessions[id]; s != nil {
		return s.Label
	}
	return ""
}

// LabelLeaks: the text contains a secret value (any masked form) or a fake token. Run it on the whole label,
// before any truncation. Unlike containsSecret (8-byte floor, to keep response scrubbing free of noise), it also
// catches short values present in the vault: a form of 4 to 7 bytes matches as a substring, a form shorter than
// 4 bytes only when it is the entire label (a 1-3 byte value would otherwise redact almost every label).
func (e *Engine) LabelLeaks(text string) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, s := range e.secrets {
		for _, p := range s.Patterns {
			b := p.Bytes()
			switch {
			case len(b) >= 4 && bytes.Contains([]byte(text), b):
				return true
			case len(b) > 0 && len(b) < 4 && text == string(b):
				return true
			}
		}
		if s.Fake != "" && strings.Contains(text, s.Fake) {
			return true
		}
		for _, pt := range s.Parts {
			if pt.Fake != "" && strings.Contains(text, pt.Fake) {
				return true
			}
		}
	}
	return false
}

func (e *Engine) containsSecret(line []byte) bool {
	for _, p := range e.Patterns() {
		if len(p) >= 8 && bytes.Contains(line, p) {
			return true
		}
	}
	return false
}

// ScrubString masks the known values in a string (response headers).
func (e *Engine) ScrubString(s string) string {
	b := []byte(s)
	for _, p := range e.Patterns() {
		if len(p) >= 8 {
			b = bytes.ReplaceAll(b, p, []byte("[REDACTED]"))
		}
	}
	return string(b)
}

// MakePatterns computes the forms to mask for a value: raw, base64 (3 alignments), base64url, hex.
func MakePatterns(v []byte) []*secmem.Buf {
	var out []*secmem.Buf
	out = append(out, secmem.FromBytes(v))
	hx := make([]byte, hex.EncodedLen(len(v)))
	hex.Encode(hx, v)
	out = append(out, secmem.FromBytes(hx))
	secmem.Zero(hx)
	for off := 0; off < 3; off++ {
		pad := append(bytes.Repeat([]byte{'A'}, off), v...)
		enc := make([]byte, base64.RawStdEncoding.EncodedLen(len(pad)))
		base64.RawStdEncoding.Encode(enc, pad)
		secmem.Zero(pad)
		start := (off*4 + 2) / 3
		if len(enc)-3 > start+8 {
			sub := enc[start : len(enc)-3]
			out = append(out, secmem.FromBytes(sub))
			u := strings.NewReplacer("+", "-", "/", "_").Replace(string(sub))
			ub := []byte(u)
			out = append(out, secmem.FromBytes(ub))
			secmem.Zero(ub)
		}
		secmem.Zero(enc)
	}
	return out
}

// HostAllowed: "host", "host:port" or "*.suffix" list against a host:port authority (empty list: false).
func HostAllowed(list []string, authority string) bool {
	return matchAllow(list, NormAuthority("https", authority))
}

// matchAllow: "host", "host:port" or "*.suffix" against a normalized authority.
func matchAllow(list []string, authority string) bool {
	h, p, _ := net.SplitHostPort(authority)
	for _, a := range list {
		a = strings.ToLower(strings.TrimSpace(a))
		switch {
		case a == authority || a == h:
			return true
		case strings.HasPrefix(a, "*.") && strings.HasSuffix(h, a[1:]):
			return true
		case strings.HasPrefix(a, "*.") && strings.Contains(a, ":"):
			if ah, ap, err := net.SplitHostPort(a); err == nil && ap == p && strings.HasSuffix(h, ah[1:]) {
				return true
			}
		}
	}
	return false
}

// BlindAllowed: is an undecrypted tunnel to a host without a rule allowed for this session?
func (e *Engine) BlindAllowed(session, authority string) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	s := e.sessions[session]
	if s != nil && matchAllow(s.Allow, authority) {
		return true
	}
	return e.Unknown != "closed" && (s == nil || !s.Closed)
}

// LeaksSecret: the text contains a real value (or one of its encoded forms) known to the vault.
func (e *Engine) LeaksSecret(b []byte) bool { return e.containsSecret(b) }
