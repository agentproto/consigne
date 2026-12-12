// Package engine : état du cœur (secrets déverrouillés, routes, sessions) et décision de politique.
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

// Route (mode relais) : /relay/<nom>/… -> origine.
type Route struct{ Scheme, Authority string }

type Session struct {
	ID      string
	Label   string
	Expires time.Time
	Revoked bool
	// Closed : hôtes sans règle refusés pour cette session (sinon : traitement global Engine.Unknown).
	Closed bool
	// Allow : exceptions en session fermée (hôte, hôte:port ou *.suffixe) ; relayées sans déchiffrement.
	Allow []string
	// Secrets : identifiants (SecretMeta.ID) des secrets que la session peut utiliser (nil = tous). Les autres faux jetons
	// ne sont pas reconnus. Un identifiant survit au renommage mais pas à une suppression suivie d'une recréation.
	Secrets map[string]bool
	// Strict : les tunnels aveugles de la session refusent les adresses privées et de lien local.
	Strict bool
}

type Engine struct {
	mu        sync.RWMutex
	locked    bool
	fault     string
	secrets   map[string]*model.Secret
	routes    map[string]Route
	overrides map[string]string // nom -> IP (résolution imposée : essais et hôtes internes)
	sessions  map[string]*Session
	CA        *ca.CA
	Audit     *audit.Log
	// Unknown : traitement d'un hôte sans règle — "open" (relayé, CONNECT en tunnel aveugle) ou "closed" (refusé).
	Unknown string
	// PlainUpstream : (essais seulement) l'amont d'une session interceptée est joint en HTTP clair.
	PlainUpstream bool
}

func New(a *audit.Log) *Engine {
	e := &Engine{locked: true, secrets: map[string]*model.Secret{}, routes: map[string]Route{}, overrides: map[string]string{}, sessions: map[string]*Session{}, Audit: a, Unknown: "open"}
	if a != nil {
		a.Guard = e.containsSecret
	}
	return e
}

// ---------- états ----------

func (e *Engine) Locked() bool      { e.mu.RLock(); defer e.mu.RUnlock(); return e.locked }
func (e *Engine) SetFault(k string) { e.mu.Lock(); e.fault = k; e.mu.Unlock() }

// Install remplace les secrets (déverrouillage ou configuration d'essai). Les anciens sont effacés.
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

// Lock efface toutes les valeurs, les motifs de masquage et l'AC en mémoire.
func (e *Engine) Lock() {
	e.mu.Lock()
	for _, s := range e.secrets {
		s.Wipe()
	}
	e.secrets = map[string]*model.Secret{}
	e.locked = true
	for id, s := range e.sessions { // verrouiller révoque les sessions à portée (voie agent) : pas de résurrection au déverrouillage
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

// SetRoutesOnly remplace les routes du relais sans toucher aux sessions (production : routes dérivées des règles).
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

// Override renvoie l'adresse imposée pour un nom d'hôte.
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

// NewSessionScoped : comme NewSessionOpts, limitée à ces identifiants de secrets (nil = tous). Purge les sessions
// expirées ou révoquées.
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

// SessionScope : la portée (identifiants de secrets) d'une session, ou nil si elle est sans portée ou inconnue.
func (e *Engine) SessionScope(id string) map[string]bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if s := e.sessions[id]; s != nil {
		return s.Secrets
	}
	return nil
}

// SetStrict marque une session : ses tunnels aveugles refusent les adresses privées et locales.
func (e *Engine) SetStrict(id string) {
	e.mu.Lock()
	if s := e.sessions[id]; s != nil {
		s.Strict = true
	}
	e.mu.Unlock()
}

// SessionStrict : la session impose-t-elle le refus des adresses privées ?
func (e *Engine) SessionStrict(id string) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	s := e.sessions[id]
	return s != nil && s.Strict
}

// RevokeScoped révoque les sessions limitées qui portent ce secret (suppression du secret).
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

// RevokeAll révoque toutes les sessions listées.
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

// SessionOK : la session existe, n'est pas révoquée ni expirée.
func (e *Engine) SessionOK(id string) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	s := e.sessions[id]
	return s != nil && !s.Revoked && time.Now().Before(s.Expires)
}

func (e *Engine) SessionCount() int { e.mu.RLock(); defer e.mu.RUnlock(); return len(e.sessions) }
func (e *Engine) SecretCount() int  { e.mu.RLock(); defer e.mu.RUnlock(); return len(e.secrets) }

// SessionID extrait la session : en-tête X-Broker-Session, sinon Proxy-Authorization Basic (nom « session »).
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

// ---------- hôtes ----------

// NormAuthority : « hôte:port » en minuscules, port par défaut selon le schéma.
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

// HostHasRule : une règle de secret vise cet hôte:port (donc l'hôte est interceptable).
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

// OriginMatches : l'autorité (hôte:port normalisé) est couverte par l'origine de la règle. Une origine peut commencer par
// « *. » (https://*.amazonaws.com) : tout sous-domaine propre, même port ; le domaine nu n'est pas couvert.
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

// AllowPrivate : la destination peut être une adresse privée/locale (résolution imposée ou règle explicite).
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

// ---------- masquage des réponses ----------

// Patterns : formes de toutes les vraies valeurs, pour le nettoyage des réponses et du journal (pas de copie).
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

func (e *Engine) containsSecret(line []byte) bool {
	for _, p := range e.Patterns() {
		if len(p) >= 8 && bytes.Contains(line, p) {
			return true
		}
	}
	return false
}

// ScrubString masque les valeurs connues dans une chaîne (en-têtes de réponse).
func (e *Engine) ScrubString(s string) string {
	b := []byte(s)
	for _, p := range e.Patterns() {
		if len(p) >= 8 {
			b = bytes.ReplaceAll(b, p, []byte("[REDACTED]"))
		}
	}
	return string(b)
}

// MakePatterns calcule les formes à masquer d'une valeur : brute, base64 (3 alignements), base64url, hex.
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

// matchAllow : « hôte », « hôte:port » ou « *.suffixe » contre une autorité normalisée.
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

// BlindAllowed : un tunnel non déchiffré vers un hôte sans règle est-il permis pour cette session ?
func (e *Engine) BlindAllowed(session, authority string) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	s := e.sessions[session]
	if s != nil && matchAllow(s.Allow, authority) {
		return true
	}
	return e.Unknown != "closed" && (s == nil || !s.Closed)
}

// LeaksSecret : le texte contient une vraie valeur (ou une de ses formes encodées) connue du coffre.
func (e *Engine) LeaksSecret(b []byte) bool { return e.containsSecret(b) }
