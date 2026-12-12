package engine

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"github.com/agentproto/consigne/internal/audit"
	"github.com/agentproto/consigne/internal/model"
	"net/http"
	"net/url"
	"strings"
)

// Req : requête de l'agent, vue par la politique (sans les en-têtes de saut ni l'identité de session).
type Req struct {
	Session   string
	Scheme    string // schéma de l'origine : http | https
	Authority string // hôte:port normalisé de l'origine visée
	Method    string
	Target    string // chemin + requête, encodés tels que reçus
	Header    http.Header
	Body      []byte
}

// Injection : remplacement à faire sur le fil, au dernier moment (voir proxy.injectConn).
type Injection struct {
	Placeholder string
	Secret      *model.Secret
	Scheme      string // bearer | raw | basic | part (partie d'un secret composé)
	User        string
	Part        int // pour Scheme "part" : indice de la partie
}

// Decision : résultat. Si Allow, Header contient les marqueurs à la place des faux jetons.
type Decision struct {
	Allow      bool
	Status     int
	Reason     string
	Header     http.Header
	Injections []Injection
	Secrets    []string
}

// fakeForms : le faux jeton est public ; on cherche toutes ses formes (brute, base64, base64url, hex).
func fakeForms(f string) [][]byte {
	v := []byte(f)
	out := [][]byte{v, []byte(hex.EncodeToString(v))}
	for off := 0; off < 3; off++ {
		enc := base64.RawStdEncoding.EncodeToString(append(bytes.Repeat([]byte{'A'}, off), v...))
		start := (off*4 + 2) / 3
		if len(enc)-3 > start+8 {
			sub := enc[start : len(enc)-3]
			out = append(out, []byte(sub), []byte(strings.NewReplacer("+", "-", "/", "_").Replace(sub)))
		}
	}
	return out
}

func hasForm(hay []byte, forms [][]byte) bool {
	for _, f := range forms {
		if bytes.Contains(hay, f) {
			return true
		}
	}
	return false
}

func decodeB64(s string) ([]byte, bool) {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, true
		}
	}
	return nil, false
}

// declaredMatch : la valeur d'en-tête est exactement l'emplacement déclaré pour ce faux jeton.
func declaredMatch(loc model.Location, val, fake string) (user string, ok bool) {
	switch loc.Scheme {
	case "bearer":
		return "", val == "Bearer "+fake
	case "raw":
		return "", val == fake
	case "userraw": // « identifiant:faux jeton » (Qonto) : l'identifiant est public, seul le faux jeton est remplacé
		u, f, ok := strings.Cut(val, ":")
		return u, ok && f == fake && u != "" && (loc.User == "" || u == loc.User)
	case "basic":
		if !strings.HasPrefix(val, "Basic ") {
			return "", false
		}
		raw, good := decodeB64(strings.TrimPrefix(val, "Basic "))
		if !good {
			return "", false
		}
		u, p, found := strings.Cut(string(raw), ":")
		if !found || p != fake || strings.Contains(u, ":") || (loc.User != "" && u != loc.User) {
			return "", false
		}
		return u, true
	}
	return "", false
}

func newPlaceholder() string {
	b := make([]byte, 12)
	rand.Read(b)
	return "SBPH" + hex.EncodeToString(b)
}

func deny(status int, reason string) *Decision { return &Decision{Status: status, Reason: reason} }

// Evaluate décide d'une requête. Elle ne touche jamais la vraie valeur, sauf pour la valider (CR/LF/NUL).
func (e *Engine) Evaluate(r *Req) *Decision {
	d := e.evaluate(r)
	ev := audit.Event{Session: r.Session, Host: r.Authority, Method: r.Method, Reason: d.Reason, Result: "deny"}
	if d.Allow {
		ev.Result = "allow"
		ev.Secret = strings.Join(d.Secrets, ",")
	}
	e.audit(ev)
	return d
}

func (e *Engine) evaluate(r *Req) *Decision {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.fault != "" {
		return deny(503, "règles indisponibles (fail-closed)")
	}
	if e.locked {
		return deny(503, "coffre verrouillé")
	}
	if !e.sessionOKLocked(r.Session) {
		return deny(401, "session absente, inconnue, expirée ou révoquée")
	}
	decoded, _ := url.PathUnescape(r.Target)
	type use struct {
		s        *model.Secret
		declared []string // en-têtes déclarés où le faux jeton est exactement présent
		user     string
		scheme   string
		undecl   int
	}
	var used []*use
	cur := e.sessions[r.Session]
	for _, s := range e.secrets {
		if cur != nil && cur.Secrets != nil && !cur.Secrets[s.Name] {
			continue // secret hors de la portée de cette session
		}
		forms := fakeForms(s.Fake)
		if s.Sign != "" { // secret composé : toutes les parties factices sont interdites hors des emplacements déclarés
			forms = nil
			for _, pt := range s.Parts {
				forms = append(forms, fakeForms(pt.Fake)...)
			}
		}
		u := &use{s: s}
		for name, vals := range r.Header {
			for _, v := range vals {
				matched := false
				if s.Sign != "" && signHeaderMatch(s, name, v) {
					u.declared = append(u.declared, name)
					matched = true
				}
				for _, loc := range s.Rule.Locations {
					if loc.Type == "header" && strings.EqualFold(loc.Name, name) {
						if usr, ok := declaredMatch(loc, v, s.Fake); ok {
							u.declared = append(u.declared, name)
							u.user, u.scheme = usr, loc.Scheme
							matched = true
						}
					}
				}
				if !matched && hasForm([]byte(v), forms) {
					u.undecl++
				}
			}
		}
		if hasForm([]byte(r.Target), forms) || hasForm([]byte(decoded), forms) {
			u.undecl++
		}
		if hasForm(r.Body, forms) {
			u.undecl++
		}
		if len(u.declared)+u.undecl > 0 {
			used = append(used, u)
		}
	}
	h := r.Header.Clone()
	var inj []Injection
	var names []string
	for _, u := range used {
		s := u.s
		if u.undecl > 0 {
			return deny(403, "faux jeton hors de l'emplacement déclaré ("+s.Name+")")
		}
		max := s.Rule.MaxOccurrences
		if max <= 0 {
			max = 1
		}
		if s.Sign == "" && len(u.declared) > max {
			return deny(403, "faux jeton répété ("+s.Name+")")
		}
		if !originAllowed(s, r.Authority) {
			return deny(403, "secret non autorisé pour cet hôte ("+s.Name+")")
		}
		if len(s.Rule.Methods) > 0 && !contains(s.Rule.Methods, r.Method) {
			return deny(403, "méthode non autorisée pour ce secret ("+s.Name+")")
		}
		if len(s.Rule.PathPrefixes) > 0 && !hasPrefixAny(strings.SplitN(decoded, "?", 2)[0], s.Rule.PathPrefixes) {
			return deny(403, "chemin non autorisé pour ce secret ("+s.Name+")")
		}
		if v := s.Value.Bytes(); bytes.ContainsAny(v, "\r\n\x00") {
			return deny(500, "valeur de secret invalide ("+s.Name+")")
		}
		if s.Sign != "" {
			injs, d := e.resign(s, r, h)
			if d != nil {
				return d
			}
			inj = append(inj, injs...)
			names = append(names, s.Name)
			continue
		}
		ph := newPlaceholder()
		for _, hn := range u.declared {
			vals := h[hn]
			for i := range vals {
				switch u.scheme {
				case "bearer":
					vals[i] = "Bearer " + ph
				case "basic":
					vals[i] = "Basic " + ph
				case "userraw":
					vals[i] = u.user + ":" + ph
				default:
					vals[i] = ph
				}
			}
		}
		scheme := u.scheme
		if scheme == "userraw" {
			scheme = "raw"
		}
		inj = append(inj, Injection{Placeholder: ph, Secret: s, Scheme: scheme, User: u.user})
		names = append(names, s.Name)
	}
	if len(used) == 0 {
		sess := e.sessions[r.Session]
		closed := e.Unknown == "closed" || (sess != nil && sess.Closed)
		if closed && !e.knownHostLocked(r.Authority) && !(sess != nil && matchAllow(sess.Allow, r.Authority)) {
			return deny(403, "hôte sans règle (session fermée)")
		}
	}
	return &Decision{Allow: true, Status: 200, Header: h, Injections: inj, Secrets: names}
}

func (e *Engine) sessionOKLocked(id string) bool {
	s := e.sessions[id]
	return s != nil && !s.Revoked && timeNow().Before(s.Expires)
}

func originAllowed(s *model.Secret, authority string) bool {
	for _, o := range s.Rule.AllowedOrigins {
		if OriginMatches(o, authority) {
			return true
		}
	}
	return false
}
func contains(l []string, v string) bool {
	for _, x := range l {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}
func hasPrefixAny(p string, pre []string) bool {
	for _, x := range pre {
		if strings.HasPrefix(p, x) {
			return true
		}
	}
	return false
}
