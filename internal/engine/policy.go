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
	"sort"
	"strings"
)

// Req: agent request, as seen by the policy (without hop headers or session identity).
type Req struct {
	Session   string
	Scheme    string // origin scheme: http | https
	Authority string // normalized host:port of the targeted origin
	Method    string
	Target    string // path + query, encoded as received
	Header    http.Header
	Body      []byte
}

// Injection: replacement to perform on the wire, at the last moment (see proxy.injectConn).
type Injection struct {
	Placeholder string
	Secret      *model.Secret
	Scheme      string // bearer | raw | basic | part (part of a composite secret)
	User        string
	Part        int // for Scheme "part": index of the part
}

// Decision: result. If Allow, Header contains the markers in place of the fake tokens.
type Decision struct {
	Allow      bool
	Status     int
	Reason     string
	Header     http.Header
	Injections []Injection
	Secrets    []string
	// UsedAuth: canonical names of the Authorization/Cookie headers the policy actually consumed for
	// this request (the exact declared header(s) where a fake token matched, or the re-signed header).
	// Only those credentials may be relayed upstream; other caller Authorization/Cookie are dropped.
	UsedAuth map[string]bool
	Space    string // space concerned by a cross-space refusal (audit only)
	From     string // the session's own spaces (audit only)
}

// fakeForms: the fake token is public; we look for all its forms (raw, base64, base64url, hex).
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

// declaredMatch: the header value is exactly the declared location for this fake token.
func declaredMatch(loc model.Location, val, fake string) (user string, ok bool) {
	switch loc.Scheme {
	case "bearer":
		return "", val == "Bearer "+fake
	case "raw":
		return "", val == fake
	case "userraw": // "identifier:fake token" (Qonto): the identifier is public, only the fake token is replaced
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

// denySecret: a refusal concerning one secret; the audit line keeps its name and space (never a value).
func denySecret(s *model.Secret, status int, reason string) *Decision {
	return &Decision{Status: status, Reason: reason, Secrets: []string{s.Name}, Space: model.SpaceOf(s.Name)}
}

// Evaluate decides on a request. It never touches the real value, except to validate it (CR/LF/NUL).
func (e *Engine) Evaluate(r *Req) *Decision {
	d := e.evaluate(r)
	ev := audit.Event{Session: r.Session, Host: r.Authority, Method: r.Method, Reason: d.Reason, Result: "deny"}
	if d.Allow {
		ev.Result = "allow"
	}
	// NOTE: these lines carry secret names and spaces, possibly of spaces other than the session's (cross-space
	// refusals). That is accepted: the audit log is readable only by the owner UID (admin socket, console socket,
	// private agent socket); the public agent lane has no log route. Do not add a reader that is not owner-only
	// without filtering by space first.
	if d.Space != "" { // refusal about known secrets: keep the targeted secret and space in the audit only
		ev.Secret = strings.Join(d.Secrets, ",")
		ev.Space = d.Space
		ev.SessionSpace = d.From
	} else if d.Allow && len(d.Secrets) > 0 { // successful use: names only, never a value
		ev.Secret = strings.Join(d.Secrets, ",")
	}
	e.audit(ev)
	return d
}

func (e *Engine) evaluate(r *Req) *Decision {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.fault != "" {
		return deny(503, "rules unavailable (fail-closed)")
	}
	if e.locked {
		return deny(503, "vault locked")
	}
	if !e.sessionOKLocked(r.Session) {
		return deny(401, "session missing, unknown, expired or revoked")
	}
	decoded, _ := url.PathUnescape(r.Target)
	type use struct {
		s        *model.Secret
		declared []string // declared headers where the fake token is present exactly
		user     string
		scheme   string
		undecl   int
		gate     string // non-empty: the space policy refuses this secret for this session
	}
	var used []*use
	cur := e.sessions[r.Session]
	for _, s := range e.secrets {
		if cur != nil && cur.Secrets != nil && !cur.Secrets[s.ID] {
			continue // secret outside this session's scope
		}
		forms := fakeForms(s.Fake)
		if s.Sign != "" { // composite secret: all fake parts are forbidden outside the declared locations
			forms = nil
			for _, pt := range s.Parts {
				forms = append(forms, fakeForms(pt.Fake)...)
			}
		}
		u := &use{s: s}
		if cur != nil && cur.Agent {
			if e.Gate == nil { // fail closed: an agent session is never served without the space policy
				u.gate = "space policy unavailable (fail-closed)"
			} else if ok, why := e.Gate(cur.Label, cur.Caller, s.Name); !ok {
				u.gate = why
			}
		}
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
	consumed := map[string]bool{}
	for _, u := range used {
		s := u.s
		if u.undecl > 0 {
			return denySecret(s, 403, "fake token outside the declared location ("+s.Name+")")
		}
		max := s.Rule.MaxOccurrences
		if max <= 0 {
			max = 1
		}
		if s.Sign == "" && len(u.declared) > max {
			return denySecret(s, 403, "fake token repeated ("+s.Name+")")
		}
		if u.gate != "" {
			return &Decision{Status: 403, Reason: u.gate + " (" + s.Name + ")", Secrets: []string{s.Name}, Space: model.SpaceOf(s.Name)}
		}
		if !originAllowed(s, r.Authority) {
			return denySecret(s, 403, "secret not allowed for this host ("+s.Name+")")
		}
		if e.HostOK != nil && !e.HostOK(s.Name, r.Authority) {
			return &Decision{Status: 403, Reason: "host not in the allowed hosts of the space (" + s.Name + ")", Secrets: []string{s.Name}, Space: model.SpaceOf(s.Name)}
		}
		if len(s.Rule.Methods) > 0 && !contains(s.Rule.Methods, r.Method) {
			return denySecret(s, 403, "method not allowed for this secret ("+s.Name+")")
		}
		if len(s.Rule.PathPrefixes) > 0 && !hasPrefixAny(strings.SplitN(decoded, "?", 2)[0], s.Rule.PathPrefixes) {
			return denySecret(s, 403, "path not allowed for this secret ("+s.Name+")")
		}
		if len(s.Rule.PathPrefixes) > 0 && hasDotSegment(r.Target) {
			return denySecret(s, 403, "path with a . or .. segment not allowed for this secret ("+s.Name+")")
		}
		if v := s.Value.Bytes(); bytes.ContainsAny(v, "\r\n\x00") {
			return denySecret(s, 500, "invalid secret value ("+s.Name+")")
		}
		for _, hn := range u.declared {
			consumed[http.CanonicalHeaderKey(hn)] = true
		}
		if s.Sign != "" {
			injs, d := e.resign(s, r, h)
			if d != nil {
				if d.Space == "" {
					d.Secrets, d.Space = []string{s.Name}, model.SpaceOf(s.Name)
				}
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
	if cur != nil && cur.Spaces != nil {
		// A space-scoped session never reaches the host of a secret that belongs to another space (unless a
		// secret of its own scope covers the same host).
		var other *model.Secret
		mine := false
		for _, s := range e.secrets {
			if !originAllowed(s, r.Authority) {
				continue
			}
			if cur.Secrets == nil || cur.Secrets[s.ID] {
				mine = true
			} else if other == nil || s.Name < other.Name {
				other = s
			}
		}
		if !mine && other != nil && !matchAllow(cur.Allow, r.Authority) {
			return &Decision{Status: 403, Reason: "host refused: outside this session's spaces", Secrets: []string{other.Name}, Space: model.SpaceOf(other.Name), From: sortedKeys(cur.Spaces)}
		}
	}
	if len(used) == 0 {
		sess := e.sessions[r.Session]
		closed := e.Unknown == "closed" || (sess != nil && sess.Closed)
		if closed && !e.knownHostLocked(r.Authority) && !(sess != nil && matchAllow(sess.Allow, r.Authority)) {
			return deny(403, "host without a rule (closed session)")
		}
	}
	return &Decision{Allow: true, Status: 200, Header: h, Injections: inj, Secrets: names, UsedAuth: consumed}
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

// hasDotSegment reports whether the path of target (as received) has a "." or ".." segment, plain or
// percent-encoded, so that the path compared with the prefixes is the one served. Backslashes count as
// separators and ";" parameters are ignored.
func hasDotSegment(target string) bool {
	// Cut before decoding: an encoded "?" or "#" is part of the path.
	if i := strings.IndexAny(target, "?#"); i >= 0 {
		target = target[:i]
	}
	// Bounded: each pass reads the whole path.
	for pass := 0; pass < maxPathDecodes; pass++ {
		for _, seg := range strings.FieldsFunc(target, func(r rune) bool { return r == '/' || r == '\\' }) {
			if seg, _, _ = strings.Cut(seg, ";"); seg == "." || seg == ".." {
				return true
			}
		}
		next := decodeEscapes(target)
		if next == target {
			return false
		}
		target = next
	}
	return true // still encoded after that many passes: refused
}

// maxPathDecodes is the number of encoding levels examined in a path; a deeper one is refused.
const maxPathDecodes = 5

// decodeEscapes decodes the valid percent escapes once and keeps any other "%" as it is.
func decodeEscapes(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if v, err := hex.DecodeString(s[i+1 : i+3]); err == nil {
				b.WriteByte(v[0])
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func sortedKeys(m map[string]bool) string {
	l := make([]string, 0, len(m))
	for k := range m {
		l = append(l, k)
	}
	sort.Strings(l)
	return strings.Join(l, ",")
}
