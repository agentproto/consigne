package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/agentproto/consigne/internal/audit"
	"github.com/agentproto/consigne/internal/engine"
	"github.com/agentproto/consigne/internal/model"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Request: additional access request made by an agent (extra methods and/or paths on an existing secret).
// It stays pending until the human decides (CLI approve / deny, or an approval relay plugged into it).
type Request struct {
	ID           string   `json:"id"`
	Secret       string   `json:"secret"`
	Space        string   `json:"space,omitempty"` // space request: a grant for the whole space (Secret is empty)
	Label        string   `json:"label,omitempty"` // space request: session label the grant is bound to
	TTL          string   `json:"ttl,omitempty"`   // space request: requested lifetime of the grant
	UID          *int     `json:"uid,omitempty"`   // space request: attested peer UID of the requester (the grant is bound to it)
	Methods      []string `json:"methods,omitempty"`
	PathPrefixes []string `json:"path_prefixes,omitempty"`
	Reason       string   `json:"reason"`
	Client       string   `json:"client,omitempty"` // label supplied by the agent (untrusted)
	Status       string   `json:"status"`           // pending | approved | denied
	Created      string   `json:"created"`
	Decided      string   `json:"decided,omitempty"`
	Note         string   `json:"note,omitempty"`
	Deduped      bool     `json:"deduped,omitempty"` // only on an answer: an identical pending request already existed (never stored)
}

const maxPending = 50

var validMethods = []string{"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}

type reqStore struct {
	mu   sync.Mutex
	list []*Request
	load bool
}

// cleanText: text meant for the human, without control characters or terminal formatting (display anti-injection).
func cleanText(s string, max int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == ' ' || r == ' ' {
			r = ' '
		}
		b.WriteRune(r)
		if n++; n >= max {
			break
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func (k *Core) reqPath() string { return filepath.Join(k.Dir, "requests.json") }

func (k *Core) loadReqs() {
	if k.rs.load {
		return
	}
	k.rs.load = true
	if b, err := os.ReadFile(k.reqPath()); err == nil {
		json.Unmarshal(b, &k.rs.list)
	}
}

func (k *Core) saveReqs() error {
	b, _ := json.MarshalIndent(k.rs.list, "", "  ")
	tmp := k.reqPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, k.reqPath())
}

func (k *Core) PendingCount() int {
	k.rs.mu.Lock()
	defer k.rs.mu.Unlock()
	k.loadReqs()
	n := 0
	for _, r := range k.rs.list {
		if r.Status == "pending" {
			n++
		}
	}
	return n
}

// CreateRequest records a pending request. Never a value: the text is filtered against the vault's real values.
func (k *Core) CreateRequest(secret string, methods, prefixes []string, reason, client string) (*Request, error) {
	secret = strings.TrimSpace(secret)
	reason, client = cleanText(reason, 500), cleanText(client, 80)
	if reason == "" {
		return nil, errors.New("reason required (1 to 500 characters)")
	}
	if k.E.LeaksSecret([]byte(secret + " " + reason + " " + client + " " + strings.Join(prefixes, " "))) {
		k.E.Audit.Record(audit.Event{Result: "leak-guard", Secret: secret, Reason: "access request refused: contains a secret value"})
		return nil, errors.New("refused: the request contains a secret value")
	}
	var ms []string
	for _, m := range methods {
		m = strings.ToUpper(strings.TrimSpace(m))
		if !has(validMethods, m) {
			return nil, errors.New("unrecognized method: " + cleanText(m, 12))
		}
		if !has(ms, m) {
			ms = append(ms, m)
		}
	}
	var ps []string
	for _, p := range prefixes {
		if !strings.HasPrefix(p, "/") || len(p) > 200 || strings.ContainsAny(p, " \t\r\n?#") || cleanText(p, 200) != p {
			return nil, errors.New("invalid path prefix (starts with /, no space or ? #)")
		}
		ps = append(ps, p)
	}
	if len(ms) == 0 && len(ps) == 0 {
		return nil, errors.New("request at least one method or one path prefix")
	}
	k.mu.Lock()
	if k.c == nil {
		k.mu.Unlock()
		return nil, errors.New("vault locked: the user must unlock it")
	}
	var meta *model.SecretMeta
	for i := range k.c.Meta.Secrets {
		if k.c.Meta.Secrets[i].Name == secret {
			m := k.c.Meta.Secrets[i]
			meta = &m
		}
	}
	k.mu.Unlock()
	if meta == nil {
		return nil, errors.New("unknown secret (secrets_list gives the names); a new secret must be added by the user")
	}
	if len(extendNeeded(meta.Rule, ms, nil)) == 0 && coversPrefixes(meta.Rule, ps) {
		return nil, errors.New("already allowed by the current rule")
	}
	k.rs.mu.Lock()
	defer k.rs.mu.Unlock()
	k.loadReqs()
	k.mu.Lock() // does the secret STILL exist (renamed or deleted in the meantime)? order: requests then vault
	still := false
	if k.c != nil {
		for i := range k.c.Meta.Secrets {
			if k.c.Meta.Secrets[i].Name == secret {
				still = true
			}
		}
	}
	k.mu.Unlock()
	if !still {
		return nil, errors.New("unknown secret (renamed or deleted in the meantime)")
	}
	pending := 0
	for _, r := range k.rs.list {
		if r.Status != "pending" {
			continue
		}
		pending++
		if r.Secret == secret && strings.Join(r.Methods, ",") == strings.Join(ms, ",") && strings.Join(r.PathPrefixes, ",") == strings.Join(ps, ",") {
			return r, nil // same request already pending
		}
	}
	if pending >= maxPending {
		return nil, errors.New("too many pending requests (50): the user must process some")
	}
	rid, err := newID("req_", func(id string) bool {
		for _, x := range k.rs.list {
			if x.ID == id {
				return true
			}
		}
		return false
	})
	if err != nil {
		return nil, err
	}
	r := &Request{ID: rid, Secret: secret, Methods: ms, PathPrefixes: ps, Reason: reason, Client: client, Status: "pending", Created: time.Now().UTC().Format(time.RFC3339)}
	k.rs.list = append(k.rs.list, r)
	if err := k.saveReqs(); err != nil {
		return nil, err
	}
	k.E.Audit.Record(audit.Event{Result: "request", Secret: secret, Method: strings.Join(ms, ","), Reason: r.ID + ": access request pending"})
	return r, nil
}

func has(l []string, x string) bool {
	for _, v := range l {
		if v == x {
			return true
		}
	}
	return false
}

// extendNeeded: requested methods not covered by the rule (a rule without methods = all).
func extendNeeded(r model.Rule, ms, _ []string) []string {
	if len(r.Methods) == 0 {
		return nil
	}
	var need []string
	for _, m := range ms {
		ok := false
		for _, x := range r.Methods {
			if strings.EqualFold(x, m) {
				ok = true
			}
		}
		if !ok {
			need = append(need, m)
		}
	}
	return need
}

func coversPrefixes(r model.Rule, ps []string) bool {
	if len(r.PathPrefixes) == 0 {
		return true
	}
	for _, p := range ps {
		ok := false
		for _, x := range r.PathPrefixes {
			if strings.HasPrefix(p, x) {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func (k *Core) ListRequests(status string) []Request {
	k.rs.mu.Lock()
	defer k.rs.mu.Unlock()
	k.loadReqs()
	out := []Request{}
	for _, r := range k.rs.list {
		if status == "" || status == "all" || r.Status == status {
			out = append(out, *r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created < out[j].Created })
	return out
}

func (k *Core) GetRequest(id string) (Request, bool) {
	k.rs.mu.Lock()
	defer k.rs.mu.Unlock()
	k.loadReqs()
	for _, r := range k.rs.list {
		if r.ID == id {
			return *r, true
		}
	}
	return Request{}, false
}

// Decide approves (the secret's rule is extended, vault saved) or refuses. Reserved to the administration API.
func (k *Core) Decide(id string, approve bool, note string) (*Request, error) {
	note = cleanText(note, 200)
	k.rs.mu.Lock()
	defer k.rs.mu.Unlock()
	k.loadReqs()
	var r *Request
	for _, x := range k.rs.list {
		if x.ID == id {
			r = x
		}
	}
	if r == nil {
		return nil, errors.New("unknown request")
	}
	if r.Status != "pending" {
		return nil, errors.New("request already processed (" + r.Status + ")")
	}
	if approve {
		var err error
		if r.Space != "" {
			err = k.decideSpaceRequest(r)
		} else {
			err = k.extendRule(r)
		}
		if err != nil {
			return nil, err
		}
		r.Status = "approved"
	} else {
		r.Status = "denied"
	}
	r.Decided, r.Note = time.Now().UTC().Format(time.RFC3339), note
	if err := k.saveReqs(); err != nil {
		return nil, err
	}
	res := "request-" + r.Status
	k.E.Audit.Record(audit.Event{Result: res, Secret: r.Secret, Space: r.Space, Method: strings.Join(r.Methods, ","), Reason: r.ID + " : " + r.Status})
	return r, nil
}

func (k *Core) extendRule(r *Request) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.v == nil || !k.v.Unlocked() {
		return errors.New("vault locked: unlock before approving")
	}
	for i := range k.c.Meta.Secrets {
		m := &k.c.Meta.Secrets[i]
		if m.Name != r.Secret {
			continue
		}
		if len(m.Rule.Methods) > 0 {
			m.Rule.Methods = append(m.Rule.Methods, extendNeeded(m.Rule, r.Methods, nil)...)
		}
		if len(m.Rule.PathPrefixes) > 0 {
			for _, p := range r.PathPrefixes {
				if !coversPrefixes(m.Rule, []string{p}) {
					m.Rule.PathPrefixes = append(m.Rule.PathPrefixes, p)
				}
			}
		}
		if err := k.v.Save(k.c); err != nil {
			return err
		}
		return k.rebuildLocked()
	}
	return errors.New("secret deleted since the request")
}

// ---------- Restricted API for agents (MCP server): read + request ----------

// guarded: writes a JSON response after checking that it contains no real value known to the vault.
func (k *Core) guarded(w http.ResponseWriter, code int, v any) {
	b, _ := json.Marshal(v)
	if k.E.LeaksSecret(b) {
		k.E.Audit.Record(audit.Event{Result: "leak-guard", Reason: "agent API response blocked: contained a secret value"})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(500)
		w.Write([]byte(`{"error":"leak guard: response blocked"}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	w.Write(b)
}

type agentSecret struct {
	Name         string   `json:"name"`
	Profile      string   `json:"profile,omitempty"`
	Sign         string   `json:"signature,omitempty"`
	EnvVars      []string `json:"env_vars,omitempty"`
	Parts        []string `json:"parts,omitempty"`
	Origins      []string `json:"origins"`
	Methods      []string `json:"methods"` // empty = all
	PathPrefixes []string `json:"path_prefixes,omitempty"`
	Headers      []string `json:"headers,omitempty"`
}

// AgentHandler: deliberately minimal subset of the API: status, list without values or fake tokens, log, requests.
// No unlock, no add, no delete, no decision on a request.
func (k *Core) AgentHandler() http.Handler { return k.agentMux(false) }

// PublicAgentHandler: the path open to any local user (agent.sock at 0666): strict ALLOWLIST. Nothing other
// than run (fake-token session), exec, fill, a reduced name list and a minimal status. No log (it
// contains session fingerprints and names), no access requests, no rule details.
func (k *Core) PublicAgentHandler() http.Handler {
	mux := http.NewServeMux()
	k.registerAgentUse(mux, true)
	return limitBody(k.withLaneSession(k.onlyUIDs(mux)))
}

func (k *Core) agentMux(public bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) {
		chain := map[string]any{"ok": true}
		if b, err := os.ReadFile(k.AuditPath()); err == nil {
			n, err := audit.Verify(b)
			chain["lines"], chain["ok"] = n, err == nil
		}
		k.guarded(w, 200, map[string]any{"locked": !k.Unlocked(), "secrets": k.E.SecretCount(), "sessions": k.E.SessionCount(), "unknown_hosts": k.E.Unknown, "mlock_failures": secmemFailures(), "pending_requests": k.PendingCount(), "audit_chain": chain})
	})
	mux.HandleFunc("GET /v1/secrets", func(w http.ResponseWriter, r *http.Request) {
		out := []agentSecret{}
		sp := r.URL.Query()["space"]
		if len(sp) == 0 && k.AgentRequireScope {
			k.guarded(w, 200, out)
			return
		}
		out = k.agentSecrets(sp)
		k.guarded(w, 200, out)
	})
	// NOTE: owner-UID only (this handler is not served on the public agent socket). The log may carry secret
	// names and spaces beyond the caller's own (cross-space refusals, proxy allows); there is no space filter
	// here. Add one before exposing this route to any other peer.
	mux.HandleFunc("GET /v1/log", func(w http.ResponseWriter, r *http.Request) {
		n := 20
		if v := r.URL.Query().Get("n"); v != "" {
			if x, err := atoi(v); err == nil && x > 0 && x <= 100 {
				n = x
			}
		}
		b, _ := os.ReadFile(k.AuditPath())
		lines := strings.Split(strings.TrimSpace(string(b)), "\n")
		if len(lines) > n {
			lines = lines[len(lines)-n:]
		}
		evs := []json.RawMessage{}
		for _, l := range lines {
			if json.Valid([]byte(l)) {
				evs = append(evs, json.RawMessage(l))
			}
		}
		k.guarded(w, 200, evs)
	})
	mux.HandleFunc("GET /v1/spaces", func(w http.ResponseWriter, r *http.Request) {
		k.guarded(w, 200, k.AgentSpaces(callerOf(r)))
	})
	mux.HandleFunc("GET /v1/space-names", func(w http.ResponseWriter, r *http.Request) {
		names, ok := k.AgentSpaceNames(r.URL.Query().Get("space"), callerOf(r))
		if !ok { // one answer for unknown, denied and not-granted spaces
			k.guarded(w, 404, map[string]string{"error": "unknown space"})
			return
		}
		k.guarded(w, 200, names)
	})
	mux.HandleFunc("POST /v1/requests", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Secret       string   `json:"secret"`
			Methods      []string `json:"methods"`
			PathPrefixes []string `json:"path_prefixes"`
			Reason       string   `json:"reason"`
			Client       string   `json:"client"`
			Space        string   `json:"space"`
			Label        string   `json:"label"`
			TTL          string   `json:"ttl"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&in); err != nil {
			k.guarded(w, 400, map[string]string{"error": "request unreadable (fields: secret, space, label, ttl, methods, path_prefixes, reason, client)"})
			return
		}
		var req *Request
		var err error
		if in.Space != "" {
			var uid *int
			if p := peerOf(r); p.OK {
				uid = &p.UID
			}
			req, err = k.CreateSpaceRequest(in.Space, in.Label, in.TTL, in.Reason, in.Client, uid)
		} else {
			req, err = k.CreateRequest(in.Secret, in.Methods, in.PathPrefixes, in.Reason, in.Client)
		}
		if err != nil {
			k.guarded(w, 400, map[string]string{"error": err.Error()})
			return
		}
		k.guarded(w, 200, req)
	})
	mux.HandleFunc("GET /v1/requests/{id}", func(w http.ResponseWriter, r *http.Request) {
		req, ok := k.GetRequest(r.PathValue("id"))
		if !ok {
			k.guarded(w, 404, map[string]string{"error": "unknown request"})
			return
		}
		k.guarded(w, 200, req)
	})
	k.registerAgentUse(mux, false)
	return limitBody(k.withLaneSession(mux))
}

// AgentSpace: what the agent lane learns about a space. Never a value or a fake token, nothing about other users.
type AgentSpace struct {
	Space  string `json:"space"`
	Policy string `json:"policy"`          // open | approval
	Access string `json:"access"`          // open | granted | request_required
	Names  *int   `json:"names,omitempty"` // only where the caller may see the names
}

// agentSecrets: public metadata of the secrets of these spaces (all when none), without values or fake tokens.
func (k *Core) agentSecrets(sp []string) []agentSecret {
	out := []agentSecret{}
	for _, m := range k.ListSpaces(sp) {
		a := agentSecret{Name: m.Name, Profile: m.Profile, Sign: m.Sign, Origins: m.Rule.AllowedOrigins, Methods: m.Rule.Methods, PathPrefixes: m.Rule.PathPrefixes}
		if a.Methods == nil {
			a.Methods = []string{}
		}
		if m.EnvVar != "" {
			a.EnvVars = append(a.EnvVars, m.EnvVar)
		}
		for _, p := range m.Parts {
			a.Parts = append(a.Parts, p.Name)
			if p.EnvVar != "" {
				a.EnvVars = append(a.EnvVars, p.EnvVar)
			}
		}
		for _, l := range m.Rule.Locations {
			a.Headers = append(a.Headers, l.Name+":"+l.Scheme)
		}
		out = append(out, a)
	}
	return out
}

func callerOf(r *http.Request) engine.Caller {
	p := peerOf(r)
	return engine.Caller{UID: p.UID, OK: p.OK}
}

// spaceVisibility: how a caller sees a space. "open": names readable. "granted": approval space with an active grant
// bound to the caller's UID. "request_required": approval space without one. "": invisible (deny, unknown).
func (k *Core) spaceVisibility(space string, c engine.Caller) string {
	switch k.settingsOf(space).EffectivePolicy() {
	case model.PolicyOpen:
		return "open"
	case model.PolicyApproval:
		now := time.Now()
		k.sp.mu.Lock()
		defer k.sp.mu.Unlock()
		for _, g := range k.sp.grants {
			if g.Space == space && g.Active(now) && g.UID != nil && c.OK && *g.UID == c.UID {
				return "granted"
			}
		}
		return "request_required"
	}
	return ""
}

// AgentSpaces: the spaces the caller may know about: open and approval ones (deny spaces are omitted, as if they did
// not exist). With --agent-require-scope only the spaces the caller holds a grant for are listed.
func (k *Core) AgentSpaces(c engine.Caller) []AgentSpace {
	out := []AgentSpace{}
	if !k.Unlocked() {
		return out
	}
	for _, s := range k.Spaces() {
		v := k.spaceVisibility(s.Space, c)
		if v == "" || (k.AgentRequireScope && v != "granted") {
			continue
		}
		a := AgentSpace{Space: s.Space, Policy: s.Policy, Access: v}
		if v != "request_required" {
			n := s.Secrets
			a.Names = &n
		}
		out = append(out, a)
	}
	return out
}

// AgentSpaceNames: the secrets of one space, only if the caller may see them (open space, or approval space with an
// active grant bound to the caller's UID). ok is false, with no other signal, for unknown, denied, not-granted spaces
// and when --agent-require-scope is set and the caller has no grant.
func (k *Core) AgentSpaceNames(space string, c engine.Caller) ([]agentSecret, bool) {
	if !model.ValidSpace(space) || !k.Unlocked() {
		return nil, false
	}
	v := k.spaceVisibility(space, c)
	if v == "" || v == "request_required" || (k.AgentRequireScope && v != "granted") {
		return nil, false
	}
	out := k.agentSecrets([]string{space})
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}

// limitBody bounds every request body (the router reads none itself).
func limitBody(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 512<<10)
		h.ServeHTTP(w, r)
	})
}

// publicRequests: access requests through the public path, limited by UID: the peer must be identified, at most
// maxAgentReqUID pending requests per UID, the UID is written into the request (label "client", seen by the human) and
// only the requesting UID reads its status back.
func (k *Core) publicRequests(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/requests", func(w http.ResponseWriter, r *http.Request) {
		p := peerOf(r)
		if !p.OK {
			k.logAgent(true, audit.Event{Session: sessOf(r), Result: "agent-denied", Method: r.Method, Reason: "POST /v1/requests: peer not identified"})
			k.guarded(w, 403, map[string]string{"error": "peer not identified"})
			return
		}
		var in struct {
			Secret       string   `json:"secret"`
			Methods      []string `json:"methods"`
			PathPrefixes []string `json:"path_prefixes"`
			Reason       string   `json:"reason"`
			Client       string   `json:"client"` // accepted (the MCP server sends it) but ignored: the label is the peer's UID
			Space        string   `json:"space"`
			Label        string   `json:"label"`
			TTL          string   `json:"ttl"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&in); err != nil {
			k.guarded(w, 400, map[string]string{"error": "request unreadable (fields: secret, space, label, ttl, methods, path_prefixes, reason)"})
			return
		}
		// lock order: requests then agent state; we never hold agent while calling GetRequest
		k.as.mu.Lock()
		var mine []string
		for id, uid := range k.as.reqOwner {
			if uid == p.UID {
				mine = append(mine, id)
			}
		}
		k.as.mu.Unlock()
		pending := 0
		for _, id := range mine {
			if rq, ok := k.GetRequest(id); ok && rq.Status == "pending" {
				pending++
			} else {
				k.as.mu.Lock()
				delete(k.as.reqOwner, id)
				k.as.mu.Unlock()
			}
		}
		if pending >= maxAgentReqUID {
			k.logAgent(true, audit.Event{Peer: p.String(), Session: sessOf(r), Result: "agent-denied", Reason: "POST /v1/requests: too many pending requests for this user"})
			k.guarded(w, 429, map[string]string{"error": fmt.Sprintf("at most %d pending requests per user", maxAgentReqUID)})
			return
		}
		var req *Request
		var err error
		if in.Space != "" {
			req, err = k.CreateSpaceRequest(in.Space, in.Label, in.TTL, in.Reason, fmt.Sprintf("uid=%d", p.UID), &p.UID)
		} else {
			req, err = k.CreateRequest(in.Secret, in.Methods, in.PathPrefixes, in.Reason, fmt.Sprintf("uid=%d", p.UID))
		}
		if err != nil {
			k.guarded(w, 400, map[string]string{"error": err.Error()})
			return
		}
		k.as.mu.Lock()
		if k.as.reqOwner == nil {
			k.as.reqOwner = map[string]int{}
		}
		if owner, taken := k.as.reqOwner[req.ID]; taken && owner != p.UID {
			k.as.mu.Unlock() // the same request is already pending for another user: do not attach it to this one
			k.guarded(w, 409, map[string]string{"error": "an identical request is already pending"})
			return
		}
		k.as.reqOwner[req.ID] = p.UID
		k.as.mu.Unlock()
		k.logAgent(false, audit.Event{Peer: p.String(), Session: sessOf(r), Result: "agent-call", Secret: cleanText(in.Secret, 200), Space: cleanText(in.Space, 80), Reason: "POST /v1/requests -> 200"})
		k.guarded(w, 200, req)
	})
	mux.HandleFunc("GET /v1/requests/{id}", func(w http.ResponseWriter, r *http.Request) {
		p := peerOf(r)
		k.as.mu.Lock()
		uid, mine := k.as.reqOwner[r.PathValue("id")]
		k.as.mu.Unlock()
		req, ok := k.GetRequest(r.PathValue("id"))
		if !ok || !mine || !p.OK || p.UID != uid {
			k.guarded(w, 404, map[string]string{"error": "unknown request"})
			return
		}
		k.guarded(w, 200, req)
	})
}

// registerPublicReads: the only two reads of the public path, reduced to what is needed to launch a process.
func (k *Core) registerPublicReads(mux *http.ServeMux) {
	k.publicRequests(mux)
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) {
		k.guarded(w, 200, map[string]any{"locked": !k.Unlocked()})
	})
	mux.HandleFunc("GET /v1/secrets", func(w http.ResponseWriter, r *http.Request) {
		type pub struct {
			Name    string   `json:"name"`
			EnvVars []string `json:"env_vars,omitempty"`
		}
		out := []pub{}
		sp := r.URL.Query()["space"]
		if len(sp) == 0 && k.AgentRequireScope {
			k.guarded(w, 200, out) // scope required: nothing is listed without a space
			return
		}
		for _, m := range k.ListSpaces(sp) {
			p := pub{Name: m.Name}
			if m.EnvVar != "" {
				p.EnvVars = append(p.EnvVars, m.EnvVar)
			}
			for _, pt := range m.Parts {
				if pt.EnvVar != "" {
					p.EnvVars = append(p.EnvVars, pt.EnvVar)
				}
			}
			out = append(out, p)
		}
		k.guarded(w, 200, out)
	})
}

// onlyUIDs: if serve --agent-uid is set, refuses (logged) any peer outside the list, or unknown.
func (k *Core) onlyUIDs(h http.Handler) http.Handler {
	if len(k.AgentUIDs) == 0 {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := peerOf(r)
		ok := false
		for _, u := range k.AgentUIDs {
			if p.OK && p.UID == u {
				ok = true
			}
		}
		if !ok {
			k.logAgent(true, audit.Event{Peer: p.String(), Session: sessOf(r), Result: "agent-denied", Method: r.Method, Reason: "user outside the --agent-uid list"})
			k.guarded(w, 403, map[string]string{"error": "user not authorized"})
			return
		}
		h.ServeHTTP(w, r)
	})
}
