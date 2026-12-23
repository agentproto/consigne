package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/agentproto/consigne/internal/audit"
	"github.com/agentproto/consigne/internal/cdp"
	"github.com/agentproto/consigne/internal/engine"
	"github.com/agentproto/consigne/internal/model"
)

// "Agent" path: on agent.sock, in addition to reading and access requests, an agent can ONLY
//   - open a fake-token session (POST /v1/run/session) and close it (DELETE /v1/run/session/{id});
//   - run a command with a substituted secret (POST /v1/exec);
//   - fill a page field with a secret (POST /v1/fill),
//
// and only within the limits that each secret's rule already allows (origins, exec-allow allowlist,
// fill-allow-host). No add, no modification, no deletion, no decision, no value read, no locking.
// Every call is logged with the "agent" path, without value.

const viaAgent = "agent"

// RunReq: fake-token session request.
type RunReq struct {
	Label      string   `json:"label,omitempty"`
	TTL        string   `json:"ttl,omitempty"`
	Secrets    []string `json:"secrets,omitempty"`     // empty (and no space) = all existing secrets, or none with --agent-require-scope
	Spaces     []string `json:"spaces,omitempty"`      // limits the session to the secrets of these spaces (project/env or legacy)
	AllowHosts []string `json:"allow_hosts,omitempty"` // exceptions of the closed session (blind tunnel, no secret)
	Refs       []string `json:"refs,omitempty"`        // secret references NAME or NAME.part (env templates); added to the scope
}

// RunToken: the fake token a reference resolved to. Never a value.
type RunToken struct {
	Ref  string `json:"ref"`
	Fake string `json:"fake"`
}

// RunEnv: a fake-token environment variable.
type RunEnv struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// RunResp: everything needed to launch a process behind the proxy. The values are FAKE tokens.
type RunResp struct {
	SessionID string     `json:"session_id"`
	Expires   string     `json:"expires"`
	Listen    string     `json:"listen"`
	CAPEM     string     `json:"ca_pem"`
	Env       []RunEnv   `json:"env"`
	Secrets   []string   `json:"secrets"`
	Tokens    []RunToken `json:"tokens,omitempty"` // one per requested reference
}

const (
	maxAgentTTL      = 8 * time.Hour
	defaultAgentTTL  = time.Hour
	maxAgentSessions = 32
	maxAgentPerUID   = 8
	maxAgentReqUID   = 5
	maxAgentBusy     = 4
	agentMaxExec     = 60 * time.Second
)

type agentSess struct {
	exp  time.Time
	peer Peer
}

type agentState struct {
	mu       sync.Mutex
	sessions map[string]agentSess
	busy     int
	reqOwner map[string]int // access request -> requester's UID (public path)
	denied   rateWin        // refusals: 30/min
	calls    rateWin        // accepted calls: 120/min
}

// rateWin: one-minute window; beyond a ceiling, lines are summarized rather than written one by one.
type rateWin struct {
	start   time.Time
	count   int
	dropped int
}

// laneSessionHeader: optional header on the agent lane naming the session the call is made for. The session
// identifier is a bearer credential, so presenting it is an authenticated claim (the caller cannot name a
// session it does not hold); a caller-supplied label is never accepted.
const laneSessionHeader = "X-Consigne-Session"

type laneSessKey struct{}

// sessOf returns the validated session identifier of an agent-lane request, or "" (session-less call, or a
// header that did not validate: unknown, expired, revoked, opened by another user).
func sessOf(r *http.Request) string { s, _ := r.Context().Value(laneSessKey{}).(string); return s }

// laneSession validates the optional session header of an agent-lane request.
func (k *Core) laneSession(r *http.Request) string {
	id := r.Header.Get(laneSessionHeader)
	if id == "" || len(id) > 128 {
		return ""
	}
	peer := peerOf(r)
	k.as.mu.Lock()
	as, ok := k.as.sessions[id]
	k.as.mu.Unlock()
	if !ok || time.Now().After(as.exp) || !k.E.SessionOK(id) {
		return ""
	}
	// Fail closed: a session whose opener was not identified (no kernel-attested UID) is never attributed from a
	// header, so that holding the id alone is not enough.
	if !as.peer.OK || !peer.OK || as.peer.UID != peer.UID {
		return ""
	}
	return id
}

// withLaneSession stores the validated session in the request context for the audit lines of the call.
func (k *Core) withLaneSession(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id := k.laneSession(r); id != "" {
			r = r.WithContext(context.WithValue(r.Context(), laneSessKey{}, id))
		}
		h.ServeHTTP(w, r)
	})
}

// dropAgentSessions forgets revoked agent sessions (secret deletion): the slot is freed.
func (k *Core) dropAgentSessions(ids []string) {
	k.as.mu.Lock()
	for _, id := range ids {
		delete(k.as.sessions, id)
	}
	k.as.mu.Unlock()
}

func (k *Core) acquireAgentSlot() bool {
	k.as.mu.Lock()
	defer k.as.mu.Unlock()
	if k.as.busy >= maxAgentBusy {
		return false
	}
	k.as.busy++
	return true
}

func (k *Core) releaseAgentSlot() { k.as.mu.Lock(); k.as.busy--; k.as.mu.Unlock() }

// AgentSession opens a closed session, limited to the requested secrets (all by default).
func (k *Core) AgentSession(req RunReq) (RunResp, error) { return k.agentSession(req, Peer{}) }

func (k *Core) agentSession(req RunReq, peer Peer) (RunResp, error) {
	var out RunResp
	if !k.Unlocked() {
		return out, errors.New("vault locked: the user must unlock it")
	}
	// The parameters come from the human (serve --agent-max-ttl, --agent-allow-host), not from the caller: the caller
	// can only ask for less.
	maxTTL := k.AgentMaxTTL
	if maxTTL <= 0 {
		maxTTL = defaultAgentTTL
	}
	if maxTTL > maxAgentTTL {
		maxTTL = maxAgentTTL
	}
	ttl := maxTTL
	if req.TTL != "" {
		d, err := time.ParseDuration(req.TTL)
		if err != nil || d <= 0 || d > maxTTL {
			return out, fmt.Errorf("ttl between 1s and %s (ceiling set by the human)", maxTTL)
		}
		ttl = d
	}
	if len(req.AllowHosts) > 16 {
		return out, errors.New("allow_hosts: 16 at most")
	}
	if err := cdp.ValidHosts(req.AllowHosts); err != nil {
		return out, errors.New("allow_hosts: host, host:port or *.domain expected")
	}
	for _, h := range req.AllowHosts {
		if !contains(k.AgentAllowHosts, h) {
			return out, errors.New("allow_hosts: \"" + cleanText(h, 80) + "\" is not in the list fixed by the human (serve --agent-allow-host)")
		}
	}
	k.as.mu.Lock()
	now := time.Now()
	for id, as := range k.as.sessions {
		if now.After(as.exp) {
			delete(k.as.sessions, id)
		}
	}
	full := len(k.as.sessions) >= maxAgentSessions
	mine := 0
	for _, as := range k.as.sessions {
		if peer.OK && as.peer.OK && as.peer.UID == peer.UID {
			mine++
		}
	}
	k.as.mu.Unlock()
	if peer.OK && mine >= maxAgentPerUID {
		return out, fmt.Errorf("too many sessions open for this user (%d at most)", maxAgentPerUID)
	}
	if full {
		return out, fmt.Errorf("too many agent sessions open (%d at most): close one", maxAgentSessions)
	}
	// the leak check runs on the whole label, before truncation: a long value must not survive as a prefix
	label := cleanText(req.Label, 64)
	if k.E.LabelLeaks(req.Label) || k.E.LabelLeaks(cleanText(req.Label, 1<<16)) || k.E.LabelLeaks(label) { // the label goes to the audit log and to grant matching: never a value or fake token
		label = "[redacted]"
	}
	caller := engine.Caller{UID: peer.UID, OK: peer.OK} // attested by the kernel, not chosen by the caller
	metas := k.List()
	byName := map[string]int{}
	for i, m := range metas {
		byName[m.Name] = i
	}
	names := append([]string(nil), req.Secrets...)
	if len(req.Spaces) > 16 {
		return out, errors.New("spaces: 16 at most")
	}
	for _, sp := range req.Spaces {
		if ok, why := k.spaceAccess(label, caller, sp, true); !ok && model.ValidSpace(sp) {
			return out, k.refuseSpace("session", label, sp, why, peer)
		}
		if !model.ValidSpace(sp) {
			return out, errors.New("invalid space: " + cleanText(sp, 60) + " (expected project/env or legacy)")
		}
		found := false
		for _, m := range metas {
			if model.SpaceOf(m.Name) == sp {
				names = append(names, m.Name)
				found = true
			}
		}
		if !found {
			return out, errors.New("unknown space: " + cleanText(sp, 60))
		}
	}
	if len(req.Refs) > 256 {
		return out, errors.New("refs: 256 at most")
	}
	var tokens []RunToken
	refSecrets := []string{}
	for i, ref := range req.Refs {
		n, fake, err := model.ResolveRefIn(metas, ref, req.Secrets, req.Spaces)
		if err != nil {
			// The reference text is never echoed (it may be a pasted value): its position is enough for the caller.
			return out, fmt.Errorf("reference #%d: %v", i+1, err)
		}
		names = append(names, n)
		refSecrets = append(refSecrets, n)
		tokens = append(tokens, RunToken{ref, fake})
	}
	// secrets named one by one, or through a template reference, obey the policy of their space too
	for _, n := range append(append([]string(nil), req.Secrets...), refSecrets...) {
		if _, known := byName[n]; known {
			if ok, why := k.spaceAccess(label, caller, model.SpaceOf(n), true); !ok {
				return out, k.refuseSpace("session", label, model.SpaceOf(n), why, peer)
			}
		}
	}
	noScope := len(req.Secrets) == 0 && len(req.Spaces) == 0 && len(req.Refs) == 0
	if noScope && !k.AgentRequireScope {
		held := 0
		var heldNames []string
		for _, m := range metas {
			if ok, _ := k.spaceAccess(label, caller, model.SpaceOf(m.Name), true); !ok {
				held++ // approval without a grant, or deny: left out, never granted implicitly
				heldNames = append(heldNames, m.Name)
				continue
			}
			names = append(names, m.Name)
		}
		if held > 0 {
			k.logAgent(true, audit.Event{Peer: peer.String(), Label: label, Result: "space-denied", Space: model.SpacesOfList(strings.Join(heldNames, ",")), Reason: fmt.Sprintf("session (label %q): %d secret(s) left out by space policy", label, held)})
		}
	}
	seen := map[string]bool{}
	var uniq []string
	for _, n := range names {
		i, ok := byName[n]
		if !ok {
			return out, errors.New("unknown secret: " + cleanText(n, 80))
		}
		_ = i
		if !seen[n] {
			seen[n] = true
			uniq = append(uniq, n)
		}
	}
	sort.Strings(uniq)
	if uniq == nil {
		uniq = []string{} // explicit empty scope: no secret
	}
	ids := []string{}
	for _, n := range uniq {
		ids = append(ids, metas[byName[n]].ID) // scope by stable identifier: a secret deleted then recreated does not inherit it
	}
	s := k.E.NewSessionScoped(label, ttl, true, req.AllowHosts, ids)
	if len(req.Spaces) > 0 {
		k.E.SetSpaces(s.ID, req.Spaces)
	}
	k.E.SetAgent(s.ID, caller) // subject to the space gate on every request
	k.E.SetStrict(s.ID)        // blind tunnels: no private or link-local addresses
	k.as.mu.Lock()
	if k.as.sessions == nil {
		k.as.sessions = map[string]agentSess{}
	}
	k.as.sessions[s.ID] = agentSess{s.Expires, peer}
	k.as.mu.Unlock()
	out = RunResp{SessionID: s.ID, Expires: s.Expires.Format(time.RFC3339), Listen: k.Listen, CAPEM: k.CAPEM(), Secrets: uniq, Env: []RunEnv{}, Tokens: tokens}
	for _, n := range uniq {
		m := metas[byName[n]]
		if m.EnvVar != "" {
			out.Env = append(out.Env, RunEnv{m.EnvVar, m.Fake})
		}
		for _, pt := range m.Parts {
			if pt.EnvVar != "" {
				out.Env = append(out.Env, RunEnv{pt.EnvVar, pt.Fake})
			}
		}
	}
	reason := fmt.Sprintf("closed session (%s), %d secret(s): %s", label, len(uniq), cleanText(strings.Join(uniq, ","), 300))
	if noScope && k.AgentRequireScope {
		reason += " (no space or secret named, --agent-require-scope: nothing granted)"
	}
	k.E.Audit.Record(audit.Event{Via: viaAgent, Peer: peer.String(), Session: s.ID, Label: label, Result: "session", Space: model.SpacesOfList(strings.Join(uniq, ",")), Reason: reason})
	return out, nil
}

// AgentEndSession revokes a session opened through the agent path (never another one).
func (k *Core) AgentEndSession(id string) bool { return k.agentEnd(id, Peer{}) }

func (k *Core) agentEnd(id string, peer Peer) bool {
	k.as.mu.Lock()
	as, ok := k.as.sessions[id]
	if ok && as.peer.OK && (!peer.OK || as.peer.UID != peer.UID) {
		ok = false // a session is closed only by the user who opened it
	}
	if ok {
		delete(k.as.sessions, id)
	}
	k.as.mu.Unlock()
	if ok {
		k.E.Revoke(id)
		k.E.Audit.Record(audit.Event{Via: viaAgent, Peer: peer.String(), Session: id, Result: "session", Reason: "session revoked"})
	}
	return ok
}

// logAgent logs an agent path call (accepted or refused), without body or value. Refusals are capped
// at 30 lines per minute and calls at 120, then summarized, so that a client cannot inflate the log.
func (k *Core) logAgent(denied bool, e audit.Event) {
	e.Via = viaAgent
	max, w, what := 120, &k.as.calls, "calls"
	if denied {
		max, w, what = 30, &k.as.denied, "refusals"
	}
	k.as.mu.Lock()
	now := time.Now()
	if now.Sub(w.start) > time.Minute {
		if w.dropped > 0 {
			k.E.Audit.Record(audit.Event{Via: viaAgent, Result: "agent-denied", Reason: fmt.Sprintf("%d additional %s not detailed (ceiling %d/min)", w.dropped, what, max)})
		}
		*w = rateWin{start: now}
	}
	w.count++
	if w.count > max {
		w.dropped++
		k.as.mu.Unlock()
		return
	}
	k.as.mu.Unlock()
	k.E.Audit.Record(e)
}

func adminLike(path string) bool {
	for _, p := range []string{"/v1/secrets", "/v1/import", "/v1/unlock", "/v1/lock", "/v1/seal-key", "/v1/sessions", "/v1/ca.pem", "/v1/space", "/v1/grants"} {
		if path == p || strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	return strings.HasPrefix(path, "/v1/requests/") && (strings.HasSuffix(path, "/approve") || strings.HasSuffix(path, "/deny"))
}

// registerAgentUse adds to the agent path: fake-token session, exec, fill, and the logged refusal of everything else.
func (k *Core) registerAgentUse(mux *http.ServeMux, public bool) {
	call := func(what string, r *http.Request, secrets string, code int, err error, opened ...string) {
		sess := sessOf(r)
		if len(opened) > 0 {
			sess = opened[0] // the session this very call opened
		}
		reason := what + " -> " + fmt.Sprint(code)
		if err != nil {
			reason += " : " + cleanText(err.Error(), 200)
		}
		k.logAgent(false, audit.Event{Peer: peerOf(r).String(), Session: sess, Result: "agent-call", Secret: cleanText(secrets, 300), Reason: reason})
	}
	fail := func(w http.ResponseWriter, r *http.Request, what, secrets string, err error) {
		call(what, r, secrets, 400, err)
		k.guarded(w, 400, map[string]string{"error": err.Error()})
	}
	mux.HandleFunc("POST /v1/run/session", func(w http.ResponseWriter, r *http.Request) {
		var req RunReq
		dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil {
			fail(w, r, "POST /v1/run/session", "", errors.New("request unreadable (fields: label, ttl, secrets, spaces, allow_hosts)"))
			return
		}
		resp, err := k.agentSession(req, peerOf(r))
		if err != nil {
			fail(w, r, "POST /v1/run/session", strings.Join(append(append([]string(nil), req.Secrets...), req.Spaces...), ","), err)
			return
		}
		call("POST /v1/run/session", r, strings.Join(resp.Secrets, ","), 200, nil, resp.SessionID)
		k.guarded(w, 200, resp)
	})
	mux.HandleFunc("DELETE /v1/run/session/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !k.agentEnd(r.PathValue("id"), peerOf(r)) {
			k.logAgent(true, audit.Event{Peer: peerOf(r).String(), Session: sessOf(r), Result: "agent-denied", Reason: "DELETE /v1/run/session: session unknown or not opened through the agent path"})
			k.guarded(w, 404, map[string]string{"error": "unknown session"})
			return
		}
		k.guarded(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /v1/exec", func(w http.ResponseWriter, r *http.Request) {
		var req ExecReq
		dec := json.NewDecoder(io.LimitReader(r.Body, 256<<10))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil {
			fail(w, r, "POST /v1/exec", "", errors.New("request unreadable"))
			return
		}
		req.via, req.peer, req.session = viaAgent, peerOf(r).String(), sessOf(r)
		names := strings.Join(append(append([]string(nil), req.Secrets...), req.StdinSecret), ",")
		resp, err := k.Exec(req)
		if err != nil {
			fail(w, r, "POST /v1/exec", names, err)
			return
		}
		call("POST /v1/exec", r, names, 200, nil)
		k.guarded(w, 200, resp) // last safety net: a response that still contained a value is blocked
	})
	mux.HandleFunc("POST /v1/fill", func(w http.ResponseWriter, r *http.Request) {
		var req FillReq
		dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil {
			fail(w, r, "POST /v1/fill", "", errors.New("request unreadable"))
			return
		}
		req.via, req.peer, req.session = viaAgent, peerOf(r).String(), sessOf(r)
		resp, err := k.Fill(req)
		if err != nil {
			fail(w, r, "POST /v1/fill", req.Secret, err)
			return
		}
		call("POST /v1/fill", r, req.Secret, 200, nil)
		k.guarded(w, 200, resp)
	})
	if public {
		k.registerPublicReads(mux)
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		code := 404
		if adminLike(r.URL.Path) {
			code = 403
		}
		k.logAgent(true, audit.Event{Peer: peerOf(r).String(), Session: sessOf(r), Result: "agent-denied", Method: r.Method, Reason: fmt.Sprintf("%s %s -> %d (outside the agent path)", r.Method, cleanText(r.URL.Path, 120), code)})
		k.guarded(w, code, map[string]string{"error": "not available through agent.sock"})
	})
}
