package admin

import (
	"crypto/rand"
	"encoding/hex"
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

// Per-space policy and time-limited grants.
//
// The settings (policy, allowed hosts) live in the vault metadata (vault.Meta.Spaces) and survive a restart.
// Grants live in memory only: they are bound to one space AND one session label, they expire, they can be
// revoked, and they are all dropped when the vault is locked. Every decision is audited, never with a value.
//
// Seam for a later decision channel (for example a passkey assertion): every path that grants access ends in
// issueGrant, called with a grantDecision. A new channel verifies its proof first and then calls issueGrant with
// its own Via; nothing else changes. Today the only channels are the administration socket ("admin") and the
// approval of an agent's space request ("request").

const (
	maxGrantTTL = maxAgentTTL
	maxGrants   = 256
	// grantKeep: how long an expired or revoked grant stays listed (so that a refusal can say why).
	grantKeep = time.Hour
)

// Grant: authorization of one session label to use the secrets of one approval space until Expires.
type Grant struct {
	ID      string    `json:"id"`
	Space   string    `json:"space"`
	Label   string    `json:"label"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
	Revoked bool      `json:"revoked,omitempty"`
	Via     string    `json:"via"` // decision channel: admin | request
	// UID: the only peer UID that may use the grant (attested by the kernel on the socket). nil = not yet bound:
	// it matches only callers without credentials, until the first session opened under the label claims it.
	UID *int `json:"uid,omitempty"`
}

// Active: not revoked and not expired at t.
// Times are wall-clock only (Round(0) strips the monotonic reading, which stops during sleep).
func (g *Grant) Active(t time.Time) bool { return !g.Revoked && t.Round(0).Before(g.Expires.Round(0)) }

// grantDecision: a decision to grant, whatever the channel that produced it.
type grantDecision struct {
	Space string
	Label string
	TTL   time.Duration
	Via   string
	Note  string // for the log (request id)
	UID   *int   // bind to this peer UID; nil = bind to the first session that opens under the label
}

// spaceState: snapshot of the settings (read by the engine hooks) and the grants. Its own mutex: the hooks are
// called with the engine lock held, so they never take the vault lock.
type spaceState struct {
	mu       sync.Mutex
	settings map[string]model.SpaceSettings
	grants   []*Grant
}

func (k *Core) setSpaceSnapshotLocked() {
	k.sp.mu.Lock()
	k.sp.settings = map[string]model.SpaceSettings{}
	if k.c != nil {
		for s, v := range k.c.Meta.Spaces {
			k.sp.settings[s] = v
		}
	}
	k.sp.mu.Unlock()
}

// dropGrantsLocked forgets every grant (vault locked). k.mu held.
func (k *Core) dropGrantsLocked() {
	k.sp.mu.Lock()
	n := 0
	for _, g := range k.sp.grants {
		if g.Active(time.Now()) {
			n++
		}
	}
	k.sp.grants, k.sp.settings = nil, nil
	k.sp.mu.Unlock()
	if n > 0 {
		k.E.Audit.Record(audit.Event{Result: "grants-cleared", Reason: fmt.Sprintf("%d active grant(s) dropped: vault locked", n)})
	}
}

func (k *Core) settingsOf(space string) model.SpaceSettings {
	k.sp.mu.Lock()
	defer k.sp.mu.Unlock()
	return k.sp.settings[space]
}

// spaceAccess decides whether a session labelled label may use the secrets of space. Returns a reason (no value)
// when it may not. Used when a session opens and, through the engine gate, on every request.
//
// The grant must also match the peer UID the daemon attested for the session (see Grant.UID). claim is true only
// when a session opens: a grant without UID is then bound to that session's UID and the claim is audited.
func (k *Core) spaceAccess(label string, c engine.Caller, space string, claim bool) (bool, string) {
	claimed := ""
	defer func() {
		if claimed != "" {
			k.E.Audit.Record(audit.Event{Result: "grant-claimed", Label: label, Space: space, Reason: claimed})
		}
	}()
	k.sp.mu.Lock()
	defer k.sp.mu.Unlock()
	switch k.sp.settings[space].EffectivePolicy() {
	case model.PolicyDeny:
		return false, "space " + space + " is denied by policy"
	case model.PolicyApproval:
		now := time.Now()
		why := "space " + space + " requires approval: no grant for this session label"
		for _, g := range k.sp.grants {
			if g.Space != space || g.Label != label || label == "" {
				continue
			}
			switch {
			case g.Active(now) && g.UID != nil && !(c.OK && *g.UID == c.UID):
				why = "space " + space + " requires approval: the grant belongs to another user"
			case g.Active(now) && g.UID == nil && c.OK && claim:
				uid := c.UID
				g.UID = &uid
				claimed = fmt.Sprintf("%s: bound to uid=%d (first session under label %q)", g.ID, uid, g.Label)
				return true, ""
			case g.Active(now) && g.UID == nil && c.OK:
				why = "space " + space + " requires approval: the grant is not bound to this user yet"
			case g.Active(now):
				return true, ""
			case g.Revoked:
				why = "space " + space + " requires approval: grant revoked"
			default:
				why = "space " + space + " requires approval: grant expired"
			}
		}
		return false, why
	}
	return true, ""
}

// gate: engine hook (agent-lane sessions).
func (k *Core) gate(label string, c engine.Caller, secret string) (bool, string) {
	return k.spaceAccess(label, c, model.SpaceOf(secret), false)
}

// hostOK: engine hook (all sessions): allowed hosts of the secret's space.
func (k *Core) hostOK(secret, authority string) bool {
	hosts := k.settingsOf(model.SpaceOf(secret)).AllowedHosts
	return len(hosts) == 0 || engine.HostAllowed(hosts, authority)
}

// installSpaceHooks plugs the policy into the engine; called once when the Core is built or served.
func (k *Core) installSpaceHooks() {
	k.E.SetSpaceHooks(k.gate, k.hostOK)
}

// ---------- settings ----------

// SpaceView: the configuration and state of a space, for `space show`.
type SpaceView struct {
	Space        string   `json:"space"`
	Policy       string   `json:"policy"`
	AllowedHosts []string `json:"allowed_hosts"`
	Secrets      int      `json:"secrets"`
	Grants       []Grant  `json:"grants"` // active grants only
}

// SpaceShow describes one space (it need not hold secrets yet).
func (k *Core) SpaceShow(space string) (SpaceView, error) {
	if !model.ValidSpace(space) {
		return SpaceView{}, errors.New("invalid space: " + cleanText(space, 60) + " (expected project/env or legacy)")
	}
	if !k.Unlocked() {
		return SpaceView{}, errors.New("vault locked: the user must unlock it")
	}
	st := k.settingsOf(space)
	v := SpaceView{Space: space, Policy: st.EffectivePolicy(), AllowedHosts: append([]string{}, st.AllowedHosts...), Secrets: len(k.ListSpace(space)), Grants: []Grant{}}
	for _, g := range k.ListGrants() {
		if g.Space == space {
			v.Grants = append(v.Grants, g)
		}
	}
	return v, nil
}

// SpaceUpdate: new values; nil = unchanged.
type SpaceUpdate struct {
	Policy       *string
	AllowedHosts *[]string // empty slice = remove the restriction
}

// SetSpace changes the policy and/or the allowed hosts of a space, saves the vault and audits the change.
func (k *Core) SetSpace(space string, u SpaceUpdate) (SpaceView, error) {
	if !model.ValidSpace(space) {
		return SpaceView{}, errors.New("invalid space: " + cleanText(space, 60) + " (expected project/env or legacy)")
	}
	if u.Policy == nil && u.AllowedHosts == nil {
		return SpaceView{}, errors.New("nothing to change (--policy open|approval|deny, --allowed-host H…, --clear-allowed-hosts)")
	}
	if u.Policy != nil && !model.ValidPolicy(*u.Policy) {
		return SpaceView{}, errors.New("policy: open, approval or deny")
	}
	if u.AllowedHosts != nil {
		if len(*u.AllowedHosts) > 32 {
			return SpaceView{}, errors.New("allowed hosts: 32 at most")
		}
		if err := cdp.ValidHosts(*u.AllowedHosts); err != nil {
			return SpaceView{}, errors.New("allowed hosts: host, host:port or *.domain expected")
		}
	}
	k.mu.Lock()
	if k.v == nil || !k.v.Unlocked() {
		k.mu.Unlock()
		return SpaceView{}, errors.New("vault locked: the user must unlock it")
	}
	cur := k.c.Meta.Spaces[space]
	nu := cur
	if u.Policy != nil {
		nu.Policy = *u.Policy
		if nu.Policy == model.PolicyOpen {
			nu.Policy = "" // the default is not stored
		}
	}
	if u.AllowedHosts != nil {
		nu.AllowedHosts = lowerAll(*u.AllowedHosts)
	}
	if !k.AgentExecOff && nu.EffectivePolicy() == model.PolicyApproval {
		k.E.Audit.Record(audit.Event{Result: "approval-denied", Space: space, Reason: "policy change refused: " + approvalWithExecOn})
		k.mu.Unlock()
		return SpaceView{}, errors.New("refused: the policy of " + space + " would be approval, but " + approvalWithExecOn)
	}
	old := k.c.Meta.Spaces
	next := map[string]model.SpaceSettings{}
	for s, v := range old {
		next[s] = v
	}
	if nu.Policy == "" && len(nu.AllowedHosts) == 0 {
		delete(next, space)
	} else {
		next[space] = nu
	}
	if len(next) == 0 {
		next = nil
	}
	k.c.Meta.Spaces = next
	if err := k.v.Save(k.c); err != nil {
		k.c.Meta.Spaces = old
		k.mu.Unlock()
		return SpaceView{}, err
	}
	k.setSpaceSnapshotLocked()
	k.mu.Unlock()
	k.E.Audit.Record(audit.Event{Result: "space-set", Space: space, Reason: fmt.Sprintf("policy %s (was %s), %d allowed host(s) (was %d)", nu.EffectivePolicy(), cur.EffectivePolicy(), len(nu.AllowedHosts), len(cur.AllowedHosts))})
	if nu.EffectivePolicy() != model.PolicyApproval {
		k.revokeSpaceGrants(space, "policy is no longer approval")
	}
	return k.SpaceShow(space)
}

func lowerAll(l []string) []string {
	out := make([]string, 0, len(l))
	for _, h := range l {
		out = append(out, strings.ToLower(strings.TrimSpace(h)))
	}
	return out
}

// spacePolicyApprovalPresentLocked: does any space have the approval policy? k.mu held.
func (k *Core) spaceApprovalPresentLocked() bool {
	if k.c == nil {
		return false
	}
	for _, s := range k.c.Meta.Spaces {
		if s.EffectivePolicy() == model.PolicyApproval {
			return true
		}
	}
	return false
}

// ---------- grants ----------

// newID returns prefix + 10 hex digits from the system random source, never one that taken() reports as used.
func newID(prefix string, taken func(string) bool) (string, error) {
	for i := 0; i < 8; i++ {
		b := make([]byte, 5)
		if _, err := rand.Read(b); err != nil {
			return "", errors.New("no random source available")
		}
		if id := prefix + hex.EncodeToString(b); !taken(id) {
			return id, nil
		}
	}
	return "", errors.New("cannot allocate an identifier")
}

// IssueGrant: decision of the administration lane (terminal). Returns the grant.
// uid, when non-nil, binds the grant to that peer UID; otherwise it binds to the first session opened under the label.
func (k *Core) IssueGrant(space, label string, ttl time.Duration, uid *int) (Grant, error) {
	return k.issueGrant(grantDecision{Space: space, Label: label, TTL: ttl, Via: "admin", UID: uid})
}

// issueGrant: the single place where a grant is created (see the seam note at the top of the file).
func (k *Core) issueGrant(d grantDecision) (Grant, error) {
	if !model.ValidSpace(d.Space) {
		return Grant{}, errors.New("invalid space: " + cleanText(d.Space, 60) + " (expected project/env or legacy)")
	}
	if d.Label == "" || cleanText(d.Label, 64) != d.Label {
		return Grant{}, errors.New("label: 1 to 64 printable characters, no control characters")
	}
	if d.TTL <= 0 || d.TTL > maxGrantTTL {
		return Grant{}, fmt.Errorf("ttl between 1s and %s", maxGrantTTL)
	}
	if !k.Unlocked() {
		return Grant{}, errors.New("vault locked: the user must unlock it")
	}
	st := k.settingsOf(d.Space)
	switch st.EffectivePolicy() {
	case model.PolicyDeny:
		return Grant{}, errors.New("space " + d.Space + " is denied: a grant cannot override it (consigne space set " + d.Space + " --policy approval)")
	case model.PolicyOpen:
		return Grant{}, errors.New("space " + d.Space + " is open: no grant needed")
	}
	now := time.Now().Round(0)
	g := &Grant{Space: d.Space, Label: d.Label, Created: now, Expires: now.Add(d.TTL), Via: d.Via, UID: d.UID}
	k.sp.mu.Lock()
	id, err := newID("grt_", func(id string) bool {
		for _, x := range k.sp.grants {
			if x.ID == id {
				return true
			}
		}
		return false
	})
	if err != nil {
		k.sp.mu.Unlock()
		return Grant{}, err
	}
	g.ID = id
	k.pruneGrantsLocked(now)
	active := 0
	for _, x := range k.sp.grants {
		if x.Active(now) {
			active++
			if x.Space == g.Space && x.Label == g.Label {
				x.Revoked = true // one live grant per (space, label): the new one replaces it
			}
		}
	}
	if active >= maxGrants {
		k.sp.mu.Unlock()
		return Grant{}, fmt.Errorf("too many active grants (%d): revoke some", maxGrants)
	}
	k.sp.grants = append(k.sp.grants, g)
	k.sp.mu.Unlock()
	reason := fmt.Sprintf("%s: label %q for %s until %s (%s)", g.ID, g.Label, g.TTLString(), g.Expires.UTC().Format(time.RFC3339), d.Via)
	if g.UID != nil {
		reason += fmt.Sprintf(" bound to uid=%d", *g.UID)
	}
	if d.Note != "" {
		reason += " " + d.Note
	}
	k.E.Audit.Record(audit.Event{Result: "grant", Label: g.Label, Space: g.Space, Reason: reason})
	return *g, nil
}

// TTLString: lifetime at creation.
func (g *Grant) TTLString() string { return g.Expires.Sub(g.Created).Round(time.Second).String() }

func (k *Core) pruneGrantsLocked(now time.Time) {
	kept := k.sp.grants[:0]
	for _, g := range k.sp.grants {
		if g.Active(now) || now.Before(g.Expires.Add(grantKeep)) {
			kept = append(kept, g)
		}
	}
	k.sp.grants = kept
}

// ListGrants returns the active grants, oldest first.
func (k *Core) ListGrants() []Grant {
	k.sp.mu.Lock()
	defer k.sp.mu.Unlock()
	now := time.Now()
	out := []Grant{}
	for _, g := range k.sp.grants {
		if g.Active(now) {
			out = append(out, *g)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out
}

// RevokeGrant revokes one grant by identifier, or every active grant matching space (and label when non-empty).
// Open sessions lose access at their next request. Returns the number revoked.
func (k *Core) RevokeGrant(id, space, label string) (int, error) {
	if id == "" && space == "" {
		return 0, errors.New("revoke-grant: a grant ID, or --space S [--label L]")
	}
	k.sp.mu.Lock()
	now := time.Now()
	var revoked []*Grant
	for _, g := range k.sp.grants {
		if !g.Active(now) {
			continue
		}
		if (id != "" && g.ID == id) || (id == "" && g.Space == space && (label == "" || g.Label == label)) {
			g.Revoked = true
			revoked = append(revoked, g)
		}
	}
	k.sp.mu.Unlock()
	if len(revoked) == 0 {
		return 0, errors.New("no active grant matches")
	}
	for _, g := range revoked {
		k.E.Audit.Record(audit.Event{Result: "grant-revoked", Label: g.Label, Space: g.Space, Reason: g.ID + ": label " + fmt.Sprintf("%q", g.Label) + " revoked"})
	}
	return len(revoked), nil
}

func (k *Core) revokeSpaceGrants(space, why string) {
	k.sp.mu.Lock()
	now := time.Now()
	var ids []string
	for _, g := range k.sp.grants {
		if g.Active(now) && g.Space == space {
			g.Revoked = true
			ids = append(ids, g.ID)
		}
	}
	k.sp.mu.Unlock()
	for _, id := range ids {
		k.E.Audit.Record(audit.Event{Result: "grant-revoked", Space: space, Reason: id + ": " + why})
	}
}

// ---------- agent lane ----------

// refuseSpace audits a refusal (no value) and returns the error given to the agent.
func (k *Core) refuseSpace(op, label, space, why string, peer Peer) error {
	k.logAgent(true, audit.Event{Peer: peer.String(), Label: label, Result: "space-denied", Space: space, Reason: op + " (label " + fmt.Sprintf("%q", label) + "): " + why})
	return errors.New(why)
}

// agentSpaceBlocked: for exec and fill on the agent lane. These calls carry no session label, so no grant can
// cover them: any secret of a space that is not open is refused.
func (k *Core) agentSpaceBlocked(op string, names []string, peer, session string) error {
	for _, n := range names {
		sp := model.SpaceOf(n)
		if p := k.settingsOf(sp).EffectivePolicy(); p != model.PolicyOpen {
			k.E.Audit.Record(audit.Event{Via: viaAgent, Peer: peer, Session: session, Result: op + "-denied", Secret: n, Space: sp, Reason: "space " + sp + " has policy " + p + ": not available to exec or fill on the agent lane"})
			return errors.New(op + " refused: space " + sp + " has policy " + p)
		}
	}
	return nil
}

// ---------- space access requests ----------

// denyCooldown: after the human denies a space request, the same user cannot ask for that space again for this long.
var denyCooldown = 10 * time.Minute

// CreateSpaceRequest records a pending request for a whole space: a grant for the session label during ttl.
// uid is the requester's attested peer UID (nil when the socket gives none); the grant will be bound to it.
func (k *Core) CreateSpaceRequest(space, label, ttl, reason, client string, uid *int) (*Request, error) {
	space, label = strings.TrimSpace(space), strings.TrimSpace(label)
	reason, client = cleanText(reason, 500), cleanText(client, 80)
	if reason == "" {
		return nil, errors.New("reason required (1 to 500 characters)")
	}
	if !model.ValidSpace(space) {
		return nil, errors.New("invalid space (expected project/env or legacy)")
	}
	if label == "" || cleanText(label, 64) != label {
		return nil, errors.New("label required (1 to 64 printable characters): the label the session will use")
	}
	d := time.Hour
	if ttl != "" {
		var err error
		if d, err = time.ParseDuration(ttl); err != nil || d <= 0 || d > maxGrantTTL {
			return nil, fmt.Errorf("ttl between 1s and %s", maxGrantTTL)
		}
	}
	if k.E.LeaksSecret([]byte(space + " " + label + " " + reason + " " + client)) {
		k.E.Audit.Record(audit.Event{Space: space, Result: "leak-guard", Reason: "space request refused: contains a secret value"})
		return nil, errors.New("refused: the request contains a secret value")
	}
	if !k.Unlocked() {
		return nil, errors.New("vault locked: the user must unlock it")
	}
	// One neutral answer for unknown, open and denied spaces, so that requests reveal nothing about the policies.
	// The audit log keeps the real reason.
	why := ""
	switch {
	case len(k.ListSpace(space)) == 0:
		why = "unknown space"
	case k.settingsOf(space).EffectivePolicy() == model.PolicyOpen:
		why = "space is open: no request needed"
	case k.settingsOf(space).EffectivePolicy() == model.PolicyDeny:
		why = "space is denied by policy"
	}
	if why != "" {
		k.E.Audit.Record(audit.Event{Result: "request-refused", Space: space, Reason: "space request refused: " + why})
		return nil, errors.New("no access request is possible for this space")
	}
	k.rs.mu.Lock()
	defer k.rs.mu.Unlock()
	k.loadReqs()
	pending, mine := 0, 0
	now := time.Now()
	for _, r := range k.rs.list {
		if r.Space != "" && r.Space == space && r.Status == "denied" && sameUID(r.UID, uid) {
			if t, err := time.Parse(time.RFC3339, r.Decided); err == nil && now.Sub(t) < denyCooldown {
				k.E.Audit.Record(audit.Event{Result: "request-refused", Space: space, Reason: "space request refused: cooldown after a denial"})
				return nil, fmt.Errorf("a request for this space was denied recently: wait %s before asking again", denyCooldown)
			}
		}
		if r.Status != "pending" {
			continue
		}
		pending++
		if r.Space != "" && sameUID(r.UID, uid) {
			mine++
		}
		// dedupe on (space, requester): the caller-chosen label and duration cannot multiply requests
		if r.Space == space && sameUID(r.UID, uid) {
			r.Label, r.TTL, r.Reason, r.Client = label, d.String(), reason, client
			if err := k.saveReqs(); err != nil {
				return nil, err
			}
			cp := *r
			cp.Deduped = true
			return &cp, nil
		}
	}
	if mine >= maxAgentReqUID {
		return nil, fmt.Errorf("at most %d pending space requests per user", maxAgentReqUID)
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
	r := &Request{ID: rid, UID: uid, Space: space, Label: label, TTL: d.String(), Reason: reason, Client: client, Status: "pending", Created: time.Now().UTC().Format(time.RFC3339)}
	k.rs.list = append(k.rs.list, r)
	if err := k.saveReqs(); err != nil {
		return nil, err
	}
	k.E.Audit.Record(audit.Event{Result: "request", Space: space, Reason: r.ID + ": space access request pending (label " + fmt.Sprintf("%q", label) + ", " + d.String() + ")"})
	return r, nil
}

// decideSpaceRequest: approval of a space request issues the grant (channel "request": decided on the admin lane).
func (k *Core) decideSpaceRequest(r *Request) error {
	d, err := time.ParseDuration(r.TTL)
	if err != nil {
		return errors.New("request has an invalid ttl")
	}
	_, err = k.issueGrant(grantDecision{Space: r.Space, Label: r.Label, TTL: d, Via: "request", UID: r.UID, Note: "(" + r.ID + ")"})
	return err
}

// registerSpacePolicy: administration-socket routes (never reachable from the agent lane).
func (k *Core) registerSpacePolicy(mux *http.ServeMux) {
	bad := func(w http.ResponseWriter, err error) { writeJSON(w, 400, map[string]string{"error": err.Error()}) }
	mux.HandleFunc("GET /v1/space", func(w http.ResponseWriter, r *http.Request) {
		v, err := k.SpaceShow(r.URL.Query().Get("name"))
		if err != nil {
			bad(w, err)
			return
		}
		writeJSON(w, 200, v)
	})
	mux.HandleFunc("PUT /v1/space", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Policy       *string   `json:"policy"`
			AllowedHosts *[]string `json:"allowed_hosts"`
		}
		dec := json.NewDecoder(io.LimitReader(r.Body, 16<<10))
		dec.DisallowUnknownFields()
		if dec.Decode(&in) != nil {
			bad(w, errors.New("request unreadable (fields: policy, allowed_hosts)"))
			return
		}
		v, err := k.SetSpace(r.URL.Query().Get("name"), SpaceUpdate{Policy: in.Policy, AllowedHosts: in.AllowedHosts})
		if err != nil {
			bad(w, err)
			return
		}
		writeJSON(w, 200, v)
	})
	mux.HandleFunc("GET /v1/grants", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, k.ListGrants())
	})
	mux.HandleFunc("POST /v1/grants", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Space string `json:"space"`
			Label string `json:"label"`
			TTL   string `json:"ttl"`
			UID   *int   `json:"uid"`
		}
		dec := json.NewDecoder(io.LimitReader(r.Body, 16<<10))
		dec.DisallowUnknownFields()
		if dec.Decode(&in) != nil {
			bad(w, errors.New("request unreadable (fields: space, label, ttl, uid)"))
			return
		}
		d, err := time.ParseDuration(in.TTL)
		if err != nil {
			bad(w, errors.New("ttl: duration such as 30m or 1h"))
			return
		}
		g, err := k.IssueGrant(in.Space, in.Label, d, in.UID)
		if err != nil {
			bad(w, err)
			return
		}
		writeJSON(w, 200, g)
	})
	mux.HandleFunc("POST /v1/grants/revoke", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			ID    string `json:"id"`
			Space string `json:"space"`
			Label string `json:"label"`
		}
		dec := json.NewDecoder(io.LimitReader(r.Body, 16<<10))
		dec.DisallowUnknownFields()
		if dec.Decode(&in) != nil {
			bad(w, errors.New("request unreadable (fields: id, space, label)"))
			return
		}
		n, err := k.RevokeGrant(in.ID, in.Space, in.Label)
		if err != nil {
			bad(w, err)
			return
		}
		writeJSON(w, 200, map[string]int{"revoked": n})
	})
}

func sameUID(a, b *int) bool { return (a == nil && b == nil) || (a != nil && b != nil && *a == *b) }
