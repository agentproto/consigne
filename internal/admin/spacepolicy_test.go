package admin

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/agentproto/consigne/internal/model"
)

func setPolicy(t *testing.T, k *Core, space, policy string) {
	t.Helper()
	if _, err := k.SetSpace(space, SpaceUpdate{Policy: &policy}); err != nil {
		t.Fatal(space, policy, err)
	}
}

// policyCore: twoSpaces on a daemon with --agent-exec off (the only mode where the approval policy exists).
func policyCore(t *testing.T) (*Core, []string) {
	k, canaries := twoSpaces(t)
	k.AgentExecOff = true
	return k, canaries
}

const (
	prodSecret = "acme/prod/api/STRIPE_KEY"
	stagSecret = "acme/staging/STRIPE_KEY"
)

func sessionBody(label string, spaces ...string) string {
	b, _ := json.Marshal(map[string]any{"label": label, "spaces": spaces})
	return string(b)
}

func TestSpacePolicyDefaultOpenAndPersistence(t *testing.T) {
	k, canaries := policyCore(t)
	v, err := k.SpaceShow("acme/prod")
	if err != nil || v.Policy != "open" || len(v.AllowedHosts) != 0 || v.Secrets != 1 {
		t.Fatalf("default: %+v %v", v, err)
	}
	// an open space behaves as before: a session gets its secret without any grant
	if out := openSession(t, k, sessionBody("a", "acme/prod")); len(out.Secrets) != 1 {
		t.Fatalf("open space: %+v", out)
	}
	setPolicy(t, k, "acme/prod", "approval")
	h := "api.example.com"
	if _, err := k.SetSpace("acme/prod", SpaceUpdate{AllowedHosts: &[]string{h}}); err != nil {
		t.Fatal(err)
	}
	// the settings are in the vault: they survive a lock and an unlock
	k.Lock()
	if _, err := k.SpaceShow("acme/prod"); err == nil {
		t.Fatal("show answered on a locked vault")
	}
	if err := k.Unlock([]byte("test passphrase 123")); err != nil {
		t.Fatal(err)
	}
	v, _ = k.SpaceShow("acme/prod")
	if v.Policy != "approval" || len(v.AllowedHosts) != 1 || v.AllowedHosts[0] != h {
		t.Fatalf("after unlock: %+v", v)
	}
	// setting open again removes the entry
	setPolicy(t, k, "acme/prod", "open")
	if _, err := k.SetSpace("acme/prod", SpaceUpdate{AllowedHosts: &[]string{}}); err != nil {
		t.Fatal(err)
	}
	if len(k.c.Meta.Spaces) != 0 {
		t.Fatalf("defaults stored: %+v", k.c.Meta.Spaces)
	}
	for _, bad := range []string{"", "Bad", "acme", "a/b/c"} {
		if _, err := k.SetSpace(bad, SpaceUpdate{Policy: ptr("deny")}); err == nil {
			t.Errorf("space %q accepted", bad)
		}
	}
	if _, err := k.SetSpace("acme/prod", SpaceUpdate{Policy: ptr("maybe")}); err == nil {
		t.Error("unknown policy accepted")
	}
	if _, err := k.SetSpace("acme/prod", SpaceUpdate{AllowedHosts: &[]string{"bad host!"}}); err == nil {
		t.Error("bad host accepted")
	}
	assertNoCanary(t, canaries, []byte(logBuf.String()))
}

func ptr(s string) *string { return &s }

func TestApprovalSpaceNeedsGrant(t *testing.T) {
	k, canaries := policyCore(t)
	setPolicy(t, k, "acme/prod", "approval")
	prodFake := fakeOf(t, k, prodSecret)

	// no grant: explicit space, explicit secret: refused; no scope: the space is left out
	if rr := agentDo(k, "POST", "/v1/run/session", sessionBody("ci", "acme/prod")); rr.Code != 400 || !strings.Contains(rr.Body.String(), "requires approval") {
		t.Fatalf("space without grant: %d %s", rr.Code, rr.Body)
	}
	if rr := agentDo(k, "POST", "/v1/run/session", `{"label":"ci","secrets":["`+prodSecret+`"]}`); rr.Code != 400 {
		t.Fatalf("secret without grant: %d %s", rr.Code, rr.Body)
	}
	all := openSession(t, k, `{"label":"ci"}`)
	for _, n := range all.Secrets {
		if n == prodSecret {
			t.Fatal("approval space handed out without a grant")
		}
	}
	if len(all.Secrets) != 2 {
		t.Fatalf("other spaces affected: %+v", all.Secrets)
	}
	if d := evalTo(k, all.SessionID, "prod.example.com", prodFake); len(d.Injections) != 0 {
		t.Fatal("secret injected without a grant")
	}

	g, err := k.IssueGrant("acme/prod", "ci", time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	out := openSession(t, k, sessionBody("ci", "acme/prod"))
	if d := evalTo(k, out.SessionID, "prod.example.com", prodFake); !d.Allow || len(d.Injections) != 1 {
		t.Fatalf("granted session refused: %+v", d)
	}
	// another label is not covered, whatever session it opens
	if rr := agentDo(k, "POST", "/v1/run/session", sessionBody("other", "acme/prod")); rr.Code != 400 {
		t.Fatalf("grant used by another label: %d", rr.Code)
	}
	if rr := agentDo(k, "POST", "/v1/run/session", sessionBody("", "acme/prod")); rr.Code != 400 {
		t.Fatalf("empty label covered: %d", rr.Code)
	}
	// the grant lists, and shows in space show
	if l := k.ListGrants(); len(l) != 1 || l[0].ID != g.ID {
		t.Fatalf("grants: %+v", l)
	}
	if v, _ := k.SpaceShow("acme/prod"); len(v.Grants) != 1 {
		t.Fatalf("show: %+v", v)
	}
	log := logBuf.String()
	for _, want := range []string{`"result":"grant"`, `"result":"space-denied"`, `"space":"acme/prod"`} {
		if !strings.Contains(log, want) {
			t.Errorf("audit lacks %s", want)
		}
	}
	assertNoCanary(t, canaries, []byte(log))
}

func TestGrantBoundToSpaceAndLabel(t *testing.T) {
	k, _ := policyCore(t)
	setPolicy(t, k, "acme/prod", "approval")
	setPolicy(t, k, "acme/staging", "approval")
	if _, err := k.IssueGrant("acme/prod", "ci", time.Hour, nil); err != nil {
		t.Fatal(err)
	}
	// a grant for A is unusable for B
	if rr := agentDo(k, "POST", "/v1/run/session", sessionBody("ci", "acme/staging")); rr.Code != 400 {
		t.Fatalf("grant of prod opened staging: %d", rr.Code)
	}
	// ... also on a session opened for both spaces
	if rr := agentDo(k, "POST", "/v1/run/session", sessionBody("ci", "acme/prod", "acme/staging")); rr.Code != 400 {
		t.Fatalf("mixed session: %d", rr.Code)
	}
	// a session of another label opened without scope never carries prod
	other := openSession(t, k, `{"label":"other"}`)
	if d := evalTo(k, other.SessionID, "prod.example.com", fakeOf(t, k, prodSecret)); len(d.Injections) != 0 {
		t.Fatal("injected for a label without grant")
	}
	// a session of label ci that never had staging cannot inject staging
	ci := openSession(t, k, `{"label":"ci"}`)
	if d := evalTo(k, ci.SessionID, "staging.example.com", fakeOf(t, k, stagSecret)); len(d.Injections) != 0 {
		t.Fatal("staging injected on a prod grant")
	}
}

func TestGrantExpiryAndRevocationCutOpenSessions(t *testing.T) {
	k, _ := policyCore(t)
	setPolicy(t, k, "acme/prod", "approval")
	fake := fakeOf(t, k, prodSecret)
	g, _ := k.IssueGrant("acme/prod", "ci", time.Hour, nil)
	out := openSession(t, k, sessionBody("ci", "acme/prod"))
	if d := evalTo(k, out.SessionID, "prod.example.com", fake); !d.Allow {
		t.Fatalf("%+v", d)
	}
	// expiry: the session itself is still valid, the grant is not
	k.sp.mu.Lock()
	k.sp.grants[0].Expires = time.Now().Add(-time.Second)
	k.sp.mu.Unlock()
	d := evalTo(k, out.SessionID, "prod.example.com", fake)
	if d.Allow || d.Status != 403 || !strings.Contains(d.Reason, "grant expired") {
		t.Fatalf("expired grant honoured: %+v", d)
	}
	if rr := agentDo(k, "POST", "/v1/run/session", sessionBody("ci", "acme/prod")); rr.Code != 400 {
		t.Fatalf("session opened on an expired grant: %d", rr.Code)
	}
	if len(k.ListGrants()) != 0 {
		t.Fatal("expired grant still listed as active")
	}

	// revocation by id and by space+label
	g, _ = k.IssueGrant("acme/prod", "ci", time.Hour, nil)
	out = openSession(t, k, sessionBody("ci", "acme/prod"))
	if d := evalTo(k, out.SessionID, "prod.example.com", fake); !d.Allow {
		t.Fatalf("%+v", d)
	}
	if n, err := k.RevokeGrant(g.ID, "", ""); err != nil || n != 1 {
		t.Fatalf("revoke: %d %v", n, err)
	}
	d = evalTo(k, out.SessionID, "prod.example.com", fake)
	if d.Allow || !strings.Contains(d.Reason, "revoked") {
		t.Fatalf("revocation did not cut the open session: %+v", d)
	}
	if _, err := k.RevokeGrant(g.ID, "", ""); err == nil {
		t.Fatal("second revocation accepted")
	}
	if _, err := k.RevokeGrant("", "", ""); err == nil {
		t.Fatal("empty revocation accepted")
	}
	k.IssueGrant("acme/prod", "ci", time.Hour, nil)
	k.IssueGrant("acme/prod", "other", time.Hour, nil)
	if n, _ := k.RevokeGrant("", "acme/prod", "ci"); n != 1 || len(k.ListGrants()) != 1 {
		t.Fatalf("revoke by label: %d, %+v", n, k.ListGrants())
	}
	if n, _ := k.RevokeGrant("", "acme/prod", ""); n != 1 || len(k.ListGrants()) != 0 {
		t.Fatalf("revoke by space: %d", n)
	}
	// a second grant for the same (space, label) replaces the first
	a, _ := k.IssueGrant("acme/prod", "ci", time.Hour, nil)
	b, _ := k.IssueGrant("acme/prod", "ci", time.Hour, nil)
	if l := k.ListGrants(); len(l) != 1 || l[0].ID != b.ID || a.ID == b.ID {
		t.Fatalf("replacement: %+v", l)
	}
	// ttl bounds
	for _, ttl := range []time.Duration{0, -time.Second, 9 * time.Hour} {
		if _, err := k.IssueGrant("acme/prod", "ci", ttl, nil); err == nil {
			t.Errorf("ttl %s accepted", ttl)
		}
	}
	log := logBuf.String()
	for _, want := range []string{`"result":"grant-revoked"`, "grant expired"} {
		if !strings.Contains(log, want) {
			t.Errorf("audit lacks %s", want)
		}
	}
}

func TestGrantsLostOnLock(t *testing.T) {
	k, _ := policyCore(t)
	setPolicy(t, k, "acme/prod", "approval")
	k.IssueGrant("acme/prod", "ci", time.Hour, nil)
	out := openSession(t, k, sessionBody("ci", "acme/prod"))
	k.Lock()
	if err := k.Unlock([]byte("test passphrase 123")); err != nil {
		t.Fatal(err)
	}
	if len(k.ListGrants()) != 0 {
		t.Fatal("grant survived the lock")
	}
	if d := evalTo(k, out.SessionID, "prod.example.com", fakeOf(t, k, prodSecret)); d.Allow {
		t.Fatal("session survived the lock")
	}
	if rr := agentDo(k, "POST", "/v1/run/session", sessionBody("ci", "acme/prod")); rr.Code != 400 {
		t.Fatalf("grant honoured after unlock: %d", rr.Code)
	}
	if !strings.Contains(logBuf.String(), `"result":"grants-cleared"`) {
		t.Fatal("grant loss not audited")
	}
	if _, err := k.IssueGrant("acme/prod", "ci", time.Hour, nil); err != nil {
		t.Fatal(err)
	}
	k.Lock()
	if _, err := k.IssueGrant("acme/prod", "ci", time.Hour, nil); err == nil {
		t.Fatal("grant issued on a locked vault")
	}
}

func TestDenySpaceNeverAvailable(t *testing.T) {
	k, canaries := policyCore(t)
	setPolicy(t, k, "acme/prod", "deny")
	if _, err := k.IssueGrant("acme/prod", "ci", time.Hour, nil); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("grant on a denied space: %v", err)
	}
	if rr := agentDo(k, "POST", "/v1/run/session", sessionBody("ci", "acme/prod")); rr.Code != 400 || !strings.Contains(rr.Body.String(), "denied") {
		t.Fatalf("%d %s", rr.Code, rr.Body)
	}
	all := openSession(t, k, `{"label":"ci"}`)
	for _, n := range all.Secrets {
		if n == prodSecret {
			t.Fatal("denied space handed out")
		}
	}
	if d := evalTo(k, all.SessionID, "prod.example.com", fakeOf(t, k, prodSecret)); len(d.Injections) != 0 {
		t.Fatal("denied secret injected")
	}
	// a session opened while the space was open loses it when the policy changes
	setPolicy(t, k, "acme/prod", "open")
	live := openSession(t, k, sessionBody("ci", "acme/prod"))
	fake := fakeOf(t, k, prodSecret)
	if d := evalTo(k, live.SessionID, "prod.example.com", fake); !d.Allow {
		t.Fatalf("%+v", d)
	}
	setPolicy(t, k, "acme/prod", "deny")
	if d := evalTo(k, live.SessionID, "prod.example.com", fake); d.Allow || d.Status != 403 {
		t.Fatalf("policy change did not cut the open session: %+v", d)
	}
	// agent-lane exec and fill refuse non-open spaces (no label, so no grant can cover them)
	k.AgentExecOff = false
	r := rule0
	r.ExecAllow = []string{"/bin/echo"}
	k.AddOpts("acme/prod/EXEC_KEY", []byte(canaries[0]+"-x"), r, AddOpts{})
	if _, err := k.Exec(ExecReq{StdinSecret: "acme/prod/EXEC_KEY", Argv: []string{"/bin/echo"}, via: viaAgent}); err == nil || !strings.Contains(err.Error(), "policy deny") {
		t.Fatalf("agent exec on a denied space: %v", err)
	}
	if _, err := k.Fill(FillReq{Secret: "acme/prod/EXEC_KEY", via: viaAgent}); err == nil || !strings.Contains(err.Error(), "policy deny") {
		t.Fatalf("agent fill on a denied space: %v", err)
	}
	if !strings.Contains(logBuf.String(), `"result":"exec-denied"`) {
		t.Fatal("refusal not audited")
	}
	assertNoCanary(t, canaries, []byte(logBuf.String()))
}

func TestAllowedHostsPerSpace(t *testing.T) {
	k, _ := policyCore(t)
	r := ruleFor("api.example.com")
	r.AllowedOrigins = []string{"https://api.example.com", "https://*.cdn.example.com"}
	if _, err := k.AddOpts("acme/prod/TWO_HOSTS", []byte("long-enough-value-2"), r, AddOpts{Env: "TWO"}); err != nil {
		t.Fatal(err)
	}
	fake := fakeOf(t, k, "acme/prod/TWO_HOSTS")
	out := openSession(t, k, sessionBody("a", "acme/prod"))
	for _, h := range []string{"api.example.com", "x.cdn.example.com"} {
		if d := evalTo(k, out.SessionID, h, fake); !d.Allow || len(d.Injections) != 1 {
			t.Fatalf("%s before restriction: %+v", h, d)
		}
	}
	if _, err := k.SetSpace("acme/prod", SpaceUpdate{AllowedHosts: &[]string{"api.example.com"}}); err != nil {
		t.Fatal(err)
	}
	if d := evalTo(k, out.SessionID, "api.example.com", fake); !d.Allow {
		t.Fatalf("allowed host refused: %+v", d)
	}
	d := evalTo(k, out.SessionID, "x.cdn.example.com", fake)
	if d.Allow || d.Status != 403 || !strings.Contains(d.Reason, "allowed hosts") {
		t.Fatalf("host outside the list: %+v", d)
	}
	// the restriction also covers the human's own sessions, and the wildcard form
	if _, err := k.SetSpace("acme/prod", SpaceUpdate{AllowedHosts: &[]string{"*.cdn.example.com"}}); err != nil {
		t.Fatal(err)
	}
	if d := evalTo(k, out.SessionID, "x.cdn.example.com", fake); !d.Allow {
		t.Fatalf("wildcard: %+v", d)
	}
	if d := evalTo(k, out.SessionID, "api.example.com", fake); d.Allow {
		t.Fatal("api host allowed by a cdn-only list")
	}
	// other spaces are unaffected
	st := openSession(t, k, sessionBody("a", "acme/staging"))
	if d := evalTo(k, st.SessionID, "staging.example.com", fakeOf(t, k, stagSecret)); !d.Allow {
		t.Fatalf("other space affected: %+v", d)
	}
	if _, err := k.SetSpace("acme/prod", SpaceUpdate{AllowedHosts: &[]string{}}); err != nil {
		t.Fatal(err)
	}
	if d := evalTo(k, out.SessionID, "api.example.com", fake); !d.Allow {
		t.Fatalf("restriction not lifted: %+v", d)
	}
}

func TestApprovalPolicyHookAndExecOn(t *testing.T) {
	k, _ := twoSpaces(t) // AgentExecOff false: exec and fill are open on the agent lane
	if k.ApprovalRulesPresent() {
		t.Fatal("approval reported on an open vault")
	}
	if _, err := k.SetSpace("acme/prod", SpaceUpdate{Policy: ptr("approval")}); err == nil || !strings.Contains(err.Error(), "--agent-exec off") {
		t.Fatalf("approval policy accepted with --agent-exec on: %v", err)
	}
	if k.ApprovalRulesPresent() {
		t.Fatal("refused change left a trace")
	}
	// deny is fine with exec on
	setPolicy(t, k, "acme/prod", "deny")
	if k.ApprovalRulesPresent() {
		t.Fatal("deny counted as approval")
	}
	k.AgentExecOff = true
	setPolicy(t, k, "acme/prod", "approval")
	if !k.ApprovalRulesPresent() {
		t.Fatal("approval space not reported")
	}
	// unlocking a vault with an approval space under --agent-exec on is refused
	k.Lock()
	k.AgentExecOff = false
	err := k.Unlock([]byte("test passphrase 123"))
	if err == nil || !strings.Contains(err.Error(), "unlock refused") {
		t.Fatalf("unlock with approval space and exec on: %v", err)
	}
	if k.Unlocked() {
		t.Fatal("vault left unlocked")
	}
	k.AgentExecOff = true
	if err := k.Unlock([]byte("test passphrase 123")); err != nil {
		t.Fatal(err)
	}
	if !k.ApprovalRulesPresent() {
		t.Fatal("not reported after unlock")
	}
	setPolicy(t, k, "acme/prod", "open")
	if k.ApprovalRulesPresent() {
		t.Fatal("still reported after returning to open")
	}
}

func publicDo(k *Core, method, path, body string) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	k.AgentHandler().ServeHTTP(rr, httptest.NewRequest(method, path, strings.NewReader(body)))
	return rr
}

func TestSpaceRequestFlow(t *testing.T) {
	k, canaries := policyCore(t)
	setPolicy(t, k, "acme/prod", "approval")
	setPolicy(t, k, "acme/staging", "deny")
	post := func(body string) (int, Request) {
		rr := publicDo(k, "POST", "/v1/requests", body)
		var r Request
		json.Unmarshal(rr.Body.Bytes(), &r)
		return rr.Code, r
	}
	code, req := post(`{"space":"acme/prod","label":"ci","ttl":"30m","reason":"deploy"}`)
	if code != 200 || req.Status != "pending" || req.Space != "acme/prod" || req.Label != "ci" || req.TTL != "30m0s" {
		t.Fatalf("%d %+v", code, req)
	}
	if code2, again := post(`{"space":"acme/prod","label":"ci","ttl":"30m","reason":"deploy"}`); code2 != 200 || again.ID != req.ID {
		t.Fatal("identical request duplicated")
	}
	for _, bad := range []string{
		`{"space":"acme/staging","label":"ci","reason":"x"}`,           // denied space
		`{"space":"legacy","label":"ci","reason":"x"}`,                 // open space
		`{"space":"nope/none","label":"ci","reason":"x"}`,              // unknown
		`{"space":"acme/prod","reason":"x"}`,                           // no label
		`{"space":"acme/prod","label":"ci"}`,                           // no reason
		`{"space":"acme/prod","label":"ci","ttl":"99h","reason":"x"}`,  // ttl
		`{"space":"acme/prod","label":"ci","ttl":"junk","reason":"x"}`, // ttl
		`{"space":"acme/prod","label":"ci","reason":"` + canaries[0] + `"}`,
	} {
		if c, _ := post(bad); c != 400 {
			t.Errorf("accepted: %s", bad)
		}
	}
	// the request is pending: no grant yet
	if rr := agentDo(k, "POST", "/v1/run/session", sessionBody("ci", "acme/prod")); rr.Code != 400 {
		t.Fatal("pending request gave access")
	}
	if got := k.ListRequests("pending"); len(got) != 1 || got[0].Space != "acme/prod" {
		t.Fatalf("%+v", got)
	}
	if _, err := k.Decide(req.ID, true, "ok"); err != nil {
		t.Fatal(err)
	}
	l := k.ListGrants()
	if len(l) != 1 || l[0].Label != "ci" || l[0].Via != "request" || l[0].Expires.Sub(l[0].Created) != 30*time.Minute {
		t.Fatalf("grants: %+v", l)
	}
	if out := openSession(t, k, sessionBody("ci", "acme/prod")); len(out.Secrets) != 1 {
		t.Fatalf("%+v", out)
	}
	// refusal issues nothing
	_, req2 := post(`{"space":"acme/prod","label":"other","reason":"again"}`)
	if _, err := k.Decide(req2.ID, false, "no"); err != nil {
		t.Fatal(err)
	}
	if len(k.ListGrants()) != 1 {
		t.Fatal("denied request issued a grant")
	}
	// approval after the space turned open or denied cannot issue a grant
	_, req3 := post(`{"space":"acme/prod","label":"third","reason":"later"}`)
	setPolicy(t, k, "acme/prod", "deny")
	if _, err := k.Decide(req3.ID, true, ""); err == nil {
		t.Fatal("grant issued on a denied space")
	}
	log := logBuf.String()
	for _, want := range []string{`"result":"request"`, `"result":"request-approved"`, `"result":"request-denied"`} {
		if !strings.Contains(log, want) {
			t.Errorf("audit lacks %s", want)
		}
	}
	assertNoCanary(t, canaries, []byte(log))
	assertNoCanary(t, canaries, k.mustRead(t, k.reqPath()))
}

func (k *Core) mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, _ := os.ReadFile(p)
	return b
}

func TestSpaceAdminRoutesAndAgentLaneSeparation(t *testing.T) {
	k, _ := policyCore(t)
	do := func(method, path, body string) (int, string) {
		rr := httptest.NewRecorder()
		k.Handler().ServeHTTP(rr, httptest.NewRequest(method, path, strings.NewReader(body)))
		return rr.Code, rr.Body.String()
	}
	if c, b := do("PUT", "/v1/space?name=acme/prod", `{"policy":"approval","allowed_hosts":["prod.example.com"]}`); c != 200 || !strings.Contains(b, `"approval"`) {
		t.Fatalf("%d %s", c, b)
	}
	if c, b := do("PUT", "/v1/space?name=acme/prod", `{"policy":"approval","bogus":1}`); c != 400 {
		t.Fatalf("unknown field accepted: %d %s", c, b)
	}
	if c, b := do("GET", "/v1/space?name=acme/prod", ""); c != 200 || !strings.Contains(b, "prod.example.com") {
		t.Fatalf("%d %s", c, b)
	}
	if c, b := do("POST", "/v1/grants", `{"space":"acme/prod","label":"ci","ttl":"1h"}`); c != 200 || !strings.Contains(b, "grt_") {
		t.Fatalf("%d %s", c, b)
	}
	if c, b := do("POST", "/v1/grants", `{"space":"acme/prod","label":"ci","ttl":"junk"}`); c != 400 {
		t.Fatalf("%d %s", c, b)
	}
	if c, b := do("GET", "/v1/grants", ""); c != 200 || !strings.Contains(b, `"label":"ci"`) {
		t.Fatalf("%d %s", c, b)
	}
	if c, b := do("GET", "/v1/spaces", ""); c != 200 || !strings.Contains(b, `"policy":"approval"`) {
		t.Fatalf("%d %s", c, b)
	}
	if c, b := do("POST", "/v1/grants/revoke", `{"space":"acme/prod"}`); c != 200 || !strings.Contains(b, `"revoked":1`) {
		t.Fatalf("%d %s", c, b)
	}
	// none of this exists on the agent lane (private or public)
	for _, p := range []string{"/v1/space?name=acme/prod", "/v1/grants"} {
		for _, m := range []string{"GET", "PUT", "POST"} {
			for name, h := range map[string]func() *httptest.ResponseRecorder{
				"private": func() *httptest.ResponseRecorder { return publicDo(k, m, p, `{"policy":"open"}`) },
				"public": func() *httptest.ResponseRecorder {
					rr := httptest.NewRecorder()
					k.PublicAgentHandler().ServeHTTP(rr, httptest.NewRequest(m, p, strings.NewReader(`{"policy":"open"}`)))
					return rr
				},
			} {
				if rr := h(); rr.Code != 403 && rr.Code != 404 && rr.Code != 405 {
					t.Errorf("%s %s %s -> %d", name, m, p, rr.Code)
				}
			}
		}
	}
	if v, _ := k.SpaceShow("acme/prod"); v.Policy != "approval" || len(v.AllowedHosts) != 1 {
		t.Fatalf("agent lane changed the space: %+v", v)
	}
	if model.ValidPolicy("") {
		t.Fatal("empty policy must be unset, not valid")
	}
}

func openAs(k *Core, uid int, label string, spaces ...string) (RunResp, error) {
	return k.agentSession(RunReq{Label: label, Spaces: spaces}, Peer{UID: uid, PID: 1, OK: true})
}

func TestGrantBoundToPeerUID(t *testing.T) {
	k, _ := policyCore(t)
	setPolicy(t, k, "acme/prod", "approval")
	fake := fakeOf(t, k, prodSecret)
	uid := 1001
	if _, err := k.IssueGrant("acme/prod", "ci", time.Hour, &uid); err != nil {
		t.Fatal(err)
	}
	// same label, other UID: refused at open, whatever the label
	if _, err := openAs(k, 1002, "ci", "acme/prod"); err == nil || !strings.Contains(err.Error(), "another user") {
		t.Fatalf("other uid opened the space: %v", err)
	}
	// ... and also when it asks for everything: the space is left out
	all, err := openAs(k, 1002, "ci")
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range all.Secrets {
		if n == prodSecret {
			t.Fatal("space handed to another uid")
		}
	}
	if d := evalTo(k, all.SessionID, "prod.example.com", fake); len(d.Injections) != 0 {
		t.Fatal("injected for another uid")
	}
	// a caller without credentials cannot use a bound grant
	if rr := agentDo(k, "POST", "/v1/run/session", sessionBody("ci", "acme/prod")); rr.Code != 400 {
		t.Fatalf("peerless caller used a bound grant: %d", rr.Code)
	}
	// the right UID and label: served, and the gate also checks the UID recorded on the session
	ok, err := openAs(k, 1001, "ci", "acme/prod")
	if err != nil {
		t.Fatal(err)
	}
	if d := evalTo(k, ok.SessionID, "prod.example.com", fake); !d.Allow || len(d.Injections) != 1 {
		t.Fatalf("%+v", d)
	}
	if _, err := openAs(k, 1001, "other", "acme/prod"); err == nil {
		t.Fatal("right uid, wrong label accepted")
	}
	if !strings.Contains(logBuf.String(), "bound to uid=1001") {
		t.Fatal("binding not audited")
	}
}

func TestGrantClaimedByFirstSession(t *testing.T) {
	k, _ := policyCore(t)
	setPolicy(t, k, "acme/prod", "approval")
	k.IssueGrant("acme/prod", "ci", time.Hour, nil)
	if _, err := openAs(k, 1001, "ci", "acme/prod"); err != nil {
		t.Fatal(err)
	}
	if _, err := openAs(k, 1002, "ci", "acme/prod"); err == nil {
		t.Fatal("second uid shared the grant")
	}
	if _, err := openAs(k, 1001, "ci", "acme/prod"); err != nil {
		t.Fatal("owner locked out:", err)
	}
	if l := k.ListGrants(); len(l) != 1 || l[0].UID == nil || *l[0].UID != 1001 {
		t.Fatalf("%+v", l)
	}
	if !strings.Contains(logBuf.String(), `"result":"grant-claimed"`) {
		t.Fatal("claim not audited")
	}
}

func TestSpaceRequestBindsRequesterUID(t *testing.T) {
	k, _ := policyCore(t)
	setPolicy(t, k, "acme/prod", "approval")
	req, err := k.CreateSpaceRequest("acme/prod", "ci", "10m", "deploy", "uid=1001", ptr0(1001))
	if err != nil {
		t.Fatal(err)
	}
	// the same request from another uid is a distinct request, not an attachment to the first one
	if r2, _ := k.CreateSpaceRequest("acme/prod", "ci", "10m", "deploy", "uid=1002", ptr0(1002)); r2 == nil || r2.ID == req.ID {
		t.Fatal("requests of two users merged")
	}
	if _, err := k.Decide(req.ID, true, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := openAs(k, 1002, "ci", "acme/prod"); err == nil {
		t.Fatal("grant of user 1001 used by 1002")
	}
	if _, err := openAs(k, 1001, "ci", "acme/prod"); err != nil {
		t.Fatal(err)
	}
}

func ptr0(i int) *int { return &i }

func TestSpaceRequestErrorsAreNeutral(t *testing.T) {
	k, _ := policyCore(t)
	setPolicy(t, k, "acme/staging", "deny")
	var msgs []string
	for _, sp := range []string{"nope/none", "legacy", "acme/staging"} { // unknown, open, denied
		_, err := k.CreateSpaceRequest(sp, "ci", "", "why", "", nil)
		if err == nil {
			t.Fatal(sp)
		}
		msgs = append(msgs, err.Error())
	}
	if msgs[0] != msgs[1] || msgs[1] != msgs[2] {
		t.Fatalf("distinguishable: %q", msgs)
	}
	if !strings.Contains(logBuf.String(), "space is denied by policy") {
		t.Fatal("real reason missing from the audit log")
	}
}

func TestGateMissingFailsClosed(t *testing.T) {
	k, _ := policyCore(t)
	out := openSession(t, k, sessionBody("a", "acme/prod"))
	fake := fakeOf(t, k, prodSecret)
	if d := evalTo(k, out.SessionID, "prod.example.com", fake); !d.Allow {
		t.Fatalf("%+v", d)
	}
	k.E.SetSpaceHooks(nil, nil)
	if d := evalTo(k, out.SessionID, "prod.example.com", fake); d.Allow || !strings.Contains(d.Reason, "fail-closed") {
		t.Fatalf("agent session served without a gate: %+v", d)
	}
}

func TestGrantIDsAndWallClock(t *testing.T) {
	k, _ := policyCore(t)
	setPolicy(t, k, "acme/prod", "approval")
	g, _ := k.IssueGrant("acme/prod", "ci", time.Hour, nil)
	if g.Expires != g.Expires.Round(0) {
		t.Fatal("grant carries a monotonic reading")
	}
	if id, err := newID("x_", func(string) bool { return true }); err == nil {
		t.Fatalf("collision not detected: %s", id)
	}
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		id, err := newID("x_", func(s string) bool { return seen[s] })
		if err != nil || seen[id] {
			t.Fatal(id, err)
		}
		seen[id] = true
	}
}

func TestRefsObeySpacePolicy(t *testing.T) {
	k, _ := policyCore(t)
	setPolicy(t, k, "acme/prod", "approval")
	body := `{"label":"ci","refs":["` + prodSecret + `"]}`
	if rr := agentDo(k, "POST", "/v1/run/session", body); rr.Code != 400 || !strings.Contains(rr.Body.String(), "requires approval") {
		t.Fatalf("reference into an approval space without a grant: %d %s", rr.Code, rr.Body)
	}
	if _, err := k.IssueGrant("acme/prod", "ci", time.Hour, nil); err != nil {
		t.Fatal(err)
	}
	out := openSession(t, k, body)
	if len(out.Tokens) != 1 || out.Tokens[0].Fake != fakeOf(t, k, prodSecret) {
		t.Fatalf("granted reference: %+v", out.Tokens)
	}
}
