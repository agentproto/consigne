package admin

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentproto/consigne/internal/engine"
	"github.com/agentproto/consigne/internal/model"
	"github.com/agentproto/consigne/internal/proxy"
)

func ruleFor(host string) model.Rule {
	r := rule0
	r.AllowedOrigins = []string{"https://" + host}
	return r
}

func canaryValue(t *testing.T) string {
	t.Helper()
	b := make([]byte, 8)
	rand.Read(b)
	return "QA-CANARY-" + hex.EncodeToString(b)
}

// twoSpaces: acme/prod (prod.example.com), acme/staging (staging.example.com) and a legacy secret.
func twoSpaces(t *testing.T) (k *Core, canaries []string) {
	k = newCore(t)
	k.Listen = "127.0.0.1:1"
	for _, s := range []struct{ name, host, env string }{
		{"acme/prod/api/STRIPE_KEY", "prod.example.com", "PROD_KEY"},
		{"acme/staging/STRIPE_KEY", "staging.example.com", "STAGING_KEY"},
		{"oldflat", "legacy.example.com", "OLD_KEY"},
	} {
		c := canaryValue(t)
		canaries = append(canaries, c)
		if _, err := k.AddOpts(s.name, []byte(c), ruleFor(s.host), AddOpts{Env: s.env}); err != nil {
			t.Fatal(s.name, err)
		}
	}
	return k, canaries
}

func openSession(t *testing.T, k *Core, body string) RunResp {
	t.Helper()
	rr := agentDo(k, "POST", "/v1/run/session", body)
	if rr.Code != 200 {
		t.Fatalf("%s -> %d %s", body, rr.Code, rr.Body)
	}
	var out RunResp
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func fakeOf(t *testing.T, k *Core, name string) string {
	for _, m := range k.List() {
		if m.Name == name {
			return m.Fake
		}
	}
	t.Fatal("unknown secret", name)
	return ""
}

func evalTo(k *Core, sess, host, fake string) *engine.Decision {
	return k.E.Evaluate(&engine.Req{Session: sess, Scheme: "https", Authority: host + ":443", Method: "GET", Target: "/", Header: http.Header{"Authorization": {"Bearer " + fake}}})
}

func TestMalformedNamesRefusedAtAddAndRename(t *testing.T) {
	k := newCore(t)
	for _, bad := range []string{"Acme/prod/KEY", "acme/Prod/KEY", "acme/prod/Svc/KEY", "a/b/c/d/e", "legacy/prod/KEY", "acme/prod/KE Y"} {
		if _, err := k.AddOpts(bad, []byte("0123456789abcdef"), rule0, AddOpts{}); err == nil {
			t.Errorf("add accepted %q", bad)
		}
	}
	if _, err := k.AddOpts("Acme/prod/KEY", []byte("0123456789abcdef"), rule0, AddOpts{}); err == nil || !strings.Contains(err.Error(), "invalid name") {
		t.Fatalf("unclear error: %v", err)
	}
	if _, err := k.AddOpts("acme/prod/api/STRIPE_KEY", []byte("0123456789abcdef"), rule0, AddOpts{}); err != nil {
		t.Fatal(err)
	}
	if _, err := k.AddOpts("other/prod/KEY", []byte("fedcba9876543210"), rule0, AddOpts{}); err != nil {
		t.Fatal(err)
	}
	if err := k.Rename("acme/prod/api/STRIPE_KEY", "acme/Prod/KEY"); err == nil {
		t.Fatal("rename to a malformed name accepted")
	}
	if err := k.Rename("acme/prod/api/STRIPE_KEY", "other/prod/KEY"); err == nil {
		t.Fatal("rename onto an existing name accepted")
	}
	if err := k.Rename("acme/prod/api/STRIPE_KEY", "acme/prod/api/RENAMED"); err != nil {
		t.Fatal(err)
	}
}

func TestLegacyNamesStillWork(t *testing.T) {
	k, _ := twoSpaces(t)
	sp := k.Spaces()
	got := map[string]int{}
	for _, s := range sp {
		got[s.Space] = s.Secrets
	}
	if got["legacy"] != 1 || got["acme/prod"] != 1 || got["acme/staging"] != 1 || len(got) != 3 {
		t.Fatalf("spaces: %+v", sp)
	}
	if l := k.ListSpace("legacy"); len(l) != 1 || l[0].Name != "oldflat" {
		t.Fatalf("legacy list: %+v", l)
	}
	if _, err := k.Rotate("oldflat", []byte("brand-new-value-123")); err != nil {
		t.Fatal(err)
	}
	out := openSession(t, k, `{"secrets":["oldflat"]}`)
	if len(out.Env) != 1 || out.Env[0].Name != "OLD_KEY" {
		t.Fatalf("%+v", out)
	}
	out = openSession(t, k, `{"spaces":["legacy"]}`)
	if len(out.Secrets) != 1 || out.Secrets[0] != "oldflat" {
		t.Fatalf("%+v", out)
	}
}

func TestSessionLimitedToSpace(t *testing.T) {
	k, canaries := twoSpaces(t)
	out := openSession(t, k, `{"label":"a","spaces":["acme/prod"]}`)
	if len(out.Env) != 1 || out.Env[0].Name != "PROD_KEY" || len(out.Secrets) != 1 {
		t.Fatalf("%+v", out)
	}
	prodFake, stagingFake := fakeOf(t, k, "acme/prod/api/STRIPE_KEY"), fakeOf(t, k, "acme/staging/STRIPE_KEY")
	for _, e := range out.Env {
		if e.Value == stagingFake {
			t.Fatal("fake token of another space handed out")
		}
	}
	d := evalTo(k, out.SessionID, "prod.example.com", prodFake)
	if !d.Allow || len(d.Injections) != 1 {
		t.Fatalf("own space refused: %+v", d)
	}
	// the other space's fake token is not recognized: nothing injected
	if d := evalTo(k, out.SessionID, "prod.example.com", stagingFake); len(d.Injections) != 0 {
		t.Fatal("fake token of another space recognized")
	}
	// request to the host of the other space: refused
	d = evalTo(k, out.SessionID, "staging.example.com", stagingFake)
	if d.Allow || d.Status != 403 || !strings.Contains(d.Reason, "outside this session") {
		t.Fatalf("cross-space request not refused: %+v", d)
	}
	d = evalTo(k, out.SessionID, "staging.example.com", "no-token")
	if d.Allow {
		t.Fatal("cross-space host reachable without a token")
	}
	if d := evalTo(k, out.SessionID, "legacy.example.com", ""); d.Allow {
		t.Fatal("legacy host reachable from a prod session")
	}
	// logged with the space
	log := logBuf.String()
	if !strings.Contains(log, `"result":"deny"`) || !strings.Contains(log, `"space":"acme/staging"`) || !strings.Contains(log, "outside this session") {
		t.Fatalf("refusal not logged with its space: %s", log)
	}
	// unknown or malformed space
	for _, body := range []string{`{"spaces":["nope/none"]}`, `{"spaces":["Bad"]}`} {
		if rr := agentDo(k, "POST", "/v1/run/session", body); rr.Code != 400 {
			t.Errorf("%s -> %d", body, rr.Code)
		}
	}
	assertNoCanary(t, canaries, []byte(logBuf.String()))
}

func TestAuditRecordsCarrySpace(t *testing.T) {
	k, _ := twoSpaces(t)
	out := openSession(t, k, `{"spaces":["acme/prod"]}`)
	evalTo(k, out.SessionID, "prod.example.com", fakeOf(t, k, "acme/prod/api/STRIPE_KEY"))
	if err := k.Rename("acme/staging/STRIPE_KEY", "acme/staging/RENAMED"); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, line := range strings.Split(strings.TrimSpace(logBuf.String()), "\n") {
		var e struct {
			Secret string `json:"secret"`
			Space  string `json:"space"`
		}
		if json.Unmarshal([]byte(line), &e) != nil || e.Secret == "" {
			continue
		}
		n++
		if want := model.SpacesOfList(e.Secret); e.Space != want || want == "" {
			t.Errorf("record without the right space: %s", line)
		}
	}
	if n < 4 {
		t.Fatalf("only %d records about a secret", n)
	}
	if !strings.Contains(logBuf.String(), `"space":"acme/staging"`) || !strings.Contains(logBuf.String(), `"space":"legacy"`) {
		t.Fatal("expected spaces missing")
	}
}

func TestAgentRequireScope(t *testing.T) {
	k, _ := twoSpaces(t)
	// default: no scope named = every secret
	if out := openSession(t, k, `{}`); len(out.Secrets) != 3 {
		t.Fatalf("scope option off: %+v", out)
	}
	pub := func() []string {
		rr := httptest.NewRecorder()
		k.PublicAgentHandler().ServeHTTP(rr, httptest.NewRequest("GET", "/v1/secrets"+"?"+pubQuery, nil))
		var l []struct{ Name string }
		json.Unmarshal(rr.Body.Bytes(), &l)
		var n []string
		for _, x := range l {
			n = append(n, x.Name)
		}
		return n
	}
	pubQuery = ""
	if len(pub()) != 3 {
		t.Fatal("public lane (option off) must list everything")
	}
	pubQuery = "space=acme/prod"
	if got := pub(); len(got) != 1 || got[0] != "acme/prod/api/STRIPE_KEY" {
		t.Fatalf("public lane with a space: %v", got)
	}
	k.AgentRequireScope = true
	out := openSession(t, k, `{}`)
	if len(out.Secrets) != 0 || len(out.Env) != 0 {
		t.Fatalf("scope option on: session without scope received %+v", out)
	}
	if d := evalTo(k, out.SessionID, "prod.example.com", fakeOf(t, k, "acme/prod/api/STRIPE_KEY")); len(d.Injections) != 0 {
		t.Fatal("empty session injected a secret")
	}
	pubQuery = ""
	if got := pub(); len(got) != 0 {
		t.Fatalf("public lane lists names without a space: %v", got)
	}
	pubQuery = "space=acme/staging&space=legacy"
	if got := pub(); len(got) != 2 {
		t.Fatalf("public lane with two spaces: %v", got)
	}
	if out := openSession(t, k, `{"spaces":["acme/staging"]}`); len(out.Secrets) != 1 {
		t.Fatalf("named space refused: %+v", out)
	}
	if out := openSession(t, k, `{"secrets":["oldflat"]}`); len(out.Secrets) != 1 {
		t.Fatalf("named secret refused: %+v", out)
	}
}

var pubQuery string

func assertNoCanary(t *testing.T, canaries []string, data []byte) {
	t.Helper()
	for _, c := range canaries {
		for _, f := range []string{c, hex.EncodeToString([]byte(c)), base64.StdEncoding.EncodeToString([]byte(c)), base64.RawURLEncoding.EncodeToString([]byte(c))} {
			if strings.Contains(string(data), f) {
				t.Fatalf("canary value found in output: %.24s…", f)
			}
		}
	}
}

func TestConsoleSpacesAndCanary(t *testing.T) {
	k, canaries := twoSpaces(t)
	out := openSession(t, k, `{"spaces":["acme/prod"]}`)
	evalTo(k, out.SessionID, "prod.example.com", fakeOf(t, k, "acme/prod/api/STRIPE_KEY"))
	evalTo(k, out.SessionID, "staging.example.com", "x")
	sock := filepath.Join(t.TempDir(), "console.sock")
	ln, err := k.ServeConsoleSocket(sock, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var all []byte
	get := func(p string) []byte {
		code, _, body := consoleHTTP(t, sock, http.MethodGet, p)
		if code != 200 {
			t.Fatalf("%s -> %d %s", p, code, body)
		}
		all = append(all, body...)
		return body
	}
	var spaces []SpaceInfo
	json.Unmarshal(get("/v1/console/spaces"), &spaces)
	if len(spaces) != 3 {
		t.Fatalf("spaces: %+v", spaces)
	}
	var secrets []consoleSecret
	json.Unmarshal(get("/v1/console/secrets?space=acme/prod"), &secrets)
	if len(secrets) != 1 || secrets[0].Name != "acme/prod/api/STRIPE_KEY" || secrets[0].Space != "acme/prod" {
		t.Fatalf("secrets filter: %+v", secrets)
	}
	var lg consoleLogResponse
	json.Unmarshal(get("/v1/console/log?space=acme/staging&n=200"), &lg)
	if len(lg.Lines) == 0 {
		t.Fatal("no log line for the space")
	}
	for _, l := range lg.Lines {
		if !strings.Contains(string(l), `"space":"acme/staging"`) {
			t.Fatalf("line from another space: %s", l)
		}
	}
	json.Unmarshal(get("/v1/console/log?space=acme/prod&n=200"), &lg)
	for _, l := range lg.Lines {
		if strings.Contains(string(l), "acme/staging") {
			t.Fatalf("staging line in the prod view: %s", l)
		}
	}
	if code, _, _ := consoleHTTP(t, sock, http.MethodGet, "/v1/console/log?space=Bad"); code != 400 {
		t.Fatalf("bad space accepted: %d", code)
	}
	get("/v1/console/log?n=200")
	get("/v1/console/status")
	disk, _ := os.ReadFile(k.AuditPath())
	all = append(all, disk...)
	all = append(all, logBuf.Bytes()...)
	all = append(all, mustJSON(out)...)
	assertNoCanary(t, canaries, all)
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

func TestSharedHostAndUnion(t *testing.T) {
	k := newCore(t)
	k.Listen = "127.0.0.1:1"
	va, vb := canaryValue(t), canaryValue(t)
	k.AddOpts("acme/prod/KEY", []byte(va), ruleFor("shared.example.com"), AddOpts{Env: "A_KEY"})
	k.AddOpts("acme/staging/KEY", []byte(vb), ruleFor("shared.example.com"), AddOpts{Env: "B_KEY"})
	k.AddOpts("flat", []byte("0123456789abcdef"), ruleFor("flat.example.com"), AddOpts{Env: "F_KEY"})
	out := openSession(t, k, `{"spaces":["acme/prod"]}`)
	d := evalTo(k, out.SessionID, "shared.example.com", fakeOf(t, k, "acme/prod/KEY"))
	if !d.Allow || len(d.Injections) != 1 || d.Injections[0].Secret.Name != "acme/prod/KEY" {
		t.Fatalf("shared host: %+v", d)
	}
	if d := evalTo(k, out.SessionID, "shared.example.com", fakeOf(t, k, "acme/staging/KEY")); len(d.Injections) != 0 {
		t.Fatal("other space injected on a shared host")
	}
	u := openSession(t, k, `{"spaces":["acme/prod"],"secrets":["flat"]}`)
	if len(u.Secrets) != 2 {
		t.Fatalf("union: %+v", u)
	}
	rr := agentDo(k, "POST", "/v1/run/session", `{"spaces":["acme/prod"]}`)
	assertNoCanary(t, []string{va, vb}, append(rr.Body.Bytes(), logBuf.Bytes()...))
}

func TestWildcardOriginInOtherSpace(t *testing.T) {
	k := newCore(t)
	k.Listen = "127.0.0.1:1"
	k.AddOpts("acme/prod/KEY", []byte(canaryValue(t)), ruleFor("prod.example.com"), AddOpts{Env: "A_KEY"})
	k.AddOpts("acme/staging/KEY", []byte(canaryValue(t)), ruleFor("*.stg.example.org"), AddOpts{Env: "B_KEY"})
	out := openSession(t, k, `{"spaces":["acme/prod"]}`)
	d := evalTo(k, out.SessionID, "api.stg.example.org", "x")
	if d.Allow || d.Status != 403 || strings.Contains(d.Reason, "staging") {
		t.Fatalf("wildcard host of another space: %+v", d)
	}
}

func TestProxyRefusalBodyIsNeutralAndConnectRefused(t *testing.T) {
	k, canaries := twoSpaces(t)
	out := openSession(t, k, `{"spaces":["acme/prod"]}`)
	h := &proxy.Handler{E: k.E}
	var all []byte
	// CONNECT to the host of another space
	rr := httptest.NewRecorder()
	req := httptest.NewRequest("CONNECT", "http://staging.example.com:443", nil)
	req.Host = "staging.example.com:443"
	req.Header.Set("X-Broker-Session", out.SessionID)
	h.ServeHTTP(rr, req)
	if rr.Code != 403 {
		t.Fatalf("CONNECT: %d %s", rr.Code, rr.Body)
	}
	all = append(all, rr.Body.Bytes()...)
	// plain request through the proxy, with the other space's fake token
	rr = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/relay/acme~staging~stripe_key/", nil)
	req.Header.Set("X-Broker-Session", out.SessionID)
	req.Header.Set("Authorization", "Bearer "+fakeOf(t, k, "acme/staging/STRIPE_KEY"))
	h.ServeHTTP(rr, req)
	all = append(all, rr.Body.Bytes()...)
	if rr.Code != 403 {
		t.Fatalf("GET: %d %s", rr.Code, rr.Body)
	}
	for _, b := range []string{string(all)} {
		if strings.Contains(b, "staging") || strings.Contains(b, "acme") {
			t.Fatalf("refusal body names another space: %s", b)
		}
	}
	assertNoCanary(t, canaries, all)
	// the audit keeps both sides
	if !strings.Contains(logBuf.String(), `"session_space":"acme/prod"`) || !strings.Contains(logBuf.String(), `"space":"acme/staging"`) {
		t.Fatalf("audit: %s", logBuf.String())
	}
}

func TestNameTricksRefusedAtAddAndRename(t *testing.T) {
	k := newCore(t)
	if _, err := k.AddOpts("acme/prod/KEY", []byte("0123456789abcdef"), rule0, AddOpts{}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"Acme/prod/x", "acme/prod/../x", "legacy/prod/x", "acme/prod/é", "acme/prod/api/../x", "acme/prod/a/b/c", "acme/pr\u043ed/KEY", "acme/prod/x\x00", "acme/prod/"} {
		if _, err := k.AddOpts(bad, []byte("0123456789abcdef"), rule0, AddOpts{}); err == nil {
			t.Errorf("add accepted %q", bad)
		}
		if err := k.Rename("acme/prod/KEY", bad); err == nil {
			t.Errorf("rename accepted %q", bad)
		}
	}
	if len(k.List()) != 1 || k.List()[0].Name != "acme/prod/KEY" {
		t.Fatalf("state changed: %+v", k.List())
	}
}

func TestAgentSessionRefs(t *testing.T) {
	k, canaries := twoSpaces(t)
	ak := "AKIA0123456789ABCDEF"
	sk := canaryValue(t)
	r := ruleFor("prod.example.com")
	if _, err := k.AddOpts("acme/prod/aws/AWS", []byte(ak+":"+sk), r, AddOpts{Profile: "aws"}); err != nil {
		t.Fatal(err)
	}
	canaries = append(canaries, ak, sk)
	prodFake := fakeOf(t, k, "acme/prod/api/STRIPE_KEY")
	out := openSession(t, k, `{"refs":["acme/prod/api/STRIPE_KEY","acme/prod/aws/AWS.secret_access_key"]}`)
	if len(out.Tokens) != 2 || out.Tokens[0].Fake != prodFake || out.Tokens[1].Fake == "" || out.Tokens[1].Fake == prodFake {
		t.Fatalf("tokens: %+v", out.Tokens)
	}
	if len(out.Secrets) != 2 {
		t.Fatalf("scope: %+v", out.Secrets)
	}
	// out of the requested spaces, unknown, malformed, composite without part: refused with the name, neutral wording
	for _, body := range []string{
		`{"spaces":["acme/prod"],"refs":["acme/staging/STRIPE_KEY"]}`,
		`{"refs":["acme/prod/api/NOPE"]}`,
		`{"refs":["acme/prod/aws/AWS.nope"]}`,
		`{"refs":["acme/prod/aws/AWS"]}`,
		`{"refs":["bad name"]}`,
		`{"refs":[""]}`,
	} {
		rr := agentDo(k, "POST", "/v1/run/session", body)
		if rr.Code != 400 {
			t.Fatalf("%s accepted: %d", body, rr.Code)
		}
	}
	rr := agentDo(k, "POST", "/v1/run/session", `{"spaces":["acme/prod"],"refs":["acme/staging/STRIPE_KEY"]}`)
	if !strings.Contains(rr.Body.String(), "reference #1") || strings.Contains(rr.Body.String(), "acme/staging") {
		t.Fatalf("refusal should give the position, not the text: %s", rr.Body)
	}
	// an out-of-scope composite is as neutral as a missing name
	a := agentDo(k, "POST", "/v1/run/session", `{"spaces":["acme/staging"],"refs":["acme/prod/aws/AWS"]}`).Body.String()
	b := agentDo(k, "POST", "/v1/run/session", `{"spaces":["acme/staging"],"refs":["acme/prod/aws/MISSING"]}`).Body.String()
	if a != b {
		t.Fatalf("out-of-scope composite distinguishable: %s / %s", a, b)
	}
	all := rr.Body.String() + logBuf.String()
	for _, c := range canaries {
		if strings.Contains(all, c) {
			t.Fatal("value in a response or in the log")
		}
	}
}

// agentDoUID: a request on the agent handler as the peer with this UID.
func agentDoUID(k *Core, uid int, method, path, body string) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req = req.WithContext(context.WithValue(req.Context(), peerKey{}, Peer{UID: uid, PID: 1, OK: true}))
	k.AgentHandler().ServeHTTP(rr, req)
	return rr
}

func spaceNamesAs(k *Core, uid int, space string) *httptest.ResponseRecorder {
	return agentDoUID(k, uid, "GET", "/v1/space-names?space="+url.QueryEscape(space), "")
}

func listedAs(t *testing.T, k *Core, uid int) map[string]AgentSpace {
	t.Helper()
	rr := agentDoUID(k, uid, "GET", "/v1/spaces", "")
	if rr.Code != 200 {
		t.Fatalf("spaces: %d %s", rr.Code, rr.Body)
	}
	var l []AgentSpace
	if err := json.Unmarshal(rr.Body.Bytes(), &l); err != nil {
		t.Fatal(err)
	}
	m := map[string]AgentSpace{}
	for _, s := range l {
		m[s.Space] = s
	}
	return m
}

func TestAgentSpacesAndNamesFollowPolicyAndGrants(t *testing.T) {
	k, canaries := policyCore(t)
	setPolicy(t, k, "acme/prod", "approval")
	setPolicy(t, k, "acme/staging", "deny")
	const me, other = 501, 502

	// deny: not listed; names answer exactly like an unknown space
	l := listedAs(t, k, me)
	if _, ok := l["acme/staging"]; ok {
		t.Error("deny space listed")
	}
	if l["legacy"].Access != "open" || l["legacy"].Names == nil {
		t.Errorf("legacy: %+v", l["legacy"])
	}
	// approval without grant: listed as request_required, no name count, names refused
	if l["acme/prod"].Access != "request_required" || l["acme/prod"].Names != nil || l["acme/prod"].Policy != "approval" {
		t.Errorf("acme/prod: %+v", l["acme/prod"])
	}
	unknown := spaceNamesAs(k, me, "nope/none")
	for _, sp := range []string{"acme/staging", "acme/prod"} {
		rr := spaceNamesAs(k, me, sp)
		if rr.Code != unknown.Code || rr.Body.String() != unknown.Body.String() || rr.Code != 404 {
			t.Errorf("%s: %d %s differs from unknown: %d %s", sp, rr.Code, rr.Body, unknown.Code, unknown.Body)
		}
	}
	// approval with a grant bound to my UID: names readable, by me only
	uid := me
	if _, err := k.IssueGrant("acme/prod", "mcp", time.Hour, &uid); err != nil {
		t.Fatal(err)
	}
	rr := spaceNamesAs(k, me, "acme/prod")
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "acme/prod/api/STRIPE_KEY") {
		t.Fatalf("granted: %d %s", rr.Code, rr.Body)
	}
	if l = listedAs(t, k, me); l["acme/prod"].Access != "granted" || l["acme/prod"].Names == nil || *l["acme/prod"].Names != 1 {
		t.Errorf("granted listing: %+v", l["acme/prod"])
	}
	if rr := spaceNamesAs(k, other, "acme/prod"); rr.Code != 404 || rr.Body.String() != unknown.Body.String() {
		t.Errorf("other uid: %d %s", rr.Code, rr.Body)
	}
	if l = listedAs(t, k, other); l["acme/prod"].Access != "request_required" {
		t.Errorf("other uid listing: %+v", l["acme/prod"])
	}
	// an open space and its names
	if rr := spaceNamesAs(k, me, "legacy"); rr.Code != 200 || !strings.Contains(rr.Body.String(), "oldflat") {
		t.Errorf("open: %d %s", rr.Code, rr.Body)
	}
	// no peer credentials: no grant can match
	if rr := agentDo(k, "GET", "/v1/space-names?space=acme%2Fprod", ""); rr.Code != 404 {
		t.Errorf("no peer: %d", rr.Code)
	}
	// --agent-require-scope: only granted spaces are listed or readable
	k.AgentRequireScope = true
	l = listedAs(t, k, me)
	if len(l) != 1 || l["acme/prod"].Access != "granted" {
		t.Errorf("require-scope listing: %+v", l)
	}
	if rr := spaceNamesAs(k, me, "legacy"); rr.Code != 404 {
		t.Errorf("require-scope open space: %d", rr.Code)
	}
	if rr := spaceNamesAs(k, me, "acme/prod"); rr.Code != 200 {
		t.Errorf("require-scope granted space: %d", rr.Code)
	}
	for _, c := range canaries {
		for _, body := range []string{listedBody(k, me), spaceNamesAs(k, me, "acme/prod").Body.String()} {
			if strings.Contains(body, c) {
				t.Fatal("canary in a space route")
			}
		}
	}
}

func listedBody(k *Core, uid int) string {
	return agentDoUID(k, uid, "GET", "/v1/spaces", "").Body.String()
}

func TestPublicLaneHasNoSpaceRoutes(t *testing.T) {
	k, _ := policyCore(t)
	for _, p := range []string{"/v1/spaces", "/v1/space-names?space=legacy"} {
		pub := httptest.NewRecorder()
		k.PublicAgentHandler().ServeHTTP(pub, httptest.NewRequest("GET", p, nil))
		if pub.Code == 200 {
			t.Fatalf("public lane served %s", p)
		}
	}
}

func TestSpaceRequestCapDedupeAndCooldown(t *testing.T) {
	k, _ := policyCore(t)
	for i := 1; i <= 6; i++ {
		name := fmt.Sprintf("p%d/prod/KEY", i)
		if _, err := k.AddOpts(name, []byte(canaryValue(t)), ruleFor("x.example.com"), AddOpts{Env: fmt.Sprintf("K%d", i)}); err != nil {
			t.Fatal(err)
		}
		setPolicy(t, k, fmt.Sprintf("p%d/prod", i), "approval")
	}
	setPolicy(t, k, "acme/prod", "approval")
	ask := func(uid int, space, label, reason string) (*httptest.ResponseRecorder, Request) {
		rr := agentDoUID(k, uid, "POST", "/v1/requests", fmt.Sprintf(`{"space":%q,"label":%q,"ttl":"30m","reason":%q}`, space, label, reason))
		var r Request
		json.Unmarshal(rr.Body.Bytes(), &r)
		return rr, r
	}
	// distinct labels do not multiply requests: one pending request, same id, reason refreshed, dedupe flagged
	_, first := ask(501, "acme/prod", "l0", "first reason")
	if first.ID == "" || first.Deduped {
		t.Fatalf("first: %+v", first)
	}
	for i := 1; i <= 6; i++ {
		rr, r := ask(501, "acme/prod", fmt.Sprintf("label-%d", i), fmt.Sprintf("reason %d", i))
		if rr.Code != 200 || r.ID != first.ID || !r.Deduped {
			t.Fatalf("label %d: %d %s", i, rr.Code, rr.Body)
		}
	}
	if got, _ := k.GetRequest(first.ID); got.Reason != "reason 6" || got.Label != "label-6" || got.Deduped {
		t.Errorf("stored request: %+v", got)
	}
	if n := k.PendingCount(); n != 1 {
		t.Errorf("pending %d, want 1", n)
	}
	// per-UID cap on the private lane: 5 spaces fit (acme/prod + 4), the 6th is refused
	for i := 1; i <= 4; i++ {
		if rr, _ := ask(501, fmt.Sprintf("p%d/prod", i), "x", "r"); rr.Code != 200 {
			t.Fatalf("p%d: %d %s", i, rr.Code, rr.Body)
		}
	}
	if rr, _ := ask(501, "p5/prod", "x", "r"); rr.Code != 400 || !strings.Contains(rr.Body.String(), "at most") {
		t.Errorf("6th request: %d %s", rr.Code, rr.Body)
	}
	// another user is not affected
	if rr, _ := ask(502, "p5/prod", "x", "r"); rr.Code != 200 {
		t.Errorf("other uid: %d %s", rr.Code, rr.Body)
	}
	// cooldown after a denial, per UID and space
	if _, err := k.Decide(first.ID, false, "no"); err != nil {
		t.Fatal(err)
	}
	if rr, _ := ask(501, "acme/prod", "x", "again"); rr.Code != 400 || !strings.Contains(rr.Body.String(), "denied recently") {
		t.Errorf("re-ask after deny: %d %s", rr.Code, rr.Body)
	}
	if rr, _ := ask(502, "acme/prod", "x", "other user"); rr.Code != 200 {
		t.Errorf("other uid after someone else's deny: %d %s", rr.Code, rr.Body)
	}
	old := denyCooldown
	denyCooldown = 0
	defer func() { denyCooldown = old }()
	if rr, _ := ask(501, "acme/prod", "x", "after cooldown"); rr.Code != 200 {
		t.Errorf("after cooldown: %d %s", rr.Code, rr.Body)
	}
}
