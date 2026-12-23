package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/agentproto/consigne/internal/engine"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func agentDo(k *Core, method, path, body string) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	k.AgentHandler().ServeHTTP(rr, req)
	return rr
}

func TestAgentRouteRefusesAdministration(t *testing.T) {
	k := newCore(t)
	if _, err := k.AddOpts("keep", []byte("0123456789abcdef"), rule0, AddOpts{}); err != nil {
		t.Fatal(err)
	}
	before := len(k.List())
	cases := []struct {
		m, p string
		code int
	}{
		{"POST", "/v1/secrets/new", 403}, {"PUT", "/v1/secrets/keep/rule", 403}, {"POST", "/v1/secrets/keep/rename?to=x", 403},
		{"POST", "/v1/secrets/keep/rotate", 403}, {"DELETE", "/v1/secrets/keep", 403}, {"POST", "/v1/import/x", 403},
		{"POST", "/v1/requests/req_0123456789/approve", 403}, {"POST", "/v1/requests/req_0123456789/deny", 403},
		{"POST", "/v1/unlock", 403}, {"POST", "/v1/lock", 403}, {"GET", "/v1/seal-key", 403}, {"POST", "/v1/sessions", 403},
		{"GET", "/v1/ca.pem", 403}, {"GET", "/v1/profiles", 404}, {"POST", "/v1/profile", 404}, {"GET", "/nimporte", 404},
	}
	for _, c := range cases {
		rr := agentDo(k, c.m, c.p, `{"x":1}`)
		if rr.Code != c.code {
			t.Errorf("%s %s: %d, expected %d", c.m, c.p, rr.Code, c.code)
		}
	}
	if len(k.List()) != before || !k.Unlocked() {
		t.Fatal("state modified through the agent path")
	}
	log := logBuf.String()
	if !strings.Contains(log, `"via":"agent"`) || !strings.Contains(log, "agent-denied") || !strings.Contains(log, "DELETE /v1/secrets/keep -") {
		t.Fatalf("refusals not logged: %s", log)
	}
	if strings.Contains(log, "0123456789abcdef") {
		t.Fatal("value in the log")
	}
}

func TestAgentDenialLogCapped(t *testing.T) {
	k := newCore(t)
	for i := 0; i < 100; i++ {
		agentDo(k, "POST", "/v1/secrets/x", "")
	}
	if n := strings.Count(logBuf.String(), "agent-denied"); n > 31 {
		t.Fatalf("log not capped: %d", n)
	}
}

func TestAgentSessionScopedAndClosed(t *testing.T) {
	k := newCore(t)
	k.Listen = "127.0.0.1:1"
	if _, err := k.AddOpts("svc/a/test", []byte("0123456789abcdef"), rule0, AddOpts{Env: "SVC_A"}); err != nil {
		t.Fatal(err)
	}
	if _, err := k.AddOpts("svc/b/test", []byte("fedcba9876543210"), rule0, AddOpts{Env: "SVC_B"}); err != nil {
		t.Fatal(err)
	}
	rr := agentDo(k, "POST", "/v1/run/session", `{"label":"t","secrets":["svc/a/test"]}`)
	if rr.Code != 200 {
		t.Fatalf("%d %s", rr.Code, rr.Body)
	}
	var out RunResp
	json.Unmarshal(rr.Body.Bytes(), &out)
	if len(out.Env) != 1 || out.Env[0].Name != "SVC_A" || !strings.HasPrefix(out.SessionID, "sess_") || out.Listen != "127.0.0.1:1" || out.CAPEM == "" {
		t.Fatalf("%+v", out)
	}
	if strings.Contains(rr.Body.String(), "0123456789abcdef") {
		t.Fatal("value in the response")
	}
	s := k.E.SessionCount()
	if s != 1 {
		t.Fatal("session not created")
	}
	if rr := agentDo(k, "POST", "/v1/run/session", `{"secrets":["nope"]}`); rr.Code != 400 {
		t.Fatalf("unknown secret: %d", rr.Code)
	}
	if rr := agentDo(k, "POST", "/v1/run/session", `{"open":true}`); rr.Code != 400 {
		t.Fatalf("unknown field accepted: %d", rr.Code)
	}
	if rr := agentDo(k, "POST", "/v1/run/session", `{"ttl":"48h"}`); rr.Code != 400 {
		t.Fatalf("ttl too long: %d", rr.Code)
	}
	if rr := agentDo(k, "POST", "/v1/run/session", `{"allow_hosts":["*"]}`); rr.Code != 400 {
		t.Fatalf("lone wildcard accepted: %d", rr.Code)
	}
	// an administration session is not revoked through the agent path
	adm := k.E.NewSession("adm", 3600e9)
	if rr := agentDo(k, "DELETE", "/v1/run/session/"+adm.ID, ""); rr.Code != 404 || !k.E.SessionOK(adm.ID) {
		t.Fatal("administration session revoked through the agent path")
	}
	if rr := agentDo(k, "DELETE", "/v1/run/session/"+out.SessionID, ""); rr.Code != 200 || k.E.SessionOK(out.SessionID) {
		t.Fatal("agent session not revoked")
	}
	log := logBuf.String()
	if !strings.Contains(log, `"via":"agent"`) || !strings.Contains(log, `"result":"session"`) || !strings.Contains(log, "agent-call") {
		t.Fatalf("log: %s", log)
	}
}

func TestAgentExecAndFill(t *testing.T) {
	echo := lookEcho(t)
	k := newCore(t)
	r := rule0
	r.ExecArgv = true
	r.ExecAllow = []string{echo + ":hi {SECRET}"}
	val := "secret-value-agent"
	if _, err := k.AddOpts("acct/pwd", []byte(val), r, AddOpts{}); err != nil {
		t.Fatal(err)
	}
	if _, err := k.AddOpts("acct/closed", []byte("other-value-1234"), rule0, AddOpts{}); err != nil {
		t.Fatal(err)
	}
	post := func(p string, v any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(v)
		return agentDo(k, "POST", p, string(b))
	}
	// accepted, output filtered, log with the agent path
	rr := post("/v1/exec", ExecReq{Secrets: []string{"acct/pwd"}, Argv: []string{echo, "hi", "{acct/pwd}"}})
	if rr.Code != 200 || strings.Contains(rr.Body.String(), "secret-value") || !strings.Contains(rr.Body.String(), "hi ***") {
		t.Fatalf("%d %s", rr.Code, rr.Body)
	}
	// refusals: outside the allowlist, secret without allowlist, unknown field
	if rr := post("/v1/exec", ExecReq{Secrets: []string{"acct/pwd"}, Argv: []string{echo, "other", "{acct/pwd}"}}); rr.Code != 400 {
		t.Fatalf("prefix: %d", rr.Code)
	}
	if rr := post("/v1/exec", ExecReq{Secrets: []string{"acct/closed"}, Argv: []string{echo, "hi", "{acct/closed}"}}); rr.Code != 400 {
		t.Fatalf("without allowlist: %d", rr.Code)
	}
	if rr := agentDo(k, "POST", "/v1/exec", `{"secrets":["acct/pwd"],"argv":["x"],"via":""}`); rr.Code != 400 {
		t.Fatalf("unknown field: %d", rr.Code)
	}
	// fill: refused for lack of an allowed host
	if rr := post("/v1/fill", FillReq{Secret: "acct/pwd", CDP: "http://127.0.0.1:1", Selector: "input"}); rr.Code != 400 || strings.Contains(rr.Body.String(), "secret-value") {
		t.Fatalf("fill : %d %s", rr.Code, rr.Body)
	}
	// no value read or rule extension through this path
	for _, p := range []string{"/v1/secrets/acct/pwd", "/v1/secrets/acct%2Fpwd/rule", "/v1/secrets/acct%2Fpwd/rotate"} {
		for _, m := range []string{"GET", "PUT", "POST", "DELETE"} {
			if rr := agentDo(k, m, p, `{}`); rr.Code == 200 && m != "GET" {
				t.Errorf("%s %s accepted", m, p)
			}
		}
	}
	if got := k.ListPrefix("acct/pwd")[0].Rule; len(got.ExecAllow) != 1 || len(got.Methods) != 1 {
		t.Fatalf("rule modified: %+v", got)
	}
	log := logBuf.String()
	for _, w := range []string{`"via":"agent"`, `"result":"exec"`, `"result":"exec-denied"`, `"result":"fill-denied"`, "agent-call"} {
		if !strings.Contains(log, w) {
			t.Errorf("log without %s", w)
		}
	}
	if strings.Contains(log, "secret-value") || strings.Contains(log, "other-value") {
		t.Fatal("value in the log")
	}
}

func TestAgentSockPublicMode(t *testing.T) {
	k := newCore(t)
	k.AgentSockDir = k.Dir + ".pub"
	defer os.RemoveAll(k.AgentSockDir)
	l, err := k.ServePublicAgentSocket()
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	st, _ := os.Stat(k.AgentSockDir)
	ss, _ := os.Stat(k.PublicSockPath())
	if st.Mode().Perm() != 0o711 || ss.Mode().Perm() != 0o666 {
		t.Fatalf("droits %v %v", st.Mode().Perm(), ss.Mode().Perm())
	}
	if ents, _ := os.ReadDir(k.AgentSockDir); len(ents) != 1 {
		t.Fatal("the public directory must contain only agent.sock")
	}
	if _, err := os.Lstat(k.Dir + "/agent.sock"); err == nil {
		t.Fatal("private socket created without ServeAgentSocket")
	}
	// a real call through the socket: the peer is identified (UID) and the public route answers
	cl := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", k.PublicSockPath())
	}}}
	resp, err := cl.Get("http://x/v1/status")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("status public : %v %v", err, resp)
	}
	resp.Body.Close()
	resp, _ = cl.Post("http://x/v1/run/session", "application/json", strings.NewReader(`{}`))
	resp.Body.Close()
	if !strings.Contains(logBuf.String(), fmt.Sprintf("uid=%d", os.Getuid())) {
		t.Fatalf("peer not logged: %s", logBuf.String())
	}
}

func TestPublicDirSafety(t *testing.T) {
	base := t.TempDir()
	state := filepath.Join(base, "state")
	os.Mkdir(state, 0o700)
	// symbolic link refused
	target := filepath.Join(base, "target")
	os.Mkdir(target, 0o700)
	link := filepath.Join(base, "link")
	os.Symlink(target, link)
	if err := prepareSockDir(link, state); err == nil {
		t.Fatal("symbolic link accepted")
	}
	if st, _ := os.Stat(target); st.Mode().Perm() != 0o700 {
		t.Fatal("the link target was modified")
	}
	// parent writable by everyone (without sticky) refused
	open := filepath.Join(base, "open")
	os.Mkdir(open, 0o700)
	os.Chmod(open, 0o777)
	if err := prepareSockDir(filepath.Join(open, "pub"), state); err == nil {
		t.Fatal("writable parent accepted")
	}
	// grandparent writable by everyone: refused too (the directory could be renamed)
	gp := filepath.Join(base, "gp")
	os.MkdirAll(filepath.Join(gp, "sous"), 0o700)
	os.Chmod(gp, 0o777)
	if err := prepareSockDir(filepath.Join(gp, "sous", "pub"), state); err == nil {
		t.Fatal("writable ancestor accepted")
	}
	// state directory refused, relative refused, foreign content refused
	if err := prepareSockDir(state, state); err == nil {
		t.Fatal("state directory accepted")
	}
	if err := prepareSockDir("pub", state); err == nil {
		t.Fatal("relative path accepted")
	}
	pub := filepath.Join(base, "pub")
	if err := prepareSockDir(pub, state); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(pub); st.Mode().Perm() != 0o711 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	os.WriteFile(filepath.Join(pub, "intrus"), nil, 0o600)
	if err := prepareSockDir(pub, state); err == nil {
		t.Fatal("foreign file accepted")
	}
}

// Strict allowlist: the public path serves neither log, nor requests, nor rules; only the planned routes answer.
func TestPublicHandlerWhitelist(t *testing.T) {
	k := newCore(t)
	k.AddOpts("keep", []byte("0123456789abcdef"), rule0, AddOpts{Env: "KEEP"})
	do := func(m, p, body string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		k.PublicAgentHandler().ServeHTTP(rr, httptest.NewRequest(m, p, strings.NewReader(body)))
		return rr
	}
	for _, c := range []struct{ m, p string }{{"GET", "/v1/log"}, {"GET", "/v1/log?n=100"}, {"GET", "/v1/requests/x"}, {"POST", "/v1/requests"}, {"GET", "/v1/requests"}, {"GET", "/v1/sessions"}, {"GET", "/v1/ca.pem"}, {"GET", "/"}, {"GET", "/v1/secrets/keep"}} {
		if rr := do(c.m, c.p, `{}`); rr.Code != 403 && rr.Code != 404 {
			t.Errorf("%s %s : %d", c.m, c.p, rr.Code)
		}
	}
	rr := do("GET", "/v1/secrets", "")
	if rr.Code != 200 || strings.Contains(rr.Body.String(), "origins") || strings.Contains(rr.Body.String(), "path_prefixes") || !strings.Contains(rr.Body.String(), "KEEP") {
		t.Fatalf("public list: %d %s", rr.Code, rr.Body)
	}
	if rr := do("GET", "/v1/status", ""); rr.Code != 200 || strings.Contains(rr.Body.String(), "audit_chain") {
		t.Fatalf("public status: %s", rr.Body)
	}
}

// Session identifiers are never written in clear in the log.
func TestSessionIDNeverInJournal(t *testing.T) {
	k := newCore(t)
	k.AddOpts("svc/a", []byte("0123456789abcdef"), rule0, AddOpts{})
	rr := agentDo(k, "POST", "/v1/run/session", `{}`)
	var out RunResp
	json.Unmarshal(rr.Body.Bytes(), &out)
	if out.SessionID == "" {
		t.Fatal(rr.Body)
	}
	agentDo(k, "DELETE", "/v1/run/session/"+out.SessionID, "")
	if strings.Contains(logBuf.String(), out.SessionID) || strings.Contains(logBuf.String(), "sess_") {
		t.Fatalf("session identifier in clear: %s", logBuf.String())
	}
	if !strings.Contains(logBuf.String(), `"session":"h:`) {
		t.Fatal("session fingerprint missing")
	}
}

func TestAgentSessionCaps(t *testing.T) {
	k := newCore(t)
	k.AddOpts("svc/a", []byte("0123456789abcdef"), rule0, AddOpts{})
	// ttl capped by the human (1 h by default), allow_hosts only within the human's list
	if rr := agentDo(k, "POST", "/v1/run/session", `{"ttl":"2h"}`); rr.Code != 400 {
		t.Fatalf("ttl above the ceiling: %d", rr.Code)
	}
	if rr := agentDo(k, "POST", "/v1/run/session", `{"allow_hosts":["example.org"]}`); rr.Code != 400 {
		t.Fatalf("allow_hosts outside the list: %d", rr.Code)
	}
	k.AgentAllowHosts = []string{"example.org"}
	k.AgentMaxTTL = 2 * time.Hour
	if rr := agentDo(k, "POST", "/v1/run/session", `{"ttl":"2h","allow_hosts":["example.org"]}`); rr.Code != 200 {
		t.Fatalf("human's list: %d %s", rr.Code, rr.Body)
	}
	// capped sessions
	for i := 0; i < maxAgentSessions+2; i++ {
		agentDo(k, "POST", "/v1/run/session", `{}`)
	}
	if rr := agentDo(k, "POST", "/v1/run/session", `{}`); rr.Code != 400 || !strings.Contains(rr.Body.String(), "too many agent sessions") {
		t.Fatalf("session cap: %d %s", rr.Code, rr.Body)
	}
	if n := k.E.SessionCount(); n > maxAgentSessions {
		t.Fatalf("%d sessions", n)
	}
	// locking revokes agent sessions
	k.Lock()
	if k.E.SessionCount() != 0 {
		t.Fatal("agent sessions surviving after lock")
	}
}

// A secret deleted then recreated under the same name does not inherit sessions; a rename keeps them.
func TestSessionScopeSurvivesRenameNotRecreate(t *testing.T) {
	k := newCore(t)
	k.AddOpts("svc/a", []byte("0123456789abcdef"), rule0, AddOpts{})
	rr := agentDo(k, "POST", "/v1/run/session", `{"secrets":["svc/a"]}`)
	var out RunResp
	json.Unmarshal(rr.Body.Bytes(), &out)
	if err := k.Rename("svc/a", "svc/old"); err != nil {
		t.Fatal(err)
	}
	k.AddOpts("svc/a", []byte("fedcba9876543210"), rule0, AddOpts{})
	for _, m := range k.List() {
		if m.Name == "svc/a" && m.ID == k.ListPrefix("svc/old")[0].ID {
			t.Fatal("identifier reused")
		}
	}
	if err := k.Remove("svc/old"); err != nil {
		t.Fatal(err)
	}
	if k.E.SessionOK(out.SessionID) {
		t.Fatal("session carrying a deleted secret still valid")
	}
}

// The rule's guardrails apply identically through agent.sock: exec-argv, fingerprint, fixed CDP endpoint.
func TestAgentRouteKeepsRuleGuards(t *testing.T) {
	echo := lookEcho(t)
	k := newCore(t)
	post := func(p string, v any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(v)
		return agentDo(k, "POST", p, string(b))
	}
	// exec: without exec-argv, {NAME} in the arguments is refused; with a wrong fingerprint too
	r := rule0
	r.ExecAllow = []string{echo + ":hi {SECRET}"}
	k.AddOpts("noargv", []byte("long-enough-value"), r, AddOpts{})
	if rr := post("/v1/exec", ExecReq{Secrets: []string{"noargv"}, Argv: []string{echo, "hi", "{noargv}"}}); rr.Code != 400 || !strings.Contains(rr.Body.String(), "exec-argv") {
		t.Fatalf("exec-argv : %d %s", rr.Code, rr.Body)
	}
	rp := rule0
	rp.ExecArgv = true
	rp.ExecAllow = []string{realPath(echo) + "@sha256=" + strings.Repeat("0", 64) + ":hi {SECRET}"}
	k.AddOpts("badpin", []byte("long-enough-value"), rp, AddOpts{})
	if rr := post("/v1/exec", ExecReq{Secrets: []string{"badpin"}, Argv: []string{echo, "hi", "{badpin}"}}); rr.Code != 400 || !strings.Contains(rr.Body.String(), "fingerprint") {
		t.Fatalf("fingerprint: %d %s", rr.Code, rr.Body)
	}
	// fill: the rule fixes the CDP endpoint; another endpoint chosen by the caller is refused, before any connection
	rf := rule0
	rf.FillAllowHosts = []string{"127.0.0.1:8080"}
	rf.FillCDP = []string{"http://127.0.0.1:9"}
	k.AddOpts("fixed", []byte("long-enough-value"), rf, AddOpts{})
	rr := post("/v1/fill", FillReq{Secret: "fixed", CDP: "http://127.0.0.1:12345", Selector: "input"})
	if rr.Code != 400 || !strings.Contains(rr.Body.String(), "fill-cdp") {
		t.Fatalf("CDP endpoint chosen by the caller: %d %s", rr.Code, rr.Body)
	}
	// without a supplied endpoint: the rule's is used (here unreachable: connection error, not a rule refusal)
	rr = post("/v1/fill", FillReq{Secret: "fixed", Selector: "input"})
	if rr.Code != 400 || strings.Contains(rr.Body.String(), "fill-cdp") || !strings.Contains(rr.Body.String(), "unreachable") {
		t.Fatalf("rule endpoint: %d %s", rr.Code, rr.Body)
	}
	// the agent path can neither set fill-cdp-any nor widen the rule
	for _, path := range []string{"/v1/secrets/fixed/rule?widen=1", "/v1/secrets/fixed"} {
		if rr := agentDo(k, "PUT", path, `{"fill_cdp_any":true}`); rr.Code != 403 {
			t.Errorf("PUT %s : %d", path, rr.Code)
		}
	}
	if got := k.ListPrefix("fixed")[0].Rule; got.FillCDPAny || len(got.FillCDP) != 1 {
		t.Fatalf("rule modified: %+v", got)
	}
}

// Agent path: exact arguments imposed by the rule; fixed CDP target imposed for fill.
func TestAgentRequiresExactArgsAndFixedCDP(t *testing.T) {
	echo := lookEcho(t)
	k := newCore(t)
	r := rule0
	r.ExecArgv = true
	r.ExecAllow = []string{echo + ":hi"} // prefix: free arguments afterwards
	k.AddOpts("open", []byte("long-enough-value"), r, AddOpts{})
	post := func(p string, v any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(v)
		return agentDo(k, "POST", p, string(b))
	}
	rr := post("/v1/exec", ExecReq{Secrets: []string{"open"}, Argv: []string{echo, "hi", "{open}", "--unix-socket", "x"}})
	if rr.Code != 400 || !strings.Contains(rr.Body.String(), "exact arguments") {
		t.Fatalf("free arguments: %d %s", rr.Code, rr.Body)
	}
	// administration (without the agent path) still accepts the same rule
	if _, err := k.Exec(ExecReq{Secrets: []string{"open"}, Argv: []string{echo, "hi", "{open}", "x"}}); err != nil {
		t.Fatal(err)
	}
	rf := rule0
	rf.FillAllowHosts = []string{"127.0.0.1:8080"}
	k.AddOpts("nocdp", []byte("long-enough-value"), rf, AddOpts{})
	rr = post("/v1/fill", FillReq{Secret: "nocdp", CDP: "http://127.0.0.1:9", Selector: "input"})
	if rr.Code != 400 || !strings.Contains(rr.Body.String(), "fix the CDP target") {
		t.Fatalf("fill without a fixed target: %d %s", rr.Code, rr.Body)
	}
	rf.FillCDPAny = true
	k.AddOpts("any", []byte("long-enough-value"), rf, AddOpts{})
	rr = post("/v1/fill", FillReq{Secret: "any", CDP: "http://127.0.0.1:9", Selector: "input"})
	if rr.Code != 400 || !strings.Contains(rr.Body.String(), "fix the CDP target") {
		t.Fatalf("fill-cdp-any through agent: %d %s", rr.Code, rr.Body)
	}
}

// N3: a limited administration session (secrets=) is indexed by stable identifier; it injects the right secret.
func TestAdminSessionScopeByName(t *testing.T) {
	k := newCore(t)
	mk, _ := k.AddOpts("svc/a", []byte("0123456789abcdef"), rule0, AddOpts{})
	mo, _ := k.AddOpts("svc/b", []byte("fedcba9876543210"), rule0, AddOpts{})
	do := func(q string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		k.Handler().ServeHTTP(rr, httptest.NewRequest("POST", "/v1/sessions?closed=1&secrets="+q, nil))
		return rr
	}
	if rr := do("nope"); rr.Code != 400 {
		t.Fatalf("unknown secret: %d", rr.Code)
	}
	rr := do("svc/a")
	if rr.Code != 200 {
		t.Fatalf("%d %s", rr.Code, rr.Body)
	}
	var out struct {
		ID string `json:"session_id"`
	}
	json.Unmarshal(rr.Body.Bytes(), &out)
	ev := func(fake string) *engine.Decision {
		return k.E.Evaluate(&engine.Req{Session: out.ID, Scheme: "https", Authority: "api.example.com:443", Method: "GET", Target: "/x", Header: http.Header{"Authorization": {"Bearer " + fake}}})
	}
	if d := ev(mk.Fake); !d.Allow || len(d.Injections) != 1 {
		t.Fatalf("in-scope secret not injected: %+v", d)
	}
	if d := ev(mo.Fake); len(d.Injections) != 0 {
		t.Fatalf("out-of-scope secret injected: %+v", d)
	}
}

// N4: access requests through the public path, per UID; N5: session cap per UID.
func TestPublicRequestsPerUID(t *testing.T) {
	k := newCore(t)
	k.AddOpts("svc/a", []byte("0123456789abcdef"), rule0, AddOpts{})
	do := func(uid int, m, p, body string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(m, p, strings.NewReader(body))
		if uid >= 0 {
			req = req.WithContext(context.WithValue(req.Context(), peerKey{}, Peer{UID: uid, PID: 1, OK: true}))
		}
		k.PublicAgentHandler().ServeHTTP(rr, req)
		return rr
	}
	body := `{"secret":"svc/a","methods":["POST"],"reason":"test need"}`
	if rr := do(-1, "POST", "/v1/requests", body); rr.Code != 403 {
		t.Fatalf("unknown peer: %d", rr.Code)
	}
	rr := do(501, "POST", "/v1/requests", body)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "uid=501") {
		t.Fatalf("%d %s", rr.Code, rr.Body)
	}
	// the MCP server also sends a "client" label: accepted, never trusted (the recorded label stays the peer's UID)
	if rc := do(503, "POST", "/v1/requests", `{"secret":"svc/a","methods":["DELETE"],"reason":"x","client":"spoofed 1.0"}`); rc.Code != 200 || strings.Contains(rc.Body.String(), "spoofed") || !strings.Contains(rc.Body.String(), "uid=503") {
		t.Fatalf("client label: %d %s", rc.Code, rc.Body)
	}
	var rq Request
	json.Unmarshal(rr.Body.Bytes(), &rq)
	if r2 := do(501, "GET", "/v1/requests/"+rq.ID, ""); r2.Code != 200 {
		t.Fatalf("read back by the requester: %d", r2.Code)
	}
	if r2 := do(502, "GET", "/v1/requests/"+rq.ID, ""); r2.Code != 404 {
		t.Fatalf("read back by another user: %d", r2.Code)
	}
	for i := 1; i < maxAgentReqUID; i++ {
		do(501, "POST", "/v1/requests", fmt.Sprintf(`{"secret":"svc/a","methods":["POST"],"path_prefixes":["/p%d"],"reason":"x"}`, i))
	}
	if r2 := do(501, "POST", "/v1/requests", `{"secret":"svc/a","methods":["POST"],"path_prefixes":["/zz"],"reason":"x"}`); r2.Code != 429 {
		t.Fatalf("cap per UID: %d", r2.Code)
	}
	if r2 := do(502, "POST", "/v1/requests", body); r2.Code != 409 {
		t.Fatalf("identical request from another UID: %d", r2.Code)
	}
	if r2 := do(502, "POST", "/v1/requests", `{"secret":"svc/a","methods":["PUT"],"reason":"x"}`); r2.Code != 200 {
		t.Fatalf("another UID is not penalized: %d", r2.Code)
	}
	// sessions: cap per UID, closing reserved to the UID that opened it (unknown peer refused)
	var ids []string
	for i := 0; i < maxAgentPerUID+1; i++ {
		r3 := do(700, "POST", "/v1/run/session", `{}`)
		if i < maxAgentPerUID && r3.Code != 200 {
			t.Fatalf("session %d : %d %s", i, r3.Code, r3.Body)
		}
		if i == maxAgentPerUID && r3.Code != 400 {
			t.Fatalf("session cap per UID: %d", r3.Code)
		}
		var o RunResp
		json.Unmarshal(r3.Body.Bytes(), &o)
		ids = append(ids, o.SessionID)
	}
	if r3 := do(701, "DELETE", "/v1/run/session/"+ids[0], ""); r3.Code != 404 {
		t.Fatalf("closing by another UID: %d", r3.Code)
	}
	if r3 := do(-1, "DELETE", "/v1/run/session/"+ids[0], ""); r3.Code != 404 {
		t.Fatalf("closing by an unknown peer: %d", r3.Code)
	}
	if r3 := do(700, "DELETE", "/v1/run/session/"+ids[0], ""); r3.Code != 200 {
		t.Fatalf("closing by the owner: %d", r3.Code)
	}
}

func TestAgentAuditCarriesLabelNeverValue(t *testing.T) {
	k := newCore(t)
	k.Listen = "127.0.0.1:1"
	const val = "canaryvalue0123456789"
	if _, err := k.AddOpts("svc/a/test", []byte(val), rule0, AddOpts{Env: "SVC_A"}); err != nil {
		t.Fatal(err)
	}
	// a label made of the real value is replaced; a normal one is kept (and sanitized)
	rr := agentDo(k, "POST", "/v1/run/session", `{"label":"job\n42","secrets":["svc/a/test"]}`)
	if rr.Code != 200 {
		t.Fatalf("%d %s", rr.Code, rr.Body)
	}
	var resp RunResp
	json.Unmarshal(rr.Body.Bytes(), &resp)
	if rr := agentDo(k, "DELETE", "/v1/run/session/"+resp.SessionID, ""); rr.Code != 200 {
		t.Fatalf("%d", rr.Code)
	}
	fake := ""
	for _, e := range resp.Env {
		fake = e.Value
	}
	agentDo(k, "POST", "/v1/run/session", `{"label":"x `+val+` y","secrets":["svc/a/test"]}`)
	if fake != "" {
		agentDo(k, "POST", "/v1/run/session", `{"label":"`+fake+`","secrets":["svc/a/test"]}`)
	}
	log := logBuf.String()
	if n := strings.Count(log, `"label":"job 42"`); n < 2 {
		t.Fatalf("open and close lines should carry the label (%d): %s", n, log)
	}
	if strings.Contains(log, val) || (fake != "" && strings.Contains(log, fake)) {
		t.Fatalf("value or fake token in the log: %s", log)
	}
}

func agentDoSess(k *Core, method, path, body, sess string) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if sess != "" {
		req.Header.Set(laneSessionHeader, sess)
	}
	req = req.WithContext(context.WithValue(req.Context(), peerKey{}, Peer{UID: 501, PID: 1, OK: true}))
	k.AgentHandler().ServeHTTP(rr, req)
	return rr
}

// auditLines returns the audit lines recorded since mark, as maps.
func auditLinesSince(t *testing.T, mark int) []map[string]any {
	var out []map[string]any
	for _, ln := range strings.Split(strings.TrimSpace(logBuf.String()), "\n")[mark:] {
		var m map[string]any
		if err := json.Unmarshal([]byte(ln), &m); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

func logLineCount() int { return len(strings.Split(strings.TrimSpace(logBuf.String()), "\n")) }

func TestAgentLaneCallsCarrySessionLabel(t *testing.T) {
	k := newCore(t)
	k.Listen = "127.0.0.1:1"
	if _, err := k.AddOpts("svc/a/test", []byte("0123456789abcdef"), rule0, AddOpts{Env: "SVC_A"}); err != nil {
		t.Fatal(err)
	}
	resp, err := k.agentSession(RunReq{Label: "job-7", Secrets: []string{"svc/a/test"}}, Peer{UID: 501, PID: 1, OK: true})
	if err != nil {
		t.Fatal(err)
	}
	// a session whose opener had no identified peer is never attributed from a header
	anon, err := k.agentSession(RunReq{Label: "anon", Secrets: []string{"svc/a/test"}}, Peer{})
	if err != nil {
		t.Fatal(err)
	}
	execBody := `{"secrets":["svc/a/test"],"argv":["rel"]}`
	probe := func(sess string) []map[string]any {
		mark := logLineCount()
		agentDoSess(k, "POST", "/v1/exec", execBody, sess)
		agentDoSess(k, "POST", "/v1/fill", `{"secret":"svc/a/test","cdp":"http://127.0.0.1:1","selector":"x"}`, sess)
		agentDoSess(k, "GET", "/nope", "", sess)
		agentDoSess(k, "POST", "/v1/secrets/x", "", sess)
		return auditLinesSince(t, mark)
	}
	// with a valid session: every line of the calls carries the label and the (hashed) session
	lines := probe(resp.SessionID)
	if len(lines) < 4 {
		t.Fatalf("expected lines: %v", lines)
	}
	for _, m := range lines {
		if m["label"] != "job-7" || m["session"] == nil {
			t.Fatalf("session-bound line without label/session: %v", m)
		}
		if strings.Contains(fmt.Sprint(m), resp.SessionID) {
			t.Fatal("session id in clear")
		}
	}
	// session-less, unknown id, or the label offered by the caller: explicitly no label and no session
	for _, sess := range []string{"", "sess_unknown", "job-7", anon.SessionID} {
		for _, m := range probe(sess) {
			if _, has := m["label"]; has {
				t.Fatalf("label on a session-less line (header %q): %v", sess, m)
			}
			if _, has := m["session"]; has {
				t.Fatalf("session on a session-less line (header %q): %v", sess, m)
			}
		}
	}
	// a revoked session no longer attributes
	agentDoSess(k, "DELETE", "/v1/run/session/"+resp.SessionID, "", "")
	for _, m := range probe(resp.SessionID) {
		if _, has := m["label"]; has {
			t.Fatalf("label after revoke: %v", m)
		}
	}
}

// A value or fake token longer than the label bound must not leave a truncated prefix in the log; a short value
// (4 to 7 bytes) present in the vault is caught too.
func TestAgentLabelLeakCheckedBeforeTruncation(t *testing.T) {
	k := newCore(t)
	k.Listen = "127.0.0.1:1"
	long := strings.Repeat("LongCanaryValue", 8) // 120 bytes
	if _, err := k.AddOpts("svc/a/test", []byte(long), rule0, AddOpts{Env: "SVC_A"}); err != nil {
		t.Fatal(err)
	}
	shortRule := rule0
	shortRule.AllowShort = true
	if _, err := k.AddOpts("svc/a/short", []byte("tiny42"), shortRule, AddOpts{Env: "SVC_B"}); err != nil {
		t.Fatal(err)
	}
	for _, lbl := range []string{long, "pad " + strings.Repeat("x", 70) + " " + long, "id-tiny42-x"} {
		if _, err := k.agentSession(RunReq{Label: lbl, Secrets: []string{"svc/a/test"}}, Peer{UID: 501, PID: 1, OK: true}); err != nil {
			t.Fatal(err)
		}
	}
	log := logBuf.String()
	for _, bad := range []string{"LongCanary", "tiny42"} {
		if strings.Contains(log, bad) {
			t.Fatalf("%q in the log: %s", bad, log)
		}
	}
	if strings.Count(log, `"label":"[redacted]"`) < 3 {
		t.Fatalf("labels not redacted: %s", log)
	}
}
