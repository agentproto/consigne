package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agentproto/consigne/internal/audit"
	"github.com/agentproto/consigne/internal/engine"
)

func consoleUp(t *testing.T, k *Core) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "console.sock")
	ln, err := k.ServeConsoleSocket(sock, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return sock
}

func consoleGet(t *testing.T, sock, path string, out any) int {
	t.Helper()
	code, _, body := consoleHTTP(t, sock, http.MethodGet, path)
	if out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			t.Fatalf("%s: %v: %s", path, err, body)
		}
	}
	return code
}

func noCanary(t *testing.T, k *Core, canaries []string, texts ...string) {
	t.Helper()
	audit, _ := os.ReadFile(k.AuditPath())
	texts = append(texts, string(audit))
	for _, c := range canaries {
		for _, s := range texts {
			if strings.Contains(s, c) {
				t.Fatalf("canary leaked: %q", c)
			}
		}
	}
}

func auditLines(t *testing.T, k *Core) []map[string]any {
	t.Helper()
	b, _ := os.ReadFile(k.AuditPath())
	var out []map[string]any
	for _, l := range splitNonEmptyLines(b) {
		var m map[string]any
		if err := json.Unmarshal(l, &m); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

// Gaps 1 and 7: pending requests, grants and the per-space state are readable, without any value.
func TestConsoleRequestsGrantsSpaceState(t *testing.T) {
	k, canaries := policyCore(t)
	setPolicy(t, k, "acme/prod", "approval")
	uid := 4242
	req, err := k.CreateSpaceRequest("acme/prod", "ci", "30m", "deploy the release", "agent-x", &uid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.CreateRequest("acme/staging/STRIPE_KEY", []string{"POST"}, nil, "need post", "c"); err != nil {
		t.Fatal(err)
	}
	g, err := k.IssueGrant("acme/prod", "ops", time.Hour, &uid)
	if err != nil {
		t.Fatal(err)
	}
	sock := consoleUp(t, k)

	var reqs []consoleRequest
	if code := consoleGet(t, sock, "/v1/console/requests", &reqs); code != 200 || len(reqs) != 2 {
		t.Fatalf("%d %+v", code, reqs)
	}
	var found consoleRequest
	for _, r := range reqs {
		if r.ID == req.ID {
			found = r
		}
	}
	if found.Kind != "space" || found.Space != "acme/prod" || found.Requester != "uid=4242" || found.Reason != "deploy the release" || found.Status != "pending" || found.Created == "" || found.TTL != "30m0s" {
		t.Fatalf("%+v", found)
	}
	for _, r := range reqs {
		if r.Kind == "secret" && r.Space != "acme/staging" {
			t.Fatalf("secret request space: %+v", r)
		}
	}
	if code := consoleGet(t, sock, "/v1/console/requests?status=bogus", nil); code != 400 {
		t.Fatal(code)
	}

	var grants []consoleGrant
	if code := consoleGet(t, sock, "/v1/console/grants", &grants); code != 200 || len(grants) != 1 {
		t.Fatalf("%d %+v", code, grants)
	}
	if grants[0].ID != g.ID || grants[0].Space != "acme/prod" || grants[0].PeerUID == nil || *grants[0].PeerUID != 4242 || grants[0].Expires == "" {
		t.Fatalf("%+v", grants[0])
	}

	var st consoleSpaceState
	if code := consoleGet(t, sock, "/v1/console/space?space=acme/prod", &st); code != 200 {
		t.Fatal(code)
	}
	if st.Policy != "approval" || len(st.ActiveGrants) != 1 || len(st.PendingRequests) != 1 || st.PendingRequests[0].ID != req.ID || st.Secrets != 1 {
		t.Fatalf("%+v", st)
	}
	if code := consoleGet(t, sock, "/v1/console/space?space=Bad%20Space", nil); code != 400 {
		t.Fatal(code)
	}

	var raw []byte
	for _, p := range []string{"/v1/console/requests?status=all", "/v1/console/grants", "/v1/console/space?space=acme/prod", "/v1/console/status"} {
		_, _, b := consoleHTTP(t, sock, http.MethodGet, p)
		raw = append(raw, b...)
	}
	noCanary(t, k, canaries, string(raw))
}

// Gap 3: counts, and no empty passkeys field.
func TestConsoleStatusCounts(t *testing.T) {
	k, _ := policyCore(t)
	setPolicy(t, k, "acme/prod", "approval")
	uid := 7
	if _, err := k.CreateSpaceRequest("acme/prod", "ci", "", "why", "c", &uid); err != nil {
		t.Fatal(err)
	}
	if _, err := k.IssueGrant("acme/prod", "ops", time.Hour, &uid); err != nil {
		t.Fatal(err)
	}
	k.E.NewSession("s", time.Hour)
	sock := consoleUp(t, k)
	var m map[string]json.RawMessage
	if code := consoleGet(t, sock, "/v1/console/status", &m); code != 200 {
		t.Fatal(code)
	}
	if _, ok := m["passkeys"]; ok {
		t.Fatal("passkeys field must be gone")
	}
	var c consoleCounts
	if err := json.Unmarshal(m["counts"], &c); err != nil {
		t.Fatal(err)
	}
	if c != (consoleCounts{Secrets: 3, Spaces: 3, PendingRequests: 1, ActiveSessions: 1, ActiveGrants: 1}) {
		t.Fatalf("%+v", c)
	}
}

// Gap 4: a locked vault is not an empty vault.
func TestConsoleLockedIsDistinct(t *testing.T) {
	k, _ := policyCore(t)
	sock := consoleUp(t, k)
	k.Lock()
	for _, p := range []string{"/v1/console/secrets", "/v1/console/spaces", "/v1/console/grants", "/v1/console/requests", "/v1/console/space?space=acme/prod"} {
		var e map[string]string
		if code := consoleGet(t, sock, p, &e); code != 423 || e["code"] != "vault_locked" {
			t.Fatalf("%s: %d %v", p, code, e)
		}
	}
	var m map[string]json.RawMessage
	if code := consoleGet(t, sock, "/v1/console/status", &m); code != 200 || string(m["locked"]) != "true" {
		t.Fatalf("%d %v", code, m)
	}
	if _, ok := m["counts"]; ok {
		t.Fatal("counts must be absent while locked")
	}
}

// Gap 2: a refusal about a known secret keeps its space, so per-space history sees it.
func TestDenialKeepsSpace(t *testing.T) {
	k, _ := policyCore(t)
	sess := k.E.NewSession("plain", time.Hour)
	d := evalTo(k, sess.ID, "wrong.example.com", fakeOf(t, k, "acme/prod/api/STRIPE_KEY"))
	if d.Allow {
		t.Fatal("must be refused")
	}
	if d = evalTo(k, sess.ID, "prod.example.com", fakeOf(t, k, "acme/prod/api/STRIPE_KEY")); !d.Allow {
		t.Fatal(d.Reason)
	}
	var sawDeny, sawAllow bool
	for _, l := range auditLines(t, k) {
		switch l["result"] {
		case "deny":
			sawDeny = sawDeny || (l["space"] == "acme/prod" && l["secret"] == "acme/prod/api/STRIPE_KEY")
		case "allow":
			sawAllow = sawAllow || l["secret"] == "acme/prod/api/STRIPE_KEY"
		}
	}
	if !sawDeny || !sawAllow {
		t.Fatalf("deny=%v allow=%v", sawDeny, sawAllow)
	}
	sock := consoleUp(t, k)
	var resp consoleLogResponse
	consoleGet(t, sock, "/v1/console/log?space=acme/prod&n=50", &resp)
	n := 0
	for _, l := range resp.Lines {
		if strings.Contains(string(l), `"result":"deny"`) {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("per-space history misses the denial: %d", n)
	}
	// a denial that names nothing stays without space
	k.E.Evaluate(&engine.Req{Session: "sess_unknown", Scheme: "https", Authority: "x.example.com:443", Method: "GET", Target: "/"})
	for _, l := range auditLines(t, k) {
		if l["result"] == "deny" && l["secret"] == nil {
			if _, has := l["space"]; has {
				t.Fatal("space invented")
			}
		}
	}
}

// Gap 6: last_used counts successful uses only; last_attempt counts everything.
func TestConsoleLastUsedVsAttempt(t *testing.T) {
	k, _ := policyCore(t)
	sess := k.E.NewSession("plain", time.Hour)
	evalTo(k, sess.ID, "wrong.example.com", fakeOf(t, k, "acme/prod/api/STRIPE_KEY")) // deny
	sock := consoleUp(t, k)
	get := func() map[string]consoleSecret {
		var l []consoleSecret
		consoleGet(t, sock, "/v1/console/secrets", &l)
		m := map[string]consoleSecret{}
		for _, s := range l {
			m[s.Name] = s
		}
		return m
	}
	s := get()["acme/prod/api/STRIPE_KEY"]
	if s.LastUsed != "" || s.LastAttempt == "" {
		t.Fatalf("after a refusal: %+v", s)
	}
	if !evalTo(k, sess.ID, "prod.example.com", fakeOf(t, k, "acme/prod/api/STRIPE_KEY")).Allow {
		t.Fatal("allow expected")
	}
	s = get()["acme/prod/api/STRIPE_KEY"]
	if s.LastUsed == "" || s.LastAttempt == "" {
		t.Fatalf("after a use: %+v", s)
	}
	if o := get()["acme/staging/STRIPE_KEY"]; o.LastUsed != "" || o.LastAttempt != "" {
		t.Fatalf("untouched secret: %+v", o)
	}
}

func consoleLinesFor(t *testing.T, k *Core, reason string) (lines, skipped int) {
	t.Helper()
	for _, l := range auditLines(t, k) {
		r, _ := l["reason"].(string)
		if l["result"] == "console" && strings.HasPrefix(r, reason) {
			lines++
			if i := strings.Index(r, "("); i >= 0 {
				n, _ := strconv.Atoi(strings.Fields(r[i+1:])[0])
				skipped += n
			}
		}
	}
	return
}

func withReadWindow(t *testing.T, d time.Duration) {
	old := consoleReadWindow
	consoleReadWindow = d
	t.Cleanup(func() { consoleReadWindow = old })
}

// Gap 5: only the polled status route is coalesced; every other read is logged; refusals stay individual; the
// chain stays valid; skipped reads are summarized when the window closes.
func TestConsoleReadsCoalesced(t *testing.T) {
	withReadWindow(t, 150*time.Millisecond)
	k, _ := policyCore(t)
	sock := consoleUp(t, k)
	for i := 0; i < 5; i++ {
		consoleGet(t, sock, "/v1/console/status", nil)
	}
	for _, p := range []string{"/v1/console/grants", "/v1/console/secrets", "/v1/console/requests", "/v1/console/log", "/v1/console/spaces", "/v1/console/space?space=acme/prod"} {
		for i := 0; i < 3; i++ {
			consoleGet(t, sock, p, nil)
		}
	}
	for i := 0; i < 3; i++ {
		consoleHTTP(t, sock, http.MethodGet, "/v1/nope")
	}
	for _, r := range []string{"GET /v1/console/grants", "GET /v1/console/secrets", "GET /v1/console/requests", "GET /v1/console/log", "GET /v1/console/space"} {
		want := 3
		if r == "GET /v1/console/space" {
			want = 6 // prefix of /spaces as well
		}
		if n, _ := consoleLinesFor(t, k, r); n != want {
			t.Fatalf("%s: %d lines, want %d", r, n, want)
		}
	}
	denied := 0
	for _, l := range auditLines(t, k) {
		if l["result"] == "console-denied" {
			denied++
		}
	}
	if denied != 3 {
		t.Fatalf("denied=%d", denied)
	}
	// the window closes: the timer writes the summary with the skipped count
	deadline := time.Now().Add(3 * time.Second)
	for {
		n, skipped := consoleLinesFor(t, k, "GET /v1/console/status")
		if n == 2 && skipped == 4 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("status lines=%d skipped=%d, want 2 and 4", n, skipped)
		}
		time.Sleep(20 * time.Millisecond)
	}
	var resp consoleLogResponse
	consoleGet(t, sock, "/v1/console/log?n=5", &resp)
	if !resp.Chain.OK {
		t.Fatalf("%+v", resp.Chain)
	}
}

// Skipped reads are flushed on shutdown, not lost.
func TestConsoleReadsFlushedOnClose(t *testing.T) {
	withReadWindow(t, time.Hour)
	k, _ := policyCore(t)
	sock := filepath.Join(t.TempDir(), "console.sock")
	ln, err := k.ServeConsoleSocket(sock, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		consoleGet(t, sock, "/v1/console/status", nil)
	}
	if n, skipped := consoleLinesFor(t, k, "GET /v1/console/status"); n != 1 || skipped != 0 {
		t.Fatalf("before close: %d %d", n, skipped)
	}
	ln.Close()
	if n, skipped := consoleLinesFor(t, k, "GET /v1/console/status"); n != 2 || skipped != 3 {
		t.Fatalf("after close: %d %d", n, skipped)
	}
}

func TestReadLimiterKeyedByPeer(t *testing.T) {
	var got []string
	var mu sync.Mutex
	l := newReadLimiter(time.Hour, func(route, peer string, n int) {
		mu.Lock()
		got = append(got, route+" "+peer+" "+strconv.Itoa(n))
		mu.Unlock()
	})
	t0 := time.Now()
	if !l.allow("/a", "uid=1 pid=10", t0) || l.allow("/a", "uid=1 pid=10", t0) || l.allow("/a", "uid=1 pid=10", t0) {
		t.Fatal("same peer: first logs, then skips")
	}
	if !l.allow("/a", "uid=1 pid=11", t0) {
		t.Fatal("a new PID always logs")
	}
	if !l.allow("/b", "uid=1 pid=10", t0) {
		t.Fatal("other route is independent")
	}
	l.flush()
	if len(got) != 1 || got[0] != "/a uid=1 pid=10 2" {
		t.Fatalf("%v", got)
	}
}

// Gap 6 support: the log scan is cached by size and mtime.
func TestLastUseCache(t *testing.T) {
	k, _ := policyCore(t)
	before := lastUseScans
	k.lastUseBySecret()
	k.lastUseBySecret()
	if lastUseScans-before != 1 {
		t.Fatalf("scans=%d, want 1 for an unchanged log", lastUseScans-before)
	}
	k.E.Audit.Record(audit.Event{Result: "exec", Secret: "oldflat", Reason: "x"})
	used, _ := k.lastUseBySecret()
	if lastUseScans-before != 2 || used["oldflat"] == "" {
		t.Fatalf("scans=%d used=%v", lastUseScans-before, used)
	}
}

// The console shows the same queue the agent lane caps: deduped requests appear once with their latest fields,
// at most maxAgentReqUID pending per UID, and a denial shows its cooldown.
func TestConsoleRequestsMatchCapsAndCooldown(t *testing.T) {
	k, canaries := policyCore(t)
	for i := 1; i <= 6; i++ {
		name := fmt.Sprintf("p%d/prod/KEY", i)
		if _, err := k.AddOpts(name, []byte(canaryValue(t)), ruleFor("x.example.com"), AddOpts{Env: fmt.Sprintf("K%d", i)}); err != nil {
			t.Fatal(err)
		}
		setPolicy(t, k, fmt.Sprintf("p%d/prod", i), "approval")
	}
	setPolicy(t, k, "acme/prod", "approval")
	ask := func(uid int, space, label, reason string) int {
		rr := agentDoUID(k, uid, "POST", "/v1/requests", fmt.Sprintf(`{"space":%q,"label":%q,"ttl":"30m","reason":%q}`, space, label, reason))
		return rr.Code
	}
	for i := 0; i < 3; i++ {
		ask(501, "acme/prod", fmt.Sprintf("l%d", i), fmt.Sprintf("reason %d", i)) // deduped
	}
	for i := 1; i <= 5; i++ { // the cap stops the 5th space
		ask(501, fmt.Sprintf("p%d/prod", i), "x", "r")
	}
	ask(502, "p5/prod", "x", "r")
	sock := consoleUp(t, k)
	var reqs []consoleRequest
	consoleGet(t, sock, "/v1/console/requests", &reqs)
	mine, prod := 0, 0
	for _, r := range reqs {
		if r.Requester == "uid=501" {
			mine++
		}
		if r.Space == "acme/prod" {
			prod++
			if r.Reason != "reason 2" {
				t.Fatalf("deduped request must show the latest reason: %+v", r)
			}
		}
	}
	if mine != maxAgentReqUID || prod != 1 || len(reqs) != maxAgentReqUID+1 || k.PendingCount() != len(reqs) {
		t.Fatalf("mine=%d prod=%d total=%d pending=%d", mine, prod, len(reqs), k.PendingCount())
	}
	id := ""
	for _, r := range reqs {
		if r.Space == "acme/prod" {
			id = r.ID
		}
	}
	if _, err := k.Decide(id, false, "no"); err != nil {
		t.Fatal(err)
	}
	consoleGet(t, sock, "/v1/console/requests", &reqs)
	if len(reqs) != maxAgentReqUID {
		t.Fatalf("denied request must leave the pending list: %d", len(reqs))
	}
	consoleGet(t, sock, "/v1/console/requests?status=denied", &reqs)
	if len(reqs) != 1 || reqs[0].Decided == "" || reqs[0].CooldownUntil == "" {
		t.Fatalf("%+v", reqs)
	}
	var raw []byte
	_, _, raw = consoleHTTP(t, sock, http.MethodGet, "/v1/console/requests?status=all")
	noCanary(t, k, canaries, string(raw))
}

// The console lists the browser enrollments with their metadata and never with the value.
func TestConsoleBrowserEnrollments(t *testing.T) {
	k := newCore(t)
	const canary = "fictional-enrollment-value"
	scope := BrowserCredential{Name: "qa", Account: "test@example.com", Principal: "test", Instance: "test",
		Access: "human", Origin: "https://example.com", Submit: "script"}
	if _, err := k.changeBrowser(scope.Name, &scope, []byte(canary), "POST", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := k.changeBrowser("plain", &BrowserCredential{Name: "plain", Account: "other@example.com",
		Principal: "p", Instance: "i", Access: "free", Origin: "https://other.example.com"}, []byte(canary), "POST", ""); err != nil {
		t.Fatal(err)
	}
	sock := consoleUp(t, k)
	var out []consoleBrowser
	if code := consoleGet(t, sock, "/v1/console/browser-secrets", &out); code != http.StatusOK {
		t.Fatalf("code = %d", code)
	}
	if len(out) != 2 || out[0].Name != "plain" || out[1].Name != "qa" {
		t.Fatalf("enrollments = %+v, want both, sorted", out)
	}
	qa := out[1]
	if qa.Account != "test@example.com" || qa.Origin != "https://example.com" || qa.Principal != "test" ||
		qa.Instance != "test" || qa.Access != "human" || qa.Submit != "script" {
		t.Fatalf("metadata = %+v", qa)
	}
	// A record without a submit mode accepts a POST form only.
	if out[0].Access != "free" || out[0].Submit != "post" || out[0].LastUsed != "" || out[0].LastAttempt != "" {
		t.Fatalf("defaults = %+v", out[0])
	}
	// A line that names the reference feeds both fields: a use for one that
	// carried through, an attempt for one that stopped at a refusal.
	k.E.Audit.Record(audit.Event{Result: "allow", Secret: "qa", Reason: "browser field filled"})
	out = nil
	consoleGet(t, sock, "/v1/console/browser-secrets", &out)
	if out[1].LastUsed == "" || out[1].LastAttempt == "" {
		t.Fatalf("after a fill: %+v", out[1])
	}
	if _, _, body := consoleHTTP(t, sock, http.MethodGet, "/v1/console/browser-secrets"); strings.Contains(string(body), canary) {
		t.Fatal("the value reached the console")
	}
	noCanary(t, k, []string{canary})
	// A locked vault hides the list, like the other metadata routes.
	k.Lock()
	if code, _, _ := consoleHTTP(t, sock, http.MethodGet, "/v1/console/browser-secrets"); code != http.StatusLocked {
		t.Fatalf("locked code = %d", code)
	}
}
