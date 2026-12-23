package admin

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	for _, p := range []string{"/v1/console/secrets", "/v1/console/spaces", "/v1/console/grants", "/v1/console/space?space=acme/prod"} {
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

// Gap 5: repeated identical reads coalesce; refusals stay individual; the chain stays valid.
func TestConsoleReadsCoalesced(t *testing.T) {
	k, _ := policyCore(t)
	sock := consoleUp(t, k)
	for i := 0; i < 5; i++ {
		consoleGet(t, sock, "/v1/console/status", nil)
	}
	consoleGet(t, sock, "/v1/console/grants", nil)
	for i := 0; i < 3; i++ {
		consoleHTTP(t, sock, http.MethodGet, "/v1/nope")
	}
	reads, denied := map[string]int{}, 0
	for _, l := range auditLines(t, k) {
		switch l["result"] {
		case "console":
			reads[l["reason"].(string)]++
		case "console-denied":
			denied++
		}
	}
	if reads["GET /v1/console/status"] != 1 || reads["GET /v1/console/grants"] != 1 || denied != 3 {
		t.Fatalf("reads=%v denied=%d", reads, denied)
	}
	var resp consoleLogResponse
	consoleGet(t, sock, "/v1/console/log?n=5", &resp)
	if !resp.Chain.OK {
		t.Fatalf("%+v", resp.Chain)
	}
}

func TestReadLimiterCount(t *testing.T) {
	l := newReadLimiter(time.Minute)
	t0 := time.Now()
	if ok, n := l.allow("/a", t0); !ok || n != 0 {
		t.Fatal(ok, n)
	}
	for i := 0; i < 4; i++ {
		if ok, _ := l.allow("/a", t0.Add(time.Second)); ok {
			t.Fatal("must be suppressed")
		}
	}
	if ok, _ := l.allow("/b", t0); !ok {
		t.Fatal("other route is independent")
	}
	if ok, n := l.allow("/a", t0.Add(2*time.Minute)); !ok || n != 4 {
		t.Fatal(ok, n)
	}
}
