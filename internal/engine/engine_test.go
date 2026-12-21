package engine

import (
	"bytes"
	"encoding/base64"
	"github.com/agentproto/consigne/internal/audit"
	"github.com/agentproto/consigne/internal/model"
	"github.com/agentproto/consigne/internal/secmem"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

const real = "TEST_CANARY_SECRET_engine_unit_0001"
const fake = "TEST_FAKE_TOKEN_engine_unit_0001"

func newEng(t *testing.T, buf *bytes.Buffer) (*Engine, string) {
	e := New(audit.New(buf))
	e.Unknown = "closed"
	e.SetRoutes(map[string]Route{}, map[string]string{"good.test": "127.0.0.1"})
	v := []byte(real)
	e.Install([]*model.Secret{{SecretMeta: model.SecretMeta{ID: "idK", Name: "K", Fake: fake, Rule: model.Rule{
		AllowedOrigins: []string{"good.test:80"}, Locations: []model.Location{{Type: "header", Name: "authorization", Scheme: "bearer"}}, MaxOccurrences: 1, Methods: []string{"GET"}}},
		Value: secmem.FromBytes(v), Patterns: MakePatterns(v)}})
	return e, e.NewSession("t", time.Minute).ID
}

func req(sess, auth, method, target string, h http.Header, body string) *Req {
	return &Req{Session: sess, Scheme: "http", Authority: auth, Method: method, Target: target, Header: h, Body: []byte(body)}
}
func bearer(tok string) http.Header { return http.Header{"Authorization": {"Bearer " + tok}} }

func TestPolicy(t *testing.T) {
	var buf bytes.Buffer
	e, s := newEng(t, &buf)
	if d := e.Evaluate(req(s, "good.test:80", "GET", "/x", bearer(fake), "")); !d.Allow || len(d.Injections) != 1 || strings.Contains(d.Header.Get("Authorization"), real) {
		t.Fatalf("cas nominal : %+v", d)
	}
	cases := []struct {
		name string
		r    *Req
		code int
	}{
		{"other host", req(s, "evil.test:80", "GET", "/x", bearer(fake), ""), 403},
		{"IP brute", req(s, "127.0.0.1:80", "GET", "/x", bearer(fake), ""), 403},
		{"second occurrence (header)", req(s, "good.test:80", "GET", "/x", http.Header{"Authorization": {"Bearer " + fake}, "X-Dup": {fake}}, ""), 403},
		{"second occurrence (query)", req(s, "good.test:80", "GET", "/x?k="+fake, bearer(fake), ""), 403},
		{"second occurrence (encoded query)", req(s, "good.test:80", "GET", "/x?k=%54EST_FAKE_TOKEN_engine_unit_0001", bearer(fake), ""), 403},
		{"second occurrence (body)", req(s, "good.test:80", "GET", "/x", bearer(fake), `{"k":"`+fake+`"}`), 403},
		{"undeclared Basic", req(s, "good.test:80", "GET", "/x", http.Header{"Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte("u:"+fake))}}, ""), 403},
		{"base64 in another header", req(s, "good.test:80", "GET", "/x", http.Header{"X-T": {base64.StdEncoding.EncodeToString([]byte(fake))}, "Authorization": {"Bearer " + fake}}, ""), 403},
		{"method not allowed", req(s, "good.test:80", "POST", "/x", bearer(fake), ""), 403},
		{"unknown session", req("nope", "good.test:80", "GET", "/x", bearer(fake), ""), 401},
		{"no session", req("", "good.test:80", "GET", "/x", bearer(fake), ""), 401},
		{"unknown host without token (closed mode)", req(s, "unknown.test:80", "GET", "/x", http.Header{}, ""), 403},
	}
	for _, c := range cases {
		if d := e.Evaluate(c.r); d.Allow || d.Status != c.code {
			t.Errorf("%s: expected refusal %d, got %+v", c.name, c.code, d)
		}
	}
	e.Revoke(s)
	if d := e.Evaluate(req(s, "good.test:80", "GET", "/x", bearer(fake), "")); d.Allow || d.Status != 401 {
		t.Error("revoked session accepted")
	}
	s2 := e.NewSession("t", time.Minute).ID
	e.SetFault("rules-unavailable")
	if d := e.Evaluate(req(s2, "good.test:80", "GET", "/x", bearer(fake), "")); d.Allow || d.Status != 503 {
		t.Error("rules outage: must refuse (fail-closed)")
	}
	e.SetFault("")
	e.Lock()
	if d := e.Evaluate(req(s2, "good.test:80", "GET", "/x", bearer(fake), "")); d.Allow || d.Status != 503 {
		t.Error("vault locked: must refuse")
	}
	if bytes.Contains(buf.Bytes(), []byte(real)) || bytes.Contains(buf.Bytes(), []byte(fake)) {
		t.Error("the log contains a value")
	}
}

func TestCRLFSecretRefused(t *testing.T) {
	e := New(nil)
	e.SetRoutes(nil, map[string]string{"good.test": "127.0.0.1"})
	v := []byte("TEST_CANARY_SECRET_crlf\r\nX-Injected: 1")
	e.Install([]*model.Secret{{SecretMeta: model.SecretMeta{Name: "C", Fake: fake, Rule: model.Rule{AllowedOrigins: []string{"good.test:80"}, Locations: []model.Location{{Type: "header", Name: "authorization", Scheme: "bearer"}}}}, Value: secmem.FromBytes(v), Patterns: MakePatterns(v)}})
	s := e.NewSession("t", time.Minute).ID
	if d := e.Evaluate(req(s, "good.test:80", "GET", "/", bearer(fake), "")); d.Allow {
		t.Fatal("value with CRLF accepted")
	}
}

func TestScrubAcrossChunks(t *testing.T) {
	var buf bytes.Buffer
	e, _ := newEng(t, &buf)
	pr, pw := io.Pipe()
	go func() { pw.Write([]byte("a:" + real[:12])); pw.Write([]byte(real[12:] + ":z")); pw.Close() }()
	out, _ := io.ReadAll(e.ScrubReader(pr))
	if bytes.Contains(out, []byte(real)) || !bytes.Contains(out, []byte("[REDACTED]")) {
		t.Fatalf("split value not masked: %q", out)
	}
	b64 := base64.StdEncoding.EncodeToString([]byte("xx" + real + "yy"))
	out, _ = io.ReadAll(e.ScrubReader(strings.NewReader("k=" + b64)))
	if strings.Contains(string(out), b64[8:30]) {
		t.Fatalf("base64 form not masked: %q", out)
	}
	if e.ScrubString("h: "+real) != "h: [REDACTED]" {
		t.Fatal("ScrubString")
	}
}

func TestLockWipes(t *testing.T) {
	var buf bytes.Buffer
	e, _ := newEng(t, &buf)
	var s *model.Secret
	for _, x := range e.secrets {
		s = x
	}
	val := s.Value
	e.Lock()
	if val.Bytes() != nil || e.SecretCount() != 0 || len(e.Patterns()) != 0 {
		t.Fatal("Lock did not wipe everything")
	}
}

func TestAuditChain(t *testing.T) {
	var buf bytes.Buffer
	l := audit.New(&buf)
	for i := 0; i < 5; i++ {
		l.Record(audit.Event{Result: "allow", Host: "h"})
	}
	if n, err := audit.Verify(buf.Bytes()); err != nil || n != 5 {
		t.Fatal(n, err)
	}
	b := bytes.Replace(buf.Bytes(), []byte(`"h"`), []byte(`"x"`), 1)
	if _, err := audit.Verify(b); err == nil {
		t.Fatal("tampering not detected")
	}
	l2 := audit.New(&buf)
	l2.Guard = func(b []byte) bool { return bytes.Contains(b, []byte("SECRET")) }
	var out bytes.Buffer
	l2.SetPrev("0")
	l3 := audit.New(&out)
	l3.Guard = l2.Guard
	l3.Record(audit.Event{Result: "allow", Reason: "contains SECRET"})
	if bytes.Contains(out.Bytes(), []byte("SECRET")) {
		t.Fatal("log guard ineffective")
	}
}

func TestClosedSession(t *testing.T) {
	var buf bytes.Buffer
	e, _ := newEng(t, &buf)
	e.Unknown = "open" // global open; only the session is closed
	open := e.NewSessionOpts("o", time.Minute, false, nil).ID
	closed := e.NewSessionOpts("c", time.Minute, true, nil).ID
	allow := e.NewSessionOpts("a", time.Minute, true, []string{"ok.test", "*.cdn.test", "p.test:8443"}).ID
	notoken := func(s, a string) *Decision { return e.Evaluate(req(s, a, "GET", "/", http.Header{}, "")) }
	if !notoken(open, "other.test:80").Allow {
		t.Fatal("open session: unknown host must pass")
	}
	if d := notoken(closed, "other.test:80"); d.Allow || d.Status != 403 {
		t.Fatalf("closed session: unknown host must be refused: %+v", d)
	}
	if !notoken(closed, "good.test:80").Allow {
		t.Fatal("closed session: host with a rule must pass")
	}
	for host, want := range map[string]bool{"ok.test:443": true, "ok.test": true, "x.cdn.test:443": true, "cdn.test:443": false, "p.test:8443": true, "p.test:443": false, "evil.test:443": false} {
		if got := e.BlindAllowed(allow, host); got != want {
			t.Errorf("BlindAllowed(%s) = %v, expected %v", host, got, want)
		}
	}
	if e.BlindAllowed(closed, "other.test:443") || !e.BlindAllowed(open, "other.test:443") {
		t.Fatal("blind tunnel: closed refuses, open accepts")
	}
	if d := e.Evaluate(req(closed, "good.test:80", "GET", "/", bearer(fake), "")); !d.Allow {
		t.Fatal("closed session: normal injection must work")
	}
}

// A session limited to other secrets does not inject the value: K's fake token is not recognized there.
func TestSessionScope(t *testing.T) {
	var buf bytes.Buffer
	e, _ := newEng(t, &buf)
	in := e.NewSessionScoped("t", time.Minute, false, nil, []string{"idK"}).ID
	out := e.NewSessionScoped("t", time.Minute, false, nil, []string{"idAutre"}).ID
	if d := e.Evaluate(req(in, "good.test:80", "GET", "/x", bearer(fake), "")); !d.Allow || len(d.Injections) != 1 {
		t.Fatalf("session portant K : %+v", d)
	}
	if d := e.Evaluate(req(out, "good.test:80", "GET", "/x", bearer(fake), "")); len(d.Injections) != 0 {
		t.Fatalf("K's value is injected in a session that does not carry it: %+v", d)
	}
	if d := e.Evaluate(req(e.NewSessionScoped("t", time.Minute, false, nil, []string{}).ID, "good.test:80", "GET", "/x", bearer(fake), "")); len(d.Injections) != 0 {
		t.Fatal("empty scope: no secret expected")
	}
}
