package admin

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agentproto/consigne/internal/audit"
	"github.com/agentproto/consigne/internal/engine"
	"github.com/agentproto/consigne/internal/model"
	"github.com/agentproto/consigne/internal/profiles"
	"github.com/agentproto/consigne/internal/seal"
)

func TestNameRe(t *testing.T) {
	for _, n := range []string{"a", "stripe/acme/test", "google/alice@example.com", "my_key-1", "a.b/c+d"} {
		if !nameRe(n) {
			t.Errorf("%q refused", n)
		}
	}
	for _, n := range []string{"", "/a", "a/", "a//b", "a/../b", "..", ".", "a b", "a?b", "a\\b", "a%2Fb", "a~b", "é", strings.Repeat("a", 129)} {
		if nameRe(n) {
			t.Errorf("%q accepted", n)
		}
	}
	if RouteKey("Stripe/Acme/Test") != "stripe~acme~test" {
		t.Fatal(RouteKey("Stripe/Acme/Test"))
	}
}

var logBuf = &bytes.Buffer{}

func newCore(t *testing.T) *Core {
	logBuf.Reset()
	t.Helper()
	dir := t.TempDir()
	pass := []byte("test passphrase 123")
	if err := Init(dir, pass); err != nil {
		t.Fatal(err)
	}
	// audit goes to both logBuf (for tests that inspect it) and the on-disk file
	// (for console/log features that read the file).
	f, err := os.OpenFile(filepath.Join(dir, "audit.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	k := &Core{Dir: dir, E: engine.New(audit.New(io.MultiWriter(logBuf, f)))}
	if err := k.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(k.Lock)
	return k
}

var rule0 = model.Rule{AllowedOrigins: []string{"https://api.example.com"}, Methods: []string{"GET"}, Locations: []model.Location{{Type: "header", Name: "authorization", Scheme: "bearer"}}, MaxOccurrences: 1}

func TestUpdateRuleAndRotate(t *testing.T) {
	k := newCore(t)
	m, err := k.AddOpts("stripe/acme/test", []byte("sk_test_0123456789abcdef"), rule0, AddOpts{Env: "STRIPE_API_KEY"})
	if err != nil {
		t.Fatal(err)
	}
	if got := k.ListPrefix("stripe/"); len(got) != 1 || len(k.ListPrefix("google/")) != 0 {
		t.Fatalf("prefix: %+v", got)
	}
	nr := rule0
	nr.Methods = nil
	nr.AllowedOrigins = []string{"https://api2.example.com"}
	um, err := k.UpdateRule("stripe/acme/test", nr, true)
	if err != nil || um.Fake != m.Fake || um.EnvVar != "STRIPE_API_KEY" || len(um.Rule.Methods) != 0 || um.Rule.AllowedOrigins[0] != "https://api2.example.com" {
		t.Fatalf("%+v %v", um, err)
	}
	if _, ok := k.E.Route(RouteKey("stripe/acme/test")); !ok {
		t.Fatal("relay route missing")
	}
	bad := nr
	bad.AllowedOrigins = []string{"https://*"}
	if _, err := k.UpdateRule("stripe/acme/test", bad, true); err == nil {
		t.Fatal("dangerous wildcard accepted")
	}
	if _, err := k.UpdateRule("nope", nr, true); err == nil {
		t.Fatal("unknown secret")
	}
	rm, err := k.Rotate("stripe/acme/test", []byte("sk_test_ffffffffffffffff"))
	if err != nil || rm.Fake != m.Fake || rm.EnvVar != "STRIPE_API_KEY" || rm.Rule.AllowedOrigins[0] != "https://api2.example.com" || len(rm.Rule.Methods) != 0 {
		t.Fatalf("%+v %v", rm, err)
	}
	if string(k.c.Values["stripe/acme/test"].Bytes()) != "sk_test_ffffffffffffffff" {
		t.Fatal("value not replaced")
	}
	if _, err := k.Rotate("stripe/acme/test", []byte("short")); err == nil {
		t.Fatal("short value accepted")
	}
	if _, err := k.Rotate("nope", []byte("sk_test_ffffffffffffffff")); err == nil {
		t.Fatal("unknown secret")
	}
	if len(k.List()) != 1 {
		t.Fatal("rotation must not duplicate")
	}
}

func TestUserProfileInAdd(t *testing.T) {
	k := newCore(t)
	err := profiles.SaveUser(k.Dir, profiles.Profile{Name: "acme-api", Origins: []string{"https://api.example.com"}, Methods: []string{"GET"},
		Locations: []model.Location{{Type: "header", Name: "x-api-key", Scheme: "raw"}}, Env: "ACME_API_KEY", FakePrefixes: []string{"ak_"}})
	if err != nil {
		t.Fatal(err)
	}
	m, err := k.AddOpts("acme/prod", []byte("ak_0123456789abcdef"), rule0, AddOpts{Profile: "acme-api"})
	if err != nil || m.EnvVar != "ACME_API_KEY" || !strings.HasPrefix(m.Fake, "ak_") {
		t.Fatalf("%+v %v", m, err)
	}
}

func TestRotateSigned(t *testing.T) {
	k := newCore(t)
	r := model.Rule{AllowedOrigins: []string{"https://*.amazonaws.com"}, Methods: []string{"GET"}, MaxOccurrences: 1}
	m, err := k.AddOpts("aws/acme/prod", []byte("AKIA0123456789ABCDEF:secretsecretsecret1234"), r, AddOpts{Profile: "aws"})
	if err != nil || len(m.Parts) != 2 {
		t.Fatalf("%+v %v", m, err)
	}
	rm, err := k.Rotate("aws/acme/prod", []byte("AKIA0123456789ZZZZZZ:othersecretothersecret99:sessiontokenvalue123"))
	if err != nil || len(rm.Parts) != 3 || rm.Sign != m.Sign {
		t.Fatalf("%+v %v", rm, err)
	}
	if _, err := k.Rotate("aws/acme/prod", []byte("onlyonepartvalue1")); err == nil {
		t.Fatal("incorrect number of parts accepted")
	}
}

func TestRename(t *testing.T) {
	k := newCore(t)
	m, err := k.AddOpts("google/alice/password", []byte("correct horse battery"), rule0, AddOpts{Env: "GOOGLE_PASSWORD"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.AddOpts("other", []byte("0123456789abcdef"), rule0, AddOpts{}); err != nil {
		t.Fatal(err)
	}
	if _, err := k.CreateRequest("google/alice/password", []string{"POST"}, nil, "need", "test"); err != nil {
		t.Fatal(err)
	}
	if err := k.Rename("google/alice/password", "other"); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("overwrite: %v", err)
	}
	for _, bad := range []string{"", "/x", "a/../b", "a\x00b", "a\nb"} {
		if err := k.Rename("other", bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if err := k.Rename("nope", "x1"); err == nil {
		t.Fatal("unknown source")
	}
	if err := k.Rename("google/alice/password", "google/alice/main"); err != nil {
		t.Fatal(err)
	}
	if len(k.ListPrefix("google/alice/password")) != 0 {
		t.Fatal("old name present")
	}
	got := k.ListPrefix("google/")
	if len(got) != 1 || got[0].Name != "google/alice/main" || got[0].Fake != m.Fake || got[0].EnvVar != "GOOGLE_PASSWORD" || got[0].Rule.AllowedOrigins[0] != rule0.AllowedOrigins[0] {
		t.Fatalf("%+v", got)
	}
	if string(k.c.Values["google/alice/main"].Bytes()) != "correct horse battery" || k.c.Values["google/alice/password"] != nil {
		t.Fatal("value not moved")
	}
	if _, ok := k.E.Route(RouteKey("google/alice/main")); !ok {
		t.Fatal("route")
	}
	if rs := k.ListRequests("pending"); len(rs) != 1 || rs[0].Secret != "google/alice/main" {
		t.Fatalf("request: %+v", rs)
	}
	if lg := logBuf.String(); !strings.Contains(lg, "renamed") {
		t.Fatalf("log: %s", lg)
	}
	if _, err := k.AddOpts("tiny", []byte("1234567"), rule0, AddOpts{}); err == nil {
		t.Fatal("7-byte value accepted (minimum 8)")
	}
}

func TestAllowShort(t *testing.T) {
	k := newCore(t)
	if _, err := k.AddOpts("pin", []byte("1234"), rule0, AddOpts{}); err == nil || !strings.Contains(err.Error(), "--allow-short") {
		t.Fatalf("short value accepted without option: %v", err)
	}
	if _, err := k.AddOpts("pin", []byte("1234567"), rule0, AddOpts{}); err == nil {
		t.Fatal("7 bytes accepted without option")
	}
	if _, err := k.AddOpts("pin", []byte("12345678"), rule0, AddOpts{}); err != nil {
		t.Fatalf("8 bytes refused: %v", err)
	}
	r := rule0
	r.AllowShort = true
	if _, err := k.AddOpts("pin2", nil, r, AddOpts{}); err == nil {
		t.Fatal("empty value accepted")
	}
	m, err := k.AddOpts("pin2", []byte("1234"), r, AddOpts{})
	if err != nil || !m.Rule.AllowShort {
		t.Fatalf("%+v %v", m, err)
	}
	if got := k.ListPrefix("pin2"); len(got) != 1 || !got[0].Rule.AllowShort {
		t.Fatal("rule not visible in list")
	}
	if !strings.Contains(logBuf.String(), "--allow-short") {
		t.Fatalf("no trace in the log: %s", logBuf.String())
	}
	if _, err := k.Rotate("pin2", []byte("98765")); err != nil {
		t.Fatalf("short rotation refused: %v", err)
	}
	if _, err := k.Rotate("pin", []byte("123")); err == nil {
		t.Fatal("short rotation accepted without option")
	}
	// retirer l'option
	nr := r
	nr.AllowShort = false
	if _, err := k.UpdateRule("pin2", nr, true); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Rotate("pin2", []byte("12")); err == nil {
		t.Fatal("option removed but short value accepted")
	}
}

// readValue is a test-only read of a stored secret value.
func (k *Core) testValue(name string) string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return string(k.c.Values[name].Bytes())
}

func TestAddRefusesExistingName(t *testing.T) {
	k := newCore(t)
	orig := []byte("sk_test_original_000111")
	m, err := k.AddOpts("dup/one", orig, rule0, AddOpts{Env: "DUP_KEY"})
	if err != nil {
		t.Fatal(err)
	}
	logBuf.Reset()
	if _, err := k.AddOpts("dup/one", []byte("sk_test_attacker_999888"), rule0, AddOpts{}); err == nil || !errors.Is(err, errSecretExists) {
		t.Fatalf("add on an existing name must be refused, got %v", err)
	}
	if _, err := k.Add("dup/one", []byte("sk_test_attacker_999888"), rule0, ""); err == nil {
		t.Fatal("Add must refuse too")
	}
	if got := k.testValue("dup/one"); got != string(orig) {
		t.Fatal("value changed by a refused add")
	}
	if l := k.List(); len(l) != 1 || l[0].Fake != m.Fake || l[0].EnvVar != "DUP_KEY" {
		t.Fatalf("metadata changed: %+v", l)
	}
	log := logBuf.String()
	if !strings.Contains(log, "add refused") || !strings.Contains(log, "dup/one") {
		t.Fatalf("audit record missing: %s", log)
	}
	if strings.Contains(log, "attacker") || strings.Contains(log, "original") {
		t.Fatal("a value leaked into the audit log")
	}
	// rotate remains the explicit replace path
	if _, err := k.Rotate("dup/one", []byte("sk_test_rotated_444555")); err != nil {
		t.Fatal(err)
	}
	if got := k.testValue("dup/one"); got != "sk_test_rotated_444555" {
		t.Fatal("rotate did not replace the value")
	}
}

func TestImportRefusesExistingName(t *testing.T) {
	k := newCore(t)
	if _, err := k.AddOpts("dup/two", []byte("sk_test_original_000111"), rule0, AddOpts{}); err != nil {
		t.Fatal(err)
	}
	pub, _, err := k.SealPublic()
	if err != nil {
		t.Fatal(err)
	}
	env, err := seal.Seal([]byte("sk_test_sealed_777666"), pub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Import("dup/two", env, rule0, ""); !errors.Is(err, errSecretExists) {
		t.Fatalf("import must refuse an existing name, got %v", err)
	}
	if k.testValue("dup/two") != "sk_test_original_000111" {
		t.Fatal("value changed")
	}
}

// migrate-env applies each group with POST /v1/secrets/NAME: a name already in the vault must be refused.
func TestAdminRouteAddRefusesExisting(t *testing.T) {
	k := newCore(t)
	rj, _ := json.Marshal(rule0)
	post := func(name, val string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/v1/secrets/"+name, strings.NewReader(val))
		req.Header.Set("X-Rule", base64.StdEncoding.EncodeToString(rj))
		rr := httptest.NewRecorder()
		k.Handler().ServeHTTP(rr, req)
		return rr
	}
	if rr := post("AWS", "first_value_00001"); rr.Code != 200 {
		t.Fatalf("first add: %d %s", rr.Code, rr.Body)
	}
	rr := post("AWS", "second_value_0002")
	if rr.Code != 400 || !strings.Contains(rr.Body.String(), "already exists") {
		t.Fatalf("second add must be refused: %d %s", rr.Code, rr.Body)
	}
	if k.testValue("AWS") != "first_value_00001" {
		t.Fatal("value replaced through the admin route")
	}
}
