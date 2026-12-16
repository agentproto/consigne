package admin

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agentproto/consigne/internal/audit"
	"github.com/agentproto/consigne/internal/engine"
	"github.com/agentproto/consigne/internal/model"
	"github.com/agentproto/consigne/internal/profiles"
)

func TestNameRe(t *testing.T) {
	for _, n := range []string{"a", "stripe/acme/test", "google/alice@example.com", "my_key-1", "a.b/c+d"} {
		if !nameRe(n) {
			t.Errorf("%q refusé", n)
		}
	}
	for _, n := range []string{"", "/a", "a/", "a//b", "a/../b", "..", ".", "a b", "a?b", "a\\b", "a%2Fb", "a~b", "é", strings.Repeat("a", 129)} {
		if nameRe(n) {
			t.Errorf("%q accepté", n)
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
	pass := []byte("passphrase de test 123")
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
		t.Fatalf("préfixe : %+v", got)
	}
	nr := rule0
	nr.Methods = nil
	nr.AllowedOrigins = []string{"https://api2.example.com"}
	um, err := k.UpdateRule("stripe/acme/test", nr, true)
	if err != nil || um.Fake != m.Fake || um.EnvVar != "STRIPE_API_KEY" || len(um.Rule.Methods) != 0 || um.Rule.AllowedOrigins[0] != "https://api2.example.com" {
		t.Fatalf("%+v %v", um, err)
	}
	if _, ok := k.E.Route(RouteKey("stripe/acme/test")); !ok {
		t.Fatal("route de relais absente")
	}
	bad := nr
	bad.AllowedOrigins = []string{"https://*"}
	if _, err := k.UpdateRule("stripe/acme/test", bad, true); err == nil {
		t.Fatal("joker dangereux accepté")
	}
	if _, err := k.UpdateRule("nope", nr, true); err == nil {
		t.Fatal("secret inconnu")
	}
	rm, err := k.Rotate("stripe/acme/test", []byte("sk_test_ffffffffffffffff"))
	if err != nil || rm.Fake != m.Fake || rm.EnvVar != "STRIPE_API_KEY" || rm.Rule.AllowedOrigins[0] != "https://api2.example.com" || len(rm.Rule.Methods) != 0 {
		t.Fatalf("%+v %v", rm, err)
	}
	if string(k.c.Values["stripe/acme/test"].Bytes()) != "sk_test_ffffffffffffffff" {
		t.Fatal("valeur non remplacée")
	}
	if _, err := k.Rotate("stripe/acme/test", []byte("court")); err == nil {
		t.Fatal("valeur courte acceptée")
	}
	if _, err := k.Rotate("nope", []byte("sk_test_ffffffffffffffff")); err == nil {
		t.Fatal("secret inconnu")
	}
	if len(k.List()) != 1 {
		t.Fatal("rotation ne doit pas dupliquer")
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
		t.Fatal("nombre de parties incorrect accepté")
	}
}

func TestRename(t *testing.T) {
	k := newCore(t)
	m, err := k.AddOpts("google/alice@example.com/password", []byte("correct horse battery"), rule0, AddOpts{Env: "GOOGLE_PASSWORD"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.AddOpts("other", []byte("0123456789abcdef"), rule0, AddOpts{}); err != nil {
		t.Fatal(err)
	}
	if _, err := k.CreateRequest("google/alice@example.com/password", []string{"POST"}, nil, "besoin", "test"); err != nil {
		t.Fatal(err)
	}
	if err := k.Rename("google/alice@example.com/password", "other"); err == nil || !strings.Contains(err.Error(), "existe") {
		t.Fatalf("écrasement : %v", err)
	}
	for _, bad := range []string{"", "/x", "a/../b", "a\x00b", "a\nb"} {
		if err := k.Rename("other", bad); err == nil {
			t.Errorf("%q accepté", bad)
		}
	}
	if err := k.Rename("nope", "x1"); err == nil {
		t.Fatal("source inconnue")
	}
	if err := k.Rename("google/alice@example.com/password", "google/alice@example.com/main"); err != nil {
		t.Fatal(err)
	}
	if len(k.ListPrefix("google/alice@example.com/password")) != 0 {
		t.Fatal("ancien nom présent")
	}
	got := k.ListPrefix("google/")
	if len(got) != 1 || got[0].Name != "google/alice@example.com/main" || got[0].Fake != m.Fake || got[0].EnvVar != "GOOGLE_PASSWORD" || got[0].Rule.AllowedOrigins[0] != rule0.AllowedOrigins[0] {
		t.Fatalf("%+v", got)
	}
	if string(k.c.Values["google/alice@example.com/main"].Bytes()) != "correct horse battery" || k.c.Values["google/alice@example.com/password"] != nil {
		t.Fatal("valeur non déplacée")
	}
	if _, ok := k.E.Route(RouteKey("google/alice@example.com/main")); !ok {
		t.Fatal("route")
	}
	if rs := k.ListRequests("pending"); len(rs) != 1 || rs[0].Secret != "google/alice@example.com/main" {
		t.Fatalf("demande : %+v", rs)
	}
	if lg := logBuf.String(); !strings.Contains(lg, "renommé") {
		t.Fatalf("journal : %s", lg)
	}
	if _, err := k.AddOpts("tiny", []byte("1234567"), rule0, AddOpts{}); err == nil {
		t.Fatal("valeur de 7 octets acceptée (minimum 8)")
	}
}

func TestAllowShort(t *testing.T) {
	k := newCore(t)
	if _, err := k.AddOpts("pin", []byte("1234"), rule0, AddOpts{}); err == nil || !strings.Contains(err.Error(), "--allow-short") {
		t.Fatalf("valeur courte acceptée sans option : %v", err)
	}
	if _, err := k.AddOpts("pin", []byte("1234567"), rule0, AddOpts{}); err == nil {
		t.Fatal("7 octets acceptés sans option")
	}
	if _, err := k.AddOpts("pin", []byte("12345678"), rule0, AddOpts{}); err != nil {
		t.Fatalf("8 octets refusés : %v", err)
	}
	r := rule0
	r.AllowShort = true
	if _, err := k.AddOpts("pin2", nil, r, AddOpts{}); err == nil {
		t.Fatal("valeur vide acceptée")
	}
	m, err := k.AddOpts("pin2", []byte("1234"), r, AddOpts{})
	if err != nil || !m.Rule.AllowShort {
		t.Fatalf("%+v %v", m, err)
	}
	if got := k.ListPrefix("pin2"); len(got) != 1 || !got[0].Rule.AllowShort {
		t.Fatal("règle non visible dans list")
	}
	if !strings.Contains(logBuf.String(), "--allow-short") {
		t.Fatalf("pas de trace au journal : %s", logBuf.String())
	}
	if _, err := k.Rotate("pin2", []byte("98765")); err != nil {
		t.Fatalf("rotation courte refusée : %v", err)
	}
	if _, err := k.Rotate("pin", []byte("123")); err == nil {
		t.Fatal("rotation courte acceptée sans option")
	}
	// retirer l'option
	nr := r
	nr.AllowShort = false
	if _, err := k.UpdateRule("pin2", nr, true); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Rotate("pin2", []byte("12")); err == nil {
		t.Fatal("option retirée mais valeur courte acceptée")
	}
}
