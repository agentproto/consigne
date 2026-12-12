package profiles

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/agentproto/consigne/internal/model"
)

func sample() Profile {
	return Profile{Name: "acme-api", Title: "Acme", Origins: []string{"https://api.example.com"}, Methods: []string{"GET", "HEAD"},
		PathPrefixes: []string{"/v1/"}, Locations: []model.Location{{Type: "header", Name: "authorization", Scheme: "bearer"}},
		Env: "ACME_API_KEY", FakePrefixes: []string{"ak_"}, Note: "exemple"}
}

func TestSaveLoadMerge(t *testing.T) {
	dir := t.TempDir()
	if err := SaveUser(dir, sample()); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(filepath.Join(Dir(dir), "acme-api.json"))
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("droits fichier %v", st.Mode().Perm())
		}
		sd, _ := os.Stat(Dir(dir))
		if sd.Mode().Perm() != 0o700 {
			t.Fatalf("droits dossier %v", sd.Mode().Perm())
		}
	}
	p, ok := GetIn(dir, "acme-api")
	if !ok || p.Source != SourceUser || p.Env != "ACME_API_KEY" {
		t.Fatalf("%+v %v", p, ok)
	}
	if b, ok := GetIn(dir, "stripe"); !ok || b.Source != SourceBuiltin {
		t.Fatal("intégré absent")
	}
	if _, ok := Get("acme-api"); ok {
		t.Fatal("Get ne doit voir que l'intégré")
	}
	n := len(AllIn(dir))
	if n != len(Builtin())+1 {
		t.Fatalf("fusion : %d", n)
	}
	// surcharge d'un intégré : même nombre, source user, position conservée
	o := sample()
	o.Name = "stripe"
	if err := SaveUser(dir, o); err != nil {
		t.Fatal(err)
	}
	all := AllIn(dir)
	if len(all) != n {
		t.Fatalf("surcharge : %d", len(all))
	}
	s, _ := GetIn(dir, "stripe")
	if s.Source != SourceUser || s.Origins[0] != "https://api.example.com" {
		t.Fatalf("%+v", s)
	}
	if err := RemoveUser(dir, "stripe"); err != nil {
		t.Fatal(err)
	}
	if s, _ := GetIn(dir, "stripe"); s.Source != SourceBuiltin {
		t.Fatal("l'intégré doit revenir")
	}
	if err := RemoveUser(dir, "stripe"); err != ErrNotFound {
		t.Fatalf("%v", err)
	}
}

func TestValidate(t *testing.T) {
	bad := map[string]func(*Profile){
		"nom":           func(p *Profile) { p.Name = "../etc" },
		"nom majuscule": func(p *Profile) { p.Name = "Acme" },
		"http":          func(p *Profile) { p.Origins = []string{"http://api.example.com"} },
		"joker seul":    func(p *Profile) { p.Origins = []string{"https://*"} },
		"joker tld":     func(p *Profile) { p.Origins = []string{"https://*.com"} },
		"joker milieu":  func(p *Profile) { p.Origins = []string{"https://api.*.example.com"} },
		"chemin":        func(p *Profile) { p.Origins = []string{"https://api.example.com/x"} },
		"userinfo":      func(p *Profile) { p.Origins = []string{"https://a@evil.example.com"} },
		"sans origine":  func(p *Profile) { p.Origins = nil },
		"méthode":       func(p *Profile) { p.Methods = []string{"FETCH"} },
		"préfixe":       func(p *Profile) { p.PathPrefixes = []string{"v1"} },
		"emplacement":   func(p *Profile) { p.Locations = []model.Location{{Type: "header", Name: "a b", Scheme: "raw"}} },
		"schéma":        func(p *Profile) { p.Locations[0].Scheme = "token" },
		"sans empl.":    func(p *Profile) { p.Locations = nil },
		"env":           func(p *Profile) { p.Env = "acme key" },
		"env minuscule": func(p *Profile) { p.Env = "acme_key" },
		"faux préfixe":  func(p *Profile) { p.FakePrefixes = []string{"a b"} },
		"note":          func(p *Profile) { p.Note = "a\x1b[2J" },
	}
	for n, f := range bad {
		p := sample()
		f(&p)
		if err := p.Validate(); err == nil {
			t.Errorf("%s : accepté", n)
		}
	}
	for _, o := range []string{"https://api.example.com", "https://api.example.com:8443", "https://*.example.com"} {
		p := sample()
		p.Origins = []string{o}
		if err := p.Validate(); err != nil {
			t.Errorf("%s : %v", o, err)
		}
	}
	if err := SaveUser(t.TempDir(), Profile{Name: "x"}); err == nil || !strings.Contains(err.Error(), "origine") {
		t.Fatalf("%v", err)
	}
}

func TestListIgnoresBrokenFiles(t *testing.T) {
	dir := t.TempDir()
	SaveUser(dir, sample())
	os.WriteFile(filepath.Join(Dir(dir), "junk.json"), []byte("{"), 0o600)
	os.WriteFile(filepath.Join(Dir(dir), "wrong.json"), []byte(`{"name":"other","origins":["https://a.example.com"]}`), 0o600)
	os.WriteFile(filepath.Join(Dir(dir), "http.json"), []byte(`{"name":"http","origins":["http://a.example.com"],"locations":[{"type":"header","name":"x","scheme":"raw"}]}`), 0o600)
	us, _ := ListUser(dir)
	if len(us) != 1 || us[0].Name != "acme-api" {
		t.Fatalf("%+v", us)
	}
}
