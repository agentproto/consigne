package execx

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseEntry(t *testing.T) {
	for _, e := range []string{"/usr/bin/adb:shell input text", "/usr/bin/adb", "/opt/x/tool:sub cmd", "/usr/bin/adb:shell input text {SECRET}",
		"/usr/bin/tool@sha256=" + strings.Repeat("a", 64) + ":x", "/bin/sh:./script.sh", "/usr/bin/python3:/opt/job.py"} {
		if _, err := ParseEntry(e); err != nil {
			t.Errorf("%q : %v", e, err)
		}
	}
	for _, e := range []string{"adb", "./adb", "/usr/bin/../bin/adb", "/usr/bin/adb\n", "/usr/bin/adb:shell {X}", "/usr/bin/adb:{SECRET} shell",
		"/usr/bin/t@sha256=zz", "/usr/bin/t@sha256=" + strings.Repeat("A", 64),
		// interpréteurs, y compris noms versionnés (le nom de base vu APRÈS résolution des liens)
		"/bin/sh", "/usr/bin/env", "/usr/bin/python3", "/opt/homebrew/opt/python@3.14/bin/python3.14", "/usr/bin/perl5.34.0", "/usr/local/bin/node22", "/usr/bin/ruby3.3",
		"/usr/bin/php8.3", "/usr/bin/curl", "/usr/bin/git", "/usr/bin/jq", "/usr/bin/sqlite3", "/usr/bin/vim", "/usr/bin/openssl", "/usr/bin/rev", "/usr/bin/tclsh8.6",
		// options d'évaluation de code
		"/bin/sh:-c echo", "/usr/bin/python3:-c print", "/usr/bin/perl:-e x", "/usr/bin/node:--eval x", "/usr/bin/php:-r x"} {
		if _, err := ParseEntry(e); err == nil {
			t.Errorf("%q accepté", e)
		}
	}
	if e, err := ParseEntry("/usr/bin/adb:shell input text {SECRET}"); err != nil || !e.Exact || len(e.Prefix) != 4 {
		t.Fatalf("%+v %v", e, err)
	}
}

func TestMatch(t *testing.T) {
	allow := []string{"/usr/bin/adb:shell input text"}
	for _, c := range []struct {
		args []string
		ok   bool
	}{
		{[]string{"shell", "input", "text", "{PWD}"}, true},
		{[]string{"shell", "input"}, false},
		{[]string{"shell", "rm", "-rf"}, false},
	} {
		if _, ok := Match(allow, "/usr/bin/adb", c.args, nil); ok != c.ok {
			t.Errorf("%v : %v", c.args, ok)
		}
	}
	if _, ok := Match(allow, "/tmp/adb", []string{"shell", "input", "text", "x"}, nil); ok {
		t.Fatal("autre chemin accepté")
	}
	if _, ok := Match([]string{"/usr/bin/tool"}, "/real/tool", []string{"x"}, func(string) string { return "/real/tool" }); !ok {
		t.Fatal("lien symbolique résolu refusé")
	}
	// préfixe exact : une seule position libre, le marqueur nu
	ex := []string{"/usr/bin/adb:shell input text {SECRET}"}
	for args, want := range map[string]bool{"shell input text {PWD}": true, "shell input text {PWD} ; echo {PWD}": false, "shell input text {PWD}x": false,
		"shell input text hello": false, "shell input text": false, "shell input text {PWD} extra": false, "shell input {PWD}": false} {
		if _, ok := Match(ex, "/usr/bin/adb", strings.Fields(args), nil); ok != want {
			t.Errorf("exact %q : %v", args, ok)
		}
	}
}

func TestSubstituteAndRedact(t *testing.T) {
	val := []byte("p@ss w'rd&1")
	args, n := Substitute([]string{"{PWD}", "text", "a={PWD}"}, map[string][]byte{"PWD": val})
	if args[0] != "{PWD}" || args[2] != "a=p@ss w'rd&1" || n["PWD"] != 1 {
		t.Fatalf("%q %v", args, n)
	}
	if Placeholders([]string{"c", "{PWD}", "x{PWD}y{PWD}"}, "PWD") != 3 {
		t.Fatal("compte")
	}
	out := "echo " + string(val) + " " + shellSingle(string(val)) + " q=%s p=" + "p%40ss%20w%27rd%261" + " adb=p@ss%sw'rd&1"
	got := string(Redact([]byte(out), [][]byte{val}))
	if strings.Contains(got, "p@ss") || strings.Contains(got, "w'rd") || strings.Contains(got, "p%40ss") || !strings.Contains(got, Mask) {
		t.Fatalf("fuite : %q", got)
	}
	for _, f := range Variants(val) {
		if r := string(Redact([]byte("<"+string(f)+">"), [][]byte{val})); r != "<"+Mask+">" {
			t.Errorf("forme %q -> %q", f, r)
		}
	}
}

// Les cas cités à la revue : concaténation base64, hex majuscule, base64 coupé en lignes, JSON ASCII, $'…', HTML, base32.
func TestRedactReviewCases(t *testing.T) {
	val := []byte("Tr0ub4dor&3-é/xyz")
	v := string(val)
	cases := map[string]string{
		"basic user:val":    "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("alice:"+v)),
		"basic u:val":       "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("u:"+v)),
		"basic utilisateur": "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("utilisateur:"+v+"\n")),
		"url-safe concat":   base64.RawURLEncoding.EncodeToString([]byte("zz:" + v)),
		"hex majuscule":     strings.ToUpper(strings.ToLower(hexOf(val))),
		"json ascii":        jsonASCII(v),
		"ansi-c":            ansiC(v),
		"html":              "<p>" + strings.ReplaceAll(v, "&", "&amp;") + "</p>",
		"base32":            "k=" + b32(val),
	}
	for name, in := range cases {
		out := string(Redact([]byte("sortie: "+in+" fin"), [][]byte{val}))
		if !strings.Contains(out, Mask) {
			t.Errorf("%s : non masqué : %q", name, out)
		}
		for _, frag := range []string{"Tr0ub4dor", "dHIwdWI0ZG9y"} {
			if strings.Contains(out, frag) {
				t.Errorf("%s : fragment %q dans %q", name, frag, out)
			}
		}
	}
	// base64 coupé en lignes de 64 : fail-closed, toute la sortie est masquée
	b := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 10) + v + strings.Repeat("y", 40)))
	wrapped := b[:20] + "\n" + b[20:40] + "\n" + b[40:]
	out := string(Redact([]byte(wrapped), [][]byte{val}))
	if strings.Contains(out, b[:20]) || !strings.Contains(out, Mask) {
		t.Fatalf("base64 multi-lignes : %q", out)
	}
	// sortie sans valeur : inchangée
	if string(Redact([]byte("rien à voir\nligne 2"), [][]byte{val})) != "rien à voir\nligne 2" {
		t.Fatal("sortie sans valeur modifiée")
	}
}

func TestCheckBinaryAndPin(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "b")
	os.WriteFile(f, []byte("x"), 0o755)
	os.Chmod(dir, 0o755)
	if err := CheckBinary(f); err != nil {
		t.Fatalf("binaire sain refusé : %v", err)
	}
	os.Chmod(f, 0o775)
	if err := CheckBinary(f); err == nil {
		t.Fatal("fichier modifiable par le groupe accepté")
	}
	os.Chmod(f, 0o755)
	os.Chmod(dir, 0o777)
	if err := CheckBinary(f); err == nil {
		t.Fatal("dossier modifiable par tous accepté")
	}
	os.Chmod(dir, 0o755)
	h1, _ := FileSHA256(f)
	os.WriteFile(f, []byte("y"), 0o755)
	if h2, _ := FileSHA256(f); h1 == h2 || len(h1) != 64 {
		t.Fatal("empreinte")
	}
}

func hexOf(b []byte) string { return hex.EncodeToString(b) }
func b32(b []byte) string   { return base32.StdEncoding.EncodeToString(b) }
