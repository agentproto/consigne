package execx

import (
	"strings"
	"testing"
)

func TestParseAllow(t *testing.T) {
	for _, e := range []string{"/usr/bin/adb:shell input text", "/usr/bin/adb", "/opt/x/tool:sub cmd"} {
		if _, _, err := ParseAllow(e); err != nil {
			t.Errorf("%q : %v", e, err)
		}
	}
	for _, e := range []string{"adb", "./adb", "/usr/bin/../bin/adb", "/bin/sh", "/usr/bin/env", "/usr/bin/python3", "/usr/bin/adb:shell {X}", "/usr/bin/adb\n"} {
		if _, _, err := ParseAllow(e); err == nil {
			t.Errorf("%q accepté", e)
		}
	}
	if _, _, err := ParseAllow("/bin/sh:-c echo"); err != nil {
		t.Errorf("interpréteur avec préfixe précis refusé : %v", err)
	}
}

func TestAllowed(t *testing.T) {
	allow := []string{"/usr/bin/adb:shell input text"}
	if Allowed(allow, "/usr/bin/adb", []string{"shell", "input"}, nil) {
		t.Fatal("préfixe incomplet accepté")
	}
	if !Allowed(allow, "/usr/bin/adb", []string{"shell", "input", "text", "{PWD}"}, nil) {
		t.Fatal("refusé")
	}
	if Allowed(allow, "/usr/bin/adb", []string{"shell", "rm", "-rf"}, nil) {
		t.Fatal("autre sous-commande acceptée")
	}
	if Allowed(allow, "/tmp/adb", []string{"shell", "input", "text", "x"}, nil) {
		t.Fatal("autre chemin accepté")
	}
	if !Allowed([]string{"/usr/bin/tool"}, "/real/tool", []string{"x"}, func(string) string { return "/real/tool" }) {
		t.Fatal("lien symbolique résolu refusé")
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
