package faketoken

import (
	"strings"
	"testing"
)

func TestFormatPreserved(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	cases := map[string]string{
		"sk-ant-api03-": "sk-ant-api03-" + strings.Repeat("aB3_-xY7", 12) + "AA",
		"sk_test_":      "sk_test_" + strings.Repeat("aB3xY7zQ", 3),
		"ghp_":          "ghp_" + strings.Repeat("aB3xY7zQ9", 4),
		"AKIA":          "AKIAIOSFODNN7EXAMPLE",
		"":              strings.Repeat("Zz09", 10),
	}
	for pfx, real := range cases {
		f := New(key, "NOM", []byte(real))
		if !strings.HasPrefix(f, pfx) {
			t.Errorf("préfixe %q perdu : %s", pfx, f)
		}
		if len(f) != len(real) {
			t.Errorf("longueur %d != %d pour %q", len(f), len(real), pfx)
		}
		if f == real {
			t.Errorf("faux jeton identique à la vraie valeur")
		}
		for _, c := range []byte(f) {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
				t.Errorf("octet hors ASCII strict : %q dans %q", c, f)
			}
		}
		if New(key, "NOM", []byte(real)) != f {
			t.Errorf("non stable")
		}
		if New(key, "AUTRE", []byte(real)) == f {
			t.Errorf("deux noms, même faux jeton")
		}
	}
}
