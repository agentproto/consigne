package admin

import (
	"strings"
	"testing"
)

func TestCleanText(t *testing.T) {
	got := cleanText("a\x1b[2J\x1b]0;x\x07 b\nc ‮ d​", 100)
	if strings.ContainsAny(got, "\x1b\x07\n‮​") {
		t.Fatalf("caractères de contrôle ou bidi conservés : %q", got)
	}
	if got != "a [2J ]0;x b c d" && !strings.HasPrefix(got, "a ") {
		t.Fatalf("%q", got)
	}
	if n := len([]rune(cleanText(strings.Repeat("é", 1000), 500))); n != 500 {
		t.Fatalf("borne : %d", n)
	}
}
