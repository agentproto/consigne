package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

// An old log (written before the label field existed) must still verify, and new lines must chain onto it.
func TestOldLogVerifies(t *testing.T) {
	prev := hex.EncodeToString(make([]byte, 32))
	var old bytes.Buffer
	for _, body := range []string{
		`{"t":"2026-01-01T00:00:00Z","session":"h:abc","result":"session","via":"agent","peer":"uid=501 pid=9","prev":"%P","hash":""}`,
		`{"t":"2026-01-01T00:00:01Z","result":"unlock","prev":"%P","hash":""}`,
	} {
		raw := strings.ReplaceAll(body, "%P", prev)
		sum := sha256.Sum256(append([]byte(prev), raw...))
		h := hex.EncodeToString(sum[:])
		old.WriteString(strings.Replace(raw, `"hash":""`, `"hash":"`+h+`"`, 1) + "\n")
		prev = h
	}
	if n, err := Verify(old.Bytes()); err != nil || n != 2 {
		t.Fatalf("old log: n=%d err=%v", n, err)
	}
	l := New(&old)
	l.SetPrev(prev)
	l.Record(Event{Result: "session", Session: "s1", Label: "agent-1"})
	if n, err := Verify(old.Bytes()); err != nil || n != 3 {
		t.Fatalf("mixed log: n=%d err=%v", n, err)
	}
}

func TestLabelSanitizedAndBounded(t *testing.T) {
	var b bytes.Buffer
	l := New(&b)
	l.Record(Event{Result: "session", Label: "a\n{\"x\":1}\r\x00\x1b[31m\u202e" + strings.Repeat("z", 500)})
	out := b.String()
	if strings.Count(out, "\n") != 1 {
		t.Fatalf("label broke the line: %q", out)
	}
	if n, err := Verify(b.Bytes()); err != nil || n != 1 {
		t.Fatalf("chain: %d %v", n, err)
	}
	if got := CleanLabel("a\n\x00b\u202ec" + strings.Repeat("z", 500)); len([]rune(got)) > MaxLabel || strings.ContainsAny(got, "\n\x00\u202e") {
		t.Fatalf("not clean: %q", got)
	}
}

func TestLabelFromSessionAndCanary(t *testing.T) {
	const canary = "CANARY-secret-value-123"
	var b bytes.Buffer
	l := New(&b)
	l.Labeler = func(id string) string {
		if id == "s1" {
			return "worker-7"
		}
		return ""
	}
	l.LabelGuard = func(s string) bool { return strings.Contains(s, canary) }
	l.Record(Event{Result: "allow", Session: "s1"})
	l.Record(Event{Result: "session", Label: "x " + canary + " y"})
	out := b.String()
	if !strings.Contains(out, `"label":"worker-7"`) {
		t.Fatalf("label from session missing: %s", out)
	}
	if strings.Contains(out, canary) || !strings.Contains(out, `"label":"[redacted]"`) {
		t.Fatalf("canary in log: %s", out)
	}
	if strings.Contains(out, `"session":"s1"`) {
		t.Fatal("session id in clear")
	}
}
