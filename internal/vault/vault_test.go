package vault

import (
	"bytes"
	"github.com/agentproto/consigne/internal/secmem"
	"os"
	"path/filepath"
	"testing"
)

func TestRoundTripAndWrongPassphrase(t *testing.T) {
	p := filepath.Join(t.TempDir(), "v.sbv")
	v, err := Create(p, []byte("test passphrase"), Meta{})
	if err != nil {
		t.Fatal(err)
	}
	c := &Content{Meta: Meta{FakeKey: "k"}, Values: map[string]*secmem.Buf{"A": secmem.FromBytes([]byte("TEST_CANARY_SECRET_vault_roundtrip"))}}
	if err := v.Save(c); err != nil {
		t.Fatal(err)
	}
	v.Lock()
	raw, _ := os.ReadFile(p)
	if bytes.Contains(raw, []byte("TEST_CANARY_SECRET")) {
		t.Fatal("clear-text value in the vault file")
	}
	if _, _, err := Open(p, []byte("wrong passphrase")); err != ErrBadPassphrase {
		t.Fatalf("expected ErrBadPassphrase, got %v", err)
	}
	v2, c2, err := Open(p, []byte("test passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	if string(c2.Values["A"].Bytes()) != "TEST_CANARY_SECRET_vault_roundtrip" {
		t.Fatal("value read back differs")
	}
	buf := c2.Values["A"]
	c2.Wipe()
	if buf.Bytes() != nil {
		t.Fatal("Wipe did not free the buffer")
	}
	v2.Lock()
	if v2.Unlocked() {
		t.Fatal("still unlocked")
	}
	// file tampering => authentication failure
	raw[len(raw)/2] ^= 1
	os.WriteFile(p, raw, 0o600)
	if _, _, err := Open(p, []byte("test passphrase")); err == nil {
		t.Fatal("altered file accepted")
	}
}

func TestSecmemWipe(t *testing.T) {
	b := secmem.FromBytes([]byte("TEST_CANARY_SECRET_wipe"))
	b.Wipe()
	if b.Bytes() != nil || b.Len() != 0 {
		t.Fatal("buffer still visible")
	}
}
