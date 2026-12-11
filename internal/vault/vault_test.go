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
	v, err := Create(p, []byte("phrase de passe de test"), Meta{})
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
		t.Fatal("valeur en clair dans le fichier du coffre")
	}
	if _, _, err := Open(p, []byte("mauvaise phrase de passe")); err != ErrBadPassphrase {
		t.Fatalf("attendu ErrBadPassphrase, obtenu %v", err)
	}
	v2, c2, err := Open(p, []byte("phrase de passe de test"))
	if err != nil {
		t.Fatal(err)
	}
	if string(c2.Values["A"].Bytes()) != "TEST_CANARY_SECRET_vault_roundtrip" {
		t.Fatal("valeur relue différente")
	}
	buf := c2.Values["A"]
	c2.Wipe()
	if buf.Bytes() != nil {
		t.Fatal("Wipe n'a pas libéré le tampon")
	}
	v2.Lock()
	if v2.Unlocked() {
		t.Fatal("encore déverrouillé")
	}
	// altération du fichier => échec d'authentification
	raw[len(raw)/2] ^= 1
	os.WriteFile(p, raw, 0o600)
	if _, _, err := Open(p, []byte("phrase de passe de test")); err == nil {
		t.Fatal("fichier altéré accepté")
	}
}

func TestSecmemWipe(t *testing.T) {
	b := secmem.FromBytes([]byte("TEST_CANARY_SECRET_wipe"))
	b.Wipe()
	if b.Bytes() != nil || b.Len() != 0 {
		t.Fatal("tampon encore visible")
	}
}
