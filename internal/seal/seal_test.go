package seal

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type golden struct {
	Recipient, Ephemeral struct{ Pub, Priv string }
	IVHex                string `json:"iv_hex"`
	Plaintext, Sealed    string
}

func loadGolden(t *testing.T) golden {
	b, err := os.ReadFile("../../testdata/golden-seal.json")
	if err != nil {
		t.Fatal(err)
	}
	var g golden
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatal(err)
	}
	return g
}

// Vecteur réel de @agentproto/secrets : Go doit ouvrir l'enveloppe produite par TypeScript...
func TestGoldenUnsealTS(t *testing.T) {
	g := loadGolden(t)
	der, _ := base64.StdEncoding.DecodeString(g.Recipient.Priv)
	priv, err := PrivateFromDER(der)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := Unseal(g.Sealed, priv)
	if err != nil {
		t.Fatal(err)
	}
	defer pt.Wipe()
	if string(pt.Bytes()) != g.Plaintext {
		t.Fatalf("clair différent : %q", pt.Bytes())
	}
}

// ... et reproduire OCTET POUR OCTET la même enveloppe avec les mêmes entrées (éphémère et IV imposés).
func TestGoldenSealByteForByte(t *testing.T) {
	g := loadGolden(t)
	ed, _ := base64.StdEncoding.DecodeString(g.Ephemeral.Priv)
	eph, err := PrivateFromDER(ed)
	if err != nil {
		t.Fatal(err)
	}
	iv, _ := hex.DecodeString(g.IVHex)
	got, err := sealWith([]byte(g.Plaintext), g.Recipient.Pub, eph, iv)
	if err != nil {
		t.Fatal(err)
	}
	if got != g.Sealed {
		t.Fatalf("enveloppe Go ≠ enveloppe TypeScript\n go: %s\n ts: %s", got, g.Sealed)
	}
}

func TestRoundTripAndTamper(t *testing.T) {
	kp, _ := GenerateKeyPair()
	der, _ := base64.StdEncoding.DecodeString(kp.Private)
	priv, _ := PrivateFromDER(der)
	for _, p := range []string{"", "TEST_CANARY_SECRET_seal", strings.Repeat("é✓", 500)} {
		s, err := Seal([]byte(p), kp.Public)
		if err != nil {
			t.Fatal(err)
		}
		s2, _ := Seal([]byte(p), kp.Public)
		if s == s2 {
			t.Fatal("deux scellements identiques (éphémère/IV non aléatoires)")
		}
		out, err := Unseal(s, priv)
		if err != nil || string(out.Bytes()) != p {
			t.Fatalf("aller-retour : %v", err)
		}
	}
	s, _ := Seal([]byte("TEST_CANARY_SECRET_seal"), kp.Public)
	raw, _ := base64.StdEncoding.DecodeString(s)
	var env envelope
	json.Unmarshal(raw, &env)
	for name, mut := range map[string]func(e *envelope){
		"ct":  func(e *envelope) { e.CT = "AAAA" + e.CT[4:] },
		"tag": func(e *envelope) { e.Tag = "AAAA" + e.Tag[4:] },
		"iv":  func(e *envelope) { e.IV = "AAAA" + e.IV[4:] },
		"v":   func(e *envelope) { e.V = 2 },
		"alg": func(e *envelope) { e.Alg = "autre" },
	} {
		e := env
		mut(&e)
		j, _ := json.Marshal(e)
		if _, err := Unseal(base64.StdEncoding.EncodeToString(j), priv); err == nil {
			t.Errorf("enveloppe altérée (%s) acceptée", name)
		}
	}
	other, _ := GenerateKeyPair()
	od, _ := base64.StdEncoding.DecodeString(other.Private)
	op, _ := PrivateFromDER(od)
	if _, err := Unseal(s, op); err == nil {
		t.Error("mauvaise clé acceptée")
	}
	if _, err := Seal([]byte("x"), "pas-une-clé"); err == nil {
		t.Error("clé publique invalide acceptée")
	}
}
