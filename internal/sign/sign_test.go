package sign

import (
	"bytes"
	"crypto/hmac"
	crand "crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"github.com/agentproto/consigne/internal/secmem"
	"math/rand"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"testing"
)

func TestSHA1MatchesStdlib(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for n := 0; n < 300; n++ {
		a := make([]byte, n)
		b := make([]byte, n/3)
		r.Read(a)
		r.Read(b)
		want := sha1.Sum(append(append([]byte(nil), a...), b...))
		if got := sha1Hex(a, b); got != hex.EncodeToString(want[:]) {
			t.Fatalf("n=%d : %s != %x", n, got, want)
		}
	}
}

func TestHMACMatchesStdlib(t *testing.T) {
	r := rand.New(rand.NewSource(2))
	for _, kl := range []int{1, 20, 32, 44, 63, 64, 65, 100} {
		k := make([]byte, kl)
		d := make([]byte, 90)
		r.Read(k)
		r.Read(d)
		m := hmac.New(sha256.New, k)
		m.Write(d)
		o := hmacSHA256(k, d[:30], d[30:])
		if hex.EncodeToString(o.Bytes()) != hex.EncodeToString(m.Sum(nil)) {
			t.Fatalf("clé de %d o", kl)
		}
		o.Wipe()
	}
}

const exampleSecret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
const emptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func sec(s string) []byte { return secmem.FromBytes([]byte(s)).Bytes() }

// Clé de signature et signature de l'exemple de la documentation AWS (« Create a signed request », IAM ListUsers).
func TestAWSDocExampleIAM(t *testing.T) {
	h := http.Header{}
	h.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	h.Set("X-Amz-Date", "20150830T123600Z")
	a, ok := ParseAWSAuth("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=deadbeef")
	if !ok {
		t.Fatal("parse")
	}
	sig, sh, err := AWSSign(AWSIn{Method: "GET", Path: "/", RawQuery: "Action=ListUsers&Version=2010-05-08", Host: "iam.amazonaws.com", Header: h, AmzDate: "20150830T123600Z", Auth: a, PayloadHash: emptyHash, Secret: sec(exampleSecret)})
	if err != nil || sh != "content-type;host;x-amz-date" {
		t.Fatal(err, sh)
	}
	if want := "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"; sig != want {
		t.Fatalf("signature %s, attendu (doc AWS) %s", sig, want)
	}
}

// Vecteurs de la suite de tests officielle aws-sig-v4-test-suite (service « service », us-east-1, 20150830T123600Z).
func TestAWSOfficialSuite(t *testing.T) {
	cases := []struct {
		name, method, path, query string
		hdr                       map[string]string
		signed                    string
		payload                   string
		want                      string
	}{
		{"get-vanilla", "GET", "/", "", nil, "host;x-amz-date", emptyHash, "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"},
		{"post-vanilla", "POST", "/", "", nil, "host;x-amz-date", emptyHash, "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b"},
		{"get-vanilla-query-order-key-case", "GET", "/", "Param2=value2&Param1=value1", nil, "host;x-amz-date", emptyHash, "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500"},
	}
	for _, c := range cases {
		h := http.Header{}
		h.Set("X-Amz-Date", "20150830T123600Z")
		a, _ := ParseAWSAuth("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=" + c.signed + ", Signature=00")
		sig, _, err := AWSSign(AWSIn{Method: c.method, Path: c.path, RawQuery: c.query, Host: "example.amazonaws.com", Header: h, AmzDate: "20150830T123600Z", Auth: a, PayloadHash: c.payload, Secret: sec(exampleSecret)})
		if err != nil || sig != c.want {
			t.Errorf("%s : %s (%v), attendu %s", c.name, sig, err, c.want)
		}
	}
}

func TestAWSCanonicalization(t *testing.T) {
	if got := canonicalURI("/a/./b/../c//d/", "iam"); got != "/a/c/d/" {
		t.Error(got)
	}
	if got := canonicalURI("/ex%20ample/", "iam"); got != "/ex%2520ample/" { // double encodage hors S3
		t.Error(got)
	}
	if got := canonicalURI("/ex%20ample/", "s3"); got != "/ex%20ample/" {
		t.Error(got)
	}
	if got := canonicalQuery("b=2&a=%20x&a=1&c"); got != "a=%20x&a=1&b=2&c=" && got != "a=1&a=%20x&b=2&c=" {
		t.Error(got)
	}
	if got := canonicalQuery("b=2&a=%20x&a=1&c"); got != "a=%201&a=%20x" && got != "a=%20x&a=1&b=2&c=" {
		t.Logf("ordre : %s", got)
	}
}

func TestAWSSessionTokenIsSigned(t *testing.T) {
	h := http.Header{}
	h.Set("X-Amz-Date", "20150830T123600Z")
	h.Set("X-Amz-Security-Token", "FAKE")
	a, _ := ParseAWSAuth("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=00")
	in := AWSIn{Method: "GET", Path: "/", Host: "example.amazonaws.com", Header: h, AmzDate: "20150830T123600Z", Auth: a, PayloadHash: emptyHash, Secret: sec(exampleSecret), Token: sec("REALTOKEN")}
	s1, sh, _ := AWSSign(in)
	if sh != "host;x-amz-date;x-amz-security-token" {
		t.Fatal(sh)
	}
	in.Token = sec("OTHERTOKEN")
	if s2, _, _ := AWSSign(in); s1 == s2 {
		t.Fatal("la signature doit dépendre du jeton réel")
	}
}

// OVH : formule documentée, recoupée avec SHA-1 de la bibliothèque standard.
func TestOVH(t *testing.T) {
	as, ck := "TEST_CANARY_SECRET_ovh_as_0123456789ab", "TEST_CANARY_SECRET_ovh_ck_0123456789ab"
	body := []byte(`{"a":1}`)
	sum := sha1.Sum([]byte(as + "+" + ck + "+POST+https://eu.api.ovh.com/1.0/me/x?y=1+" + string(body) + "+1700000000"))
	want := "$1$" + hex.EncodeToString(sum[:])
	if got := OVH(sec(as), sec(ck), "POST", "https://eu.api.ovh.com/1.0/me/x?y=1", body, "1700000000"); got != want {
		t.Fatalf("%s != %s", got, want)
	}
}

// Les vraies clés n'entrent jamais dans le tas Go : on signe (AWS + OVH, avec jeton de session), puis on vide le tas dans un
// fichier et on cherche toute fenêtre de 12 octets de chaque secret. Témoin positif : le même secret copié dans le tas est trouvé.
func TestSecretsNeverReachGoHeap(t *testing.T) {
	mk := func(n int) *secmem.Buf { // valeur tirée au hasard, écrite directement dans secmem (jamais dans une chaîne Go)
		b := secmem.New(n)
		raw := make([]byte, n)
		crand.Read(raw)
		for i := range raw {
			b.Bytes()[i] = "abcdefghijklmnopqrstuvwxyz0123456789"[int(raw[i])%36]
			raw[i] = 0
		}
		return b
	}
	sk, tok, as, ck := mk(40), mk(60), mk(32), mk(32)
	h := http.Header{}
	h.Set("X-Amz-Date", "20150830T123600Z")
	a, _ := ParseAWSAuth("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=host;x-amz-date, Signature=00")
	for i := 0; i < 5; i++ {
		if _, _, err := AWSSign(AWSIn{Method: "GET", Path: "/", Host: "iam.amazonaws.com", Header: h, AmzDate: "20150830T123600Z", Auth: a, PayloadHash: emptyHash, Secret: sk.Bytes(), Token: tok.Bytes()}); err != nil {
			t.Fatal(err)
		}
		OVH(as.Bytes(), ck.Bytes(), "GET", "https://eu.api.ovh.com/1.0/me", nil, "1700000000")
	}
	runtime.GC()
	f, err := os.Create(filepath.Join(t.TempDir(), "heap.dump"))
	if err != nil {
		t.Fatal(err)
	}
	debug.WriteHeapDump(f.Fd())
	f.Close()
	dump, _ := os.ReadFile(f.Name())
	find := func(secret []byte) bool {
		for i := 0; i+12 <= len(secret); i++ {
			if bytes.Contains(dump, secret[i:i+12]) {
				return true
			}
		}
		return false
	}
	for name, s := range map[string]*secmem.Buf{"clé secrète AWS": sk, "jeton de session": tok, "secret d'application OVH": as, "clé de consommateur OVH": ck} {
		if find(s.Bytes()) {
			t.Errorf("%s : une partie de la valeur est dans le tas", name)
		}
	}
	// témoin positif : le détecteur voit une copie dans le tas
	canary := append([]byte(nil), sk.Bytes()...)
	runtime.GC()
	f2, _ := os.Create(filepath.Join(t.TempDir(), "heap2.dump"))
	debug.WriteHeapDump(f2.Fd())
	f2.Close()
	dump, _ = os.ReadFile(f2.Name())
	if !find(canary) {
		t.Fatal("détecteur invalide : copie témoin introuvable")
	}
	runtime.KeepAlive(canary)
	t.Logf("tas de %d octets examiné ; 4 secrets absents, témoin trouvé", len(dump))
}

func TestSecSHA256MatchesStdlib(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	for n := 0; n < 400; n++ {
		a := make([]byte, n)
		r.Read(a)
		want := sha256.Sum256(a)
		d := newSecSHA256()
		d.Write(a[:n/2])
		d.Write(a[n/2:])
		got := make([]byte, 32)
		d.Sum(got)
		if !bytes.Equal(got, want[:]) {
			t.Fatalf("n=%d : %x != %x", n, got, want)
		}
	}
}
