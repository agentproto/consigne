package engine

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"github.com/agentproto/consigne/internal/audit"
	"github.com/agentproto/consigne/internal/model"
	"github.com/agentproto/consigne/internal/profiles"
	"github.com/agentproto/consigne/internal/secmem"
	"github.com/agentproto/consigne/internal/sign"
	"net/http"
	"strings"
	"testing"
	"time"
)

func profEngine(t *testing.T, prof string, value string, fakes []string, mod func(*model.Rule)) (*Engine, string, *model.Secret) {
	p, _ := profiles.Get(prof)
	rule := p.Rule()
	if mod != nil {
		mod(&rule)
	}
	e := New(audit.New(&bytes.Buffer{}))
	e.Unknown = "closed"
	meta := model.SecretMeta{Name: "S", Fake: fakes[0], Rule: rule, Profile: prof, Sign: p.Sign}
	if p.Sign != "" {
		for i, f := range fakes {
			meta.Parts = append(meta.Parts, model.Part{Name: p.Parts[i].Name, Fake: f})
		}
	}
	v := []byte(value)
	s := &model.Secret{SecretMeta: meta, Value: secmem.FromBytes(v), Patterns: MakePatterns(v)}
	e.Install([]*model.Secret{s})
	return e, e.NewSession("t", time.Minute).ID, s
}

func rq(sess, scheme, auth, method, target string, h http.Header, body string) *Req {
	return &Req{Session: sess, Scheme: scheme, Authority: auth, Method: method, Target: target, Header: h, Body: []byte(body)}
}

// Chaque profil à jeton simple : origine, en-tête, méthodes et chemins exacts.
func TestSimpleProfilesExact(t *testing.T) {
	const real, fk = "TEST_CANARY_SECRET_profile_0123456789", "TEST_FAKE_TOKEN_profile_012345678901"
	type tc struct {
		prof, host, hdr, val      string
		okMethod, okPath, badMeth string
		badPath                   string
	}
	cases := []tc{
		{"anthropic", "api.anthropic.com:443", "X-Api-Key", fk, "POST", "/v1/messages", "DELETE", "/admin"},
		{"openai", "api.openai.com:443", "Authorization", "Bearer " + fk, "POST", "/v1/chat/completions", "PATCH", "/internal"},
		{"github", "api.github.com:443", "Authorization", "Bearer " + fk, "GET", "/user", "POST", ""},
		{"stripe", "api.stripe.com:443", "Authorization", "Bearer " + fk, "GET", "/v1/charges", "POST", ""},
		{"fireworks", "api.fireworks.ai:443", "Authorization", "Bearer " + fk, "POST", "/inference/v1/completions", "DELETE", "/other"},
		{"qonto", "thirdparty.qonto.com:443", "Authorization", "mylogin:" + fk, "GET", "/v2/organization", "POST", "/v1/x"},
	}
	for _, c := range cases {
		e, s, _ := profEngine(t, c.prof, real, []string{fk}, nil)
		h := http.Header{c.hdr: {c.val}}
		d := e.Evaluate(rq(s, "https", c.host, c.okMethod, c.okPath, h.Clone(), ""))
		if !d.Allow || len(d.Injections) != 1 || strings.Contains(d.Header.Get(c.hdr), real) || strings.Contains(d.Header.Get(c.hdr), fk) {
			t.Errorf("%s : cas nominal %+v", c.prof, d)
		}
		if d := e.Evaluate(rq(s, "https", c.host, c.badMeth, c.okPath, h.Clone(), "")); d.Allow {
			t.Errorf("%s : méthode %s doit être refusée", c.prof, c.badMeth)
		}
		if c.badPath != "" {
			if d := e.Evaluate(rq(s, "https", c.host, c.okMethod, c.badPath, h.Clone(), "")); d.Allow {
				t.Errorf("%s : chemin %s doit être refusé", c.prof, c.badPath)
			}
		}
		if d := e.Evaluate(rq(s, "https", "evil.example:443", c.okMethod, c.okPath, h.Clone(), "")); d.Allow {
			t.Errorf("%s : autre hôte doit être refusé", c.prof)
		}
		if d := e.Evaluate(rq(s, "https", strings.Replace(c.host, ":443", ".evil.test:443", 1), c.okMethod, c.okPath, h.Clone(), "")); d.Allow {
			t.Errorf("%s : suffixe d'hôte doit être refusé", c.prof)
		}
	}
}

func TestOriginWildcard(t *testing.T) {
	for host, want := range map[string]bool{"s3.eu-west-3.amazonaws.com:443": true, "b.s3.amazonaws.com:443": true, "amazonaws.com:443": false, "x.amazonaws.com.evil.test:443": false, "evilamazonaws.com:443": false, "s3.amazonaws.com:8443": false} {
		if got := OriginMatches("https://*.amazonaws.com", host); got != want {
			t.Errorf("%s : %v, attendu %v", host, got, want)
		}
	}
}

func awsReq(sess, host, fakeAK, extra string) *Req {
	h := http.Header{}
	h.Set("X-Amz-Date", "20150830T123600Z")
	h.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+fakeAK+"/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=00")
	h.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	return rq(sess, "https", host, "GET", "/?Action=ListUsers&Version=2010-05-08"+extra, h, "")
}

// Le courtier recalcule la signature : même résultat que la signature de l'exemple officiel AWS, sans que la vraie
// clé ni son identifiant n'apparaissent dans l'en-tête (marqueur à la place de l'identifiant).
func TestAWSResign(t *testing.T) {
	const ak, sk, fak, fsk = "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "AKIATESTFAKEFAKE0000", "TEST_FAKE_SECRET_KEY_0123456789abcdefghijkl"
	e, s, _ := profEngine(t, "aws", ak+":"+sk, []string{fak, fsk}, nil)
	d := e.Evaluate(awsReq(s, "iam.amazonaws.com:443", fak, ""))
	if !d.Allow || len(d.Injections) != 1 || d.Injections[0].Scheme != "part" || d.Injections[0].Part != 0 {
		t.Fatalf("%+v", d)
	}
	auth := d.Header.Get("Authorization")
	if strings.Contains(auth, ak) || strings.Contains(auth, sk) || strings.Contains(auth, fak) || !strings.Contains(auth, d.Injections[0].Placeholder+"/20150830/us-east-1/iam/aws4_request") {
		t.Fatalf("en-tête : %s", auth)
	}
	if want := "Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"; !strings.HasSuffix(auth, want) {
		t.Fatalf("signature ≠ exemple AWS : %s", auth)
	}
	// refus : méthode d'écriture, hôte hors *.amazonaws.com, fausse clé secrète ailleurs, corps en flux, date absente
	post := awsReq(s, "iam.amazonaws.com:443", fak, "")
	post.Method = "POST"
	bad := map[string]*Req{"POST": post, "hôte": awsReq(s, "iam.amazonaws.com.evil.test:443", fak, "")}
	leak := awsReq(s, "iam.amazonaws.com:443", fak, "&k="+fsk)
	bad["fausse clé secrète en requête"] = leak
	stream := awsReq(s, "iam.amazonaws.com:443", fak, "")
	stream.Header.Set("X-Amz-Content-Sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD")
	bad["aws-chunked"] = stream
	nodate := awsReq(s, "iam.amazonaws.com:443", fak, "")
	nodate.Header.Del("X-Amz-Date")
	bad["sans X-Amz-Date"] = nodate
	for n, r := range bad {
		if d := e.Evaluate(r); d.Allow {
			t.Errorf("%s : doit être refusé", n)
		}
	}
	// autre identifiant que le faux : pas de ce secret -> pas de signature (hôte avec règle, session fermée : laissé passer sans injection)
	other := awsReq(s, "iam.amazonaws.com:443", "AKIAOTHERKEY00000000", "")
	if d := e.Evaluate(other); d.Allow && len(d.Injections) != 0 {
		t.Error("un autre identifiant ne doit rien déclencher")
	}
}

func TestAWSSessionTokenPlaceholder(t *testing.T) {
	const fak, fsk, ftok = "AKIATESTFAKEFAKE0000", "TEST_FAKE_SECRET_KEY_0123456789abcdefghijkl", "TEST_FAKE_SESSION_TOKEN_0123456789"
	e, s, _ := profEngine(t, "aws", "AKIDEXAMPLE:"+"wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"+":TEST_REAL_SESSION_TOKEN_abcdef", []string{fak, fsk, ftok}, nil)
	r := awsReq(s, "iam.amazonaws.com:443", fak, "")
	r.Header.Set("X-Amz-Security-Token", ftok)
	d := e.Evaluate(r)
	if !d.Allow || len(d.Injections) != 2 || d.Header.Get("X-Amz-Security-Token") != d.Injections[1].Placeholder || strings.Contains(d.Header.Get("X-Amz-Security-Token"), "REAL") {
		t.Fatalf("%+v", d)
	}
	if !strings.Contains(d.Header.Get("Authorization"), "SignedHeaders=content-type;host;x-amz-date;x-amz-security-token") {
		t.Fatal(d.Header.Get("Authorization"))
	}
}

func TestOVHResign(t *testing.T) {
	const ak, as, ck = "TESTAPPKEY123456", "TEST_CANARY_SECRET_AS_0123456789abcdef", "TEST_CANARY_SECRET_CK_0123456789abcdef"
	fakes := []string{"FAKEAPPKEY123456", "FAKE_AS_0123456789abcdefghijklmnopq", "FAKE_CK_0123456789abcdefghijklmnopq"}
	e, s, _ := profEngine(t, "ovh", ak+":"+as+":"+ck, fakes, nil)
	h := http.Header{"X-Ovh-Application": {fakes[0]}, "X-Ovh-Consumer": {fakes[2]}, "X-Ovh-Timestamp": {"1700000000"}, "X-Ovh-Signature": {"$1$agentsignature"}}
	d := e.Evaluate(rq(s, "https", "eu.api.ovh.com:443", "GET", "/1.0/me?x=1", h, ""))
	if !d.Allow || len(d.Injections) != 2 {
		t.Fatalf("%+v", d)
	}
	sum := sha1.Sum([]byte(as + "+" + ck + "+GET+https://eu.api.ovh.com/1.0/me?x=1++1700000000"))
	if got, want := d.Header.Get("X-Ovh-Signature"), "$1$"+hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("signature %s, attendu %s", got, want)
	}
	if v := d.Header.Get("X-Ovh-Application") + d.Header.Get("X-Ovh-Consumer"); strings.Contains(v, ak) || strings.Contains(v, ck) {
		t.Fatal("identifiants réels dans l'en-tête")
	}
	h2 := h.Clone()
	h2.Del("X-Ovh-Consumer")
	if d := e.Evaluate(rq(s, "https", "eu.api.ovh.com:443", "GET", "/1.0/me", h2, "")); d.Allow {
		t.Error("consumer manquant : refus attendu")
	}
	if d := e.Evaluate(rq(s, "https", "eu.api.ovh.com:443", "POST", "/1.0/me", h.Clone(), "{}")); d.Allow {
		t.Error("POST : refus attendu (GET seulement)")
	}
	_ = sign.OVH
}
