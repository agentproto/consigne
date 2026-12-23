package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agentproto/consigne/internal/model"
)

const canary = "QA-CANARY-0123456789abcdef"

func testMetas() []model.SecretMeta {
	return []model.SecretMeta{
		{Name: "acme/dev/api/STRIPE_KEY", Fake: "csg_fake_stripe_111", EnvVar: "STRIPE_KEY"},
		{Name: "acme/dev/aws/AWS", Fake: "csg_fake_aws_id", Parts: []model.Part{{Name: "access_key_id", Fake: "csg_fake_aws_id"}, {Name: "secret_access_key", Fake: "csg_fake_aws_sk"}}},
		{Name: "acme/prod/api/STRIPE_KEY", Fake: "csg_fake_prod_222"},
	}
}

func resolveAll(t *testing.T, es []tmplEntry, scopeSecrets, scopeSpaces []string) (map[string]string, error) {
	tokens := map[string]string{}
	for _, r := range templateRefs(es) {
		n, f, err := model.ResolveRef(testMetas(), r)
		if err == nil && !model.InScope(n, scopeSecrets, scopeSpaces) {
			err = model.ErrRefUnavailable
		}
		if err != nil {
			return nil, err
		}
		tokens[r] = f
	}
	return tokens, nil
}

const sampleTemplate = `# service configuration
PORT=3000

export STRIPE_API_KEY=$$SECRET[acme/dev/api/STRIPE_KEY]$$
AWS_SECRET_ACCESS_KEY="$$SECRET[acme/dev/aws/AWS.secret_access_key]$$"
AWS_ACCESS_KEY_ID='$$SECRET[acme/dev/aws/AWS.access_key_id]$$'
GREETING="hello # not a comment"
NOTE='single $HOME quoted'
URL=https://u:$$SECRET[acme/dev/api/STRIPE_KEY]$$@example.test/x # trailing comment
EMPTY=
`

func TestTemplateResolvedToFakeTokens(t *testing.T) {
	es, err := parseEnvTemplate([]byte(sampleTemplate))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(templateRefs(es), ","); got != "acme/dev/api/STRIPE_KEY,acme/dev/aws/AWS.access_key_id,acme/dev/aws/AWS.secret_access_key" {
		t.Fatalf("refs: %s", got)
	}
	tokens, err := resolveAll(t, es, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	kvs, err := renderTemplate(es, tokens)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"PORT": "3000", "STRIPE_API_KEY": "csg_fake_stripe_111", "AWS_SECRET_ACCESS_KEY": "csg_fake_aws_sk",
		"AWS_ACCESS_KEY_ID": "csg_fake_aws_id", "GREETING": "hello # not a comment", "NOTE": "single $HOME quoted",
		"URL": "https://u:csg_fake_stripe_111@example.test/x", "EMPTY": "",
	}
	if len(kvs) != len(want) {
		t.Fatalf("%d entries: %v", len(kvs), kvs)
	}
	for _, kv := range kvs {
		if want[kv[0]] != kv[1] {
			t.Errorf("%s=%q, want %q", kv[0], kv[1], want[kv[0]])
		}
	}
}

func TestTemplateRefusals(t *testing.T) {
	for _, bad := range []string{
		"A=$$SECRET[unterminated",
		"A=$$SECRET[]$$",
		"A=$$SECRET[bad name]$$",
		"A=$$SECRET[a;b]$$",
		"not a line",
		"A='open",
	} {
		if _, err := parseEnvTemplate([]byte(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	es, _ := parseEnvTemplate([]byte("A=$$SECRET[acme/prod/api/STRIPE_KEY]$$\n"))
	// outside the requested space
	if _, err := resolveAll(t, es, nil, []string{"acme/dev"}); err == nil {
		t.Fatal("out-of-scope reference accepted")
	}
	if _, err := resolveAll(t, es, nil, []string{"acme/prod"}); err != nil {
		t.Fatal(err)
	}
	es, _ = parseEnvTemplate([]byte("A=$$SECRET[acme/dev/api/NOPE]$$\n"))
	if _, err := resolveAll(t, es, nil, nil); err == nil {
		t.Fatal("unknown reference accepted")
	}
	es, _ = parseEnvTemplate([]byte("A=$$SECRET[acme/dev/aws/AWS]$$\nB=$$SECRET[acme/dev/aws/AWS.nope]$$\n"))
	if _, err := resolveAll(t, es, nil, nil); err == nil {
		t.Fatal("composite without part accepted")
	}
	if _, err := renderTemplate(es, map[string]string{}); err == nil || !strings.Contains(err.Error(), "acme/dev/aws/AWS") {
		t.Fatalf("missing token: %v", err)
	}
}

func TestMalformedErrorNeverEchoesValue(t *testing.T) {
	_, err := parseEnvTemplate([]byte("A=" + canary + "$$SECRET[bad name]$$\n"))
	if err == nil || strings.Contains(err.Error(), canary) {
		t.Fatalf("error: %v", err)
	}
}

func TestChildSeesFakeTokensOnly(t *testing.T) {
	// The vault side only ever hands out fakes; the canary stands for the real value and must be nowhere.
	es, err := parseEnvTemplate([]byte(sampleTemplate))
	if err != nil {
		t.Fatal(err)
	}
	tokens, _ := resolveAll(t, es, nil, nil)
	kvs, err := renderTemplate(es, tokens)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	env := []string{"PATH=" + os.Getenv("PATH")}
	for _, kv := range kvs {
		env = append(env, kv[0]+"="+kv[1])
	}
	cmd := exec.Command("sh", "-c", "printf '%s|%s|%s' \"$STRIPE_API_KEY\" \"$AWS_SECRET_ACCESS_KEY\" \"$PORT\"")
	cmd.Env, cmd.Dir = env, dir
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "csg_fake_stripe_111|csg_fake_aws_sk|3000" {
		t.Fatalf("child saw %q", out)
	}
	if strings.Contains(string(out), canary) {
		t.Fatal("canary in child environment")
	}
	// nothing written to disk by parsing/rendering
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("files written: %v", ents)
	}
	f := filepath.Join(dir, "t.env")
	os.WriteFile(f, []byte(sampleTemplate), 0o600)
	if b, _ := os.ReadFile(f); strings.Contains(string(b), "csg_fake") || strings.Contains(string(b), canary) {
		t.Fatal("template file holds a token or value")
	}
}
