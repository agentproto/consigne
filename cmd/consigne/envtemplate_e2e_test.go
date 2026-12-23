package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentproto/consigne/internal/model"
)

// End to end: the built binary, a TEST daemon (temporary state, ephemeral port), both lanes. Prints names only.
func TestEnvTemplateEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	root, err := os.MkdirTemp("", "cse")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	bin := filepath.Join(root, "consigne")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	state := filepath.Join(root, "state")
	pf := filepath.Join(root, "pf")
	os.WriteFile(pf, []byte("test passphrase 123\n"), 0o600)
	env := append(os.Environ(), "CONSIGNE_TRUST_SOCK=1", "CONSIGNE_HOME=", "CONSIGNE_AGENT_SOCK=")
	run := func(extra []string, input string, args ...string) (int, string) {
		cmd := exec.Command(bin, append(args, "--state", state)...)
		cmd.Env = append(env, extra...)
		cmd.Stdin = strings.NewReader(input)
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return code, out.String()
	}
	// "--state" must precede "--" for run: build args by hand there.
	runCmd := func(extra []string, args ...string) (int, string) {
		cmd := exec.Command(bin, args...)
		cmd.Env = append(env, extra...)
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return code, out.String()
	}
	if c, o := run(nil, "", "init", "--passphrase-file", pf); c != 0 {
		t.Fatalf("init: %s", o)
	}
	srv := exec.Command(bin, "serve", "--state", state, "--passphrase-file", pf, "--listen", "127.0.0.1:0", "--agent-sock-public")
	srv.Env = env
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { srv.Process.Kill(); srv.Wait() }()
	agentSock := state + ".pub/agent.sock"
	for i := 0; i < 80; i++ {
		if _, err := os.Stat(agentSock); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	canaryS, canaryA, canaryB := "QA-CANARY-simple-9f3a1c77", "AKIAQACANARY0123456", "QA-CANARY-secretpart-5be2d4"
	if c, o := run(nil, canaryS+"\n", "add", "acme/dev/api/STRIPE_KEY", "--origin", "https://api.example.invalid", "--env", "STRIPE_API_KEY"); c != 0 {
		t.Fatalf("add simple: %s", o)
	}
	if c, o := run(nil, canaryA+"\n"+canaryB+"\n", "add", "acme/dev/aws/AWS", "--profile", "aws"); c != 0 {
		t.Fatalf("add composite: %s", o)
	}
	if c, o := run(nil, "QA-CANARY-prod-77aa88bb\n", "add", "acme/prod/api/STRIPE_KEY", "--origin", "https://api.example.invalid", "--env", "PROD_KEY"); c != 0 {
		t.Fatalf("add prod: %s", o)
	}
	_, lj := run(nil, "", "list", "--json")
	var metas []model.SecretMeta
	if err := json.Unmarshal([]byte(lj), &metas); err != nil {
		t.Fatalf("list: %v", err)
	}
	want := map[string]string{}
	for _, ref := range []string{"acme/dev/api/STRIPE_KEY", "acme/dev/aws/AWS.secret_access_key"} {
		_, f, err := model.ResolveRef(metas, ref)
		if err != nil {
			t.Fatal(ref, err)
		}
		want[ref] = f
	}
	tpl := filepath.Join(root, "app.env.template")
	os.WriteFile(tpl, []byte("# app\nPORT=3000\nexport STRIPE_API_KEY=$$SECRET[acme/dev/api/STRIPE_KEY]$$\nAWS_SECRET_ACCESS_KEY=\"$$SECRET[acme/dev/aws/AWS.secret_access_key]$$\"\n"), 0o600)
	tplOut := filepath.Join(root, "out.env.template")
	os.WriteFile(tplOut, []byte("STRIPE_API_KEY=$$SECRET[acme/dev/api/STRIPE_KEY]$$\nX=$$SECRET[acme/prod/api/STRIPE_KEY]$$\n"), 0o600)
	tplBad := filepath.Join(root, "bad.env.template")
	os.WriteFile(tplBad, []byte("X=$$SECRET[acme/dev/api/NOPE]$$\n"), 0o600)
	tplClash := filepath.Join(root, "clash.env.template")
	os.WriteFile(tplClash, []byte("STRIPE_API_KEY=$$SECRET[acme/dev/aws/AWS.access_key_id]$$\nSTRIPE_X=$$SECRET[acme/dev/api/STRIPE_KEY]$$\n"), 0o600)
	tplPath := filepath.Join(root, "path.env.template")
	os.WriteFile(tplPath, []byte("PATH=/tmp/evil\n"), 0o600)
	tplEmpty := ""
	// the child prints variable NAMES and a verdict, never a value
	child := `[ -z "${PROD_KEY-}" ] && echo PROD_KEY=absent; for v in PORT STRIPE_API_KEY AWS_SECRET_ACCESS_KEY; do eval "val=\${$v-}"; case $v in STRIPE_API_KEY) e=$EXP1;; AWS_SECRET_ACCESS_KEY) e=$EXP2;; *) e=3000;; esac; if [ "$val" = "$e" ]; then echo "$v=expected"; else echo "$v=DIFFERENT"; fi; done`
	lanes := map[string][]string{"admin": nil, "agent": {"CONSIGNE_AGENT_SOCK=" + agentSock}}
	for lane, extra := range lanes {
		extra = append(extra, "EXP1="+want["acme/dev/api/STRIPE_KEY"], "EXP2="+want["acme/dev/aws/AWS.secret_access_key"])
		base := []string{"run", "--state", state, "--quiet"}
		if lane == "agent" {
			base = append(base, "--agent")
		}
		code, out := runCmd(extra, append(append([]string{}, base...), "--env-template", tpl, "--", "/bin/sh", "-c", child)...)
		for _, l := range []string{"PROD_KEY=absent", "PORT=expected", "STRIPE_API_KEY=expected", "AWS_SECRET_ACCESS_KEY=expected"} {
			if code != 0 || !strings.Contains(out, l) {
				t.Errorf("%s lane: missing %q (exit %d): %s", lane, l, code, scrub(out))
			}
		}
		for _, c := range []string{canaryS, canaryA, canaryB} {
			if strings.Contains(out, c) {
				t.Errorf("%s lane: canary in output", lane)
			}
		}
		// out of the requested space: refused, the child never runs
		code, out = runCmd(extra, append(append([]string{}, base...), "--env-template", tplOut, "--space", "acme/dev", "--", "/bin/sh", "-c", "echo CHILD-RAN")...)
		if code == 0 || strings.Contains(out, "CHILD-RAN") || !strings.Contains(out, "line 2 (X)") {
			t.Errorf("%s lane: out-of-scope reference not refused properly (exit %d): %s", lane, code, scrub(out))
		}
		for name, f := range map[string]string{"clash": tplClash, "reserved": tplPath, "empty": tplEmpty} {
			code, out = runCmd(extra, append(append([]string{}, base...), "--env-template", f, "--", "/bin/sh", "-c", "echo CHILD-RAN")...)
			if code == 0 || strings.Contains(out, "CHILD-RAN") {
				t.Errorf("%s lane: %s template not refused (exit %d): %s", lane, name, code, scrub(out))
			}
		}
		code, out = runCmd(extra, append(append([]string{}, base...), "--env-template", tplBad, "--", "/bin/sh", "-c", "echo CHILD-RAN")...)
		if code == 0 || strings.Contains(out, "CHILD-RAN") || !strings.Contains(out, "line 1 (X)") || strings.Contains(out, "NOPE") {
			t.Errorf("%s lane: unknown reference not refused properly (exit %d): %s", lane, code, scrub(out))
		}
	}
	// lint
	if c, o := run(nil, "", "env-template", "check", tpl); c != 0 || !strings.Contains(o, "0 problem") {
		t.Errorf("check: %d %s", c, scrub(o))
	}
	if c, _ := run(nil, "", "env-template", "check", tplBad); c == 0 {
		t.Error("check accepted an unknown reference")
	}
	// nothing leaks to the log or the tree
	log, _ := os.ReadFile(filepath.Join(state, "audit.log"))
	filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() || fi.Mode()&os.ModeSocket != 0 || p == bin || strings.HasSuffix(p, "vault.sbv") {
			return nil
		}
		b, _ := os.ReadFile(p)
		for _, c := range []string{canaryS, canaryA, canaryB} {
			if bytes.Contains(b, []byte(c)) {
				t.Errorf("canary in file %s", filepath.Base(p))
			}
		}
		return nil
	})
	if !bytes.Contains(log, []byte(`"via":"agent"`)) {
		t.Error("agent lane left no agent record in the log")
	}
	if bytes.Contains(log, []byte("QA-CANARY")) {
		t.Error("canary in the log")
	}
}

// scrub keeps failure output free of anything that could be a value.
func scrub(s string) string { return strings.ReplaceAll(s, "QA-CANARY", "<canary>") }
