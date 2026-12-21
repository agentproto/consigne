package admin

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agentproto/consigne/internal/execx"
	"github.com/agentproto/consigne/internal/model"
)

func lookEcho(t *testing.T) string {
	p, err := exec.LookPath("echo")
	if err != nil {
		t.Skip("echo absent")
	}
	p, _ = filepath.Abs(p)
	return p
}

func TestExec(t *testing.T) {
	echo := lookEcho(t)
	k := newCore(t)
	val := "Tr0ub4dor&3 value"
	r := rule0
	r.ExecArgv = true
	if _, err := k.AddOpts("acct/pwd", []byte(val), r, AddOpts{}); err != nil {
		t.Fatal(err)
	}
	argv := []string{echo, "hello", "{acct/pwd}"}
	// without allowlist: refusal + log
	if _, err := k.Exec(ExecReq{Secrets: []string{"acct/pwd"}, Argv: argv}); err == nil || !strings.Contains(err.Error(), "allowlist") {
		t.Fatalf("exec without allowlist: %v", err)
	}
	if !strings.Contains(logBuf.String(), "exec-denied") {
		t.Fatal("refusal not logged")
	}
	// allowlist with argument prefix
	r.ExecAllow = []string{echo + ":hello"}
	if _, err := k.UpdateRule("acct/pwd", r, true); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Exec(ExecReq{Secrets: []string{"acct/pwd"}, Argv: []string{echo, "bye", "{acct/pwd}"}}); err == nil {
		t.Fatal("argument prefix not respected")
	}
	if _, err := k.Exec(ExecReq{Secrets: []string{"acct/pwd"}, Argv: []string{"/bin/ls", "hello", "{acct/pwd}"}}); err == nil {
		t.Fatal("other command accepted")
	}
	if _, err := k.Exec(ExecReq{Secrets: []string{"acct/pwd"}, Argv: []string{echo, "hello"}}); err == nil {
		t.Fatal("secret declared but absent from the arguments")
	}
	if _, err := k.Exec(ExecReq{Secrets: []string{"acct/pwd"}, Argv: []string{"./echo", "hello", "{acct/pwd}"}}); err == nil {
		t.Fatal("relative path accepted")
	}
	resp, err := k.Exec(ExecReq{Secrets: []string{"acct/pwd"}, Argv: argv})
	if err != nil || resp.ExitCode != 0 {
		t.Fatalf("%+v %v", resp, err)
	}
	if strings.Contains(resp.Stdout, "Tr0ub4dor") || !strings.Contains(resp.Stdout, "hello ***") {
		t.Fatalf("output not filtered: %q", resp.Stdout)
	}
	log := logBuf.String()
	if !strings.Contains(log, `"result":"exec"`) || !strings.Contains(log, "{acct/pwd}") || !strings.Contains(log, "(sortie 0)") || strings.Contains(log, "Tr0ub4dor") {
		t.Fatalf("log: %s", log)
	}
}

func TestExecStdinAndExit(t *testing.T) {
	cat, err := exec.LookPath("cat")
	if err != nil {
		t.Skip()
	}
	k := newCore(t)
	r := rule0
	r.ExecAllow = []string{cat}
	if _, err := k.AddOpts("s", []byte("secret-value-stdin"), r, AddOpts{}); err != nil {
		t.Fatal(err)
	}
	resp, err := k.Exec(ExecReq{StdinSecret: "s", Argv: []string{cat}})
	if err != nil || resp.ExitCode != 0 || strings.Contains(resp.Stdout, "secret-value") || resp.Stdout != "***" {
		t.Fatalf("%+v %v", resp, err)
	}
	resp, err = k.Exec(ExecReq{StdinSecret: "s", Argv: []string{cat, "/nonexistent-file-xyz"}})
	if err != nil || resp.ExitCode == 0 {
		t.Fatalf("exit code not returned: %+v %v", resp, err)
	}
	if _, err := k.Exec(ExecReq{Secrets: []string{"nope"}, Argv: []string{cat, "{nope}"}}); err == nil {
		t.Fatal("unknown secret")
	}
	if _, err := k.AddOpts("agg", []byte("AKIA0123456789ABCDEF:secretsecretsecret1234"), model.Rule{AllowedOrigins: []string{"https://*.amazonaws.com"}, Methods: []string{"GET"}, MaxOccurrences: 1, ExecAllow: []string{cat}}, AddOpts{Profile: "aws"}); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Exec(ExecReq{StdinSecret: "agg", Argv: []string{cat}}); err == nil {
		t.Fatal("composite secret accepted")
	}
}

func TestRuleExtrasValidated(t *testing.T) {
	k := newCore(t)
	for _, r := range []func(*model.Rule){
		func(r *model.Rule) { r.ExecAllow = []string{"adb"} },
		func(r *model.Rule) { r.ExecAllow = []string{"/bin/sh"} },
		func(r *model.Rule) { r.FillAllowHosts = []string{"*"} },
		func(r *model.Rule) { r.FillAllowHosts = []string{"https://a.example.com"} },
		func(r *model.Rule) { r.FillFieldTypes = []string{"file"} },
	} {
		rr := rule0
		r(&rr)
		if _, err := k.AddOpts("x", []byte("12345678"), rr, AddOpts{}); err == nil {
			t.Errorf("rule accepted: %+v", rr)
		}
	}
}

func TestExecArgvOptInShortAndPin(t *testing.T) {
	echo := lookEcho(t)
	k := newCore(t)
	r := rule0
	r.ExecAllow = []string{echo + ":hi"} // ExecArgv absent
	if _, err := k.AddOpts("s1", []byte("long-enough-value"), r, AddOpts{}); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Exec(ExecReq{Secrets: []string{"s1"}, Argv: []string{echo, "hi", "{s1}"}}); err == nil || !strings.Contains(err.Error(), "--exec-argv") {
		t.Fatalf("substitution in argument without option: %v", err)
	}
	// short value: exec refused (pattern filtering not reliable)
	rs := r
	rs.AllowShort, rs.ExecArgv = true, true
	if _, err := k.AddOpts("pin", []byte("1234"), rs, AddOpts{}); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Exec(ExecReq{Secrets: []string{"pin"}, Argv: []string{echo, "hi", "{pin}"}}); err == nil || !strings.Contains(err.Error(), "shorter than 8 bytes") {
		t.Fatalf("short value: %v", err)
	}
	// pinned fingerprint: good, then bad
	h, err := execx.FileSHA256(realPath(echo))
	if err != nil {
		t.Fatal(err)
	}
	rp := rule0
	rp.ExecArgv = true
	rp.ExecAllow = []string{realPath(echo) + "@sha256=" + h + ":hi"}
	if _, err := k.AddOpts("s2", []byte("long-enough-value"), rp, AddOpts{}); err != nil {
		t.Fatal(err)
	}
	if resp, err := k.Exec(ExecReq{Secrets: []string{"s2"}, Argv: []string{echo, "hi", "{s2}"}}); err != nil || resp.ExitCode != 0 {
		t.Fatalf("pinned: %v %+v", err, resp)
	}
	rp.ExecAllow = []string{realPath(echo) + "@sha256=" + strings.Repeat("0", 64) + ":hi"}
	if _, err := k.UpdateRule("s2", rp, true); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Exec(ExecReq{Secrets: []string{"s2"}, Argv: []string{echo, "hi", "{s2}"}}); err == nil || !strings.Contains(err.Error(), "empreinte") {
		t.Fatalf("wrong fingerprint accepted: %v", err)
	}
}

func TestExecRefusesWritableBinary(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "tool")
	os.WriteFile(bin, []byte("#!/bin/sh\necho hi\n"), 0o755)
	os.Chmod(dir, 0o777) // directory writable by everyone
	k := newCore(t)
	r := rule0
	r.ExecArgv = true
	r.ExecAllow = []string{bin + ":hi"}
	if _, err := k.AddOpts("s3", []byte("long-enough-value"), r, AddOpts{}); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Exec(ExecReq{Secrets: []string{"s3"}, Argv: []string{bin, "hi", "{s3}"}}); err == nil || !strings.Contains(err.Error(), "unsafe") {
		t.Fatalf("binary in a writable directory accepted: %v", err)
	}
	os.Chmod(dir, 0o755) // current owner, not writable by others: accepted
	if resp, err := k.Exec(ExecReq{Secrets: []string{"s3"}, Argv: []string{bin, "hi", "{s3}"}}); err != nil || resp.ExitCode != 0 {
		t.Fatalf("%v %+v", err, resp)
	}
}

func TestUpdateRuleWidening(t *testing.T) {
	k := newCore(t)
	r := rule0
	r.PathPrefixes = []string{"/v1/"}
	if _, err := k.AddOpts("w", []byte("long-enough-value"), r, AddOpts{}); err != nil {
		t.Fatal(err)
	}
	wide := []func(*model.Rule){
		func(x *model.Rule) { x.AllowedOrigins = append(x.AllowedOrigins, "https://evil.example.net") },
		func(x *model.Rule) { x.Methods = []string{"GET", "POST"} },
		func(x *model.Rule) { x.Methods = nil },
		func(x *model.Rule) { x.PathPrefixes = nil },
		func(x *model.Rule) { x.PathPrefixes = []string{"/admin/"} },
		func(x *model.Rule) { x.ExecAllow = []string{"/usr/bin/cat"} },
		func(x *model.Rule) { x.FillAllowHosts = []string{"a.example.com"} },
		func(x *model.Rule) { x.AllowShort = true },
		func(x *model.Rule) { x.AllowPrivate = true },
		func(x *model.Rule) { x.ExecArgv = true },
	}
	for i, f := range wide {
		nr := r
		f(&nr)
		if _, err := k.UpdateRule("w", nr, false); err == nil || !strings.Contains(err.Error(), "WIDENS") {
			t.Errorf("widening %d accepted without --widen: %v", i, err)
		}
	}
	// narrowing: free
	nr := r
	nr.PathPrefixes = []string{"/v1/models/"}
	if _, err := k.UpdateRule("w", nr, false); err != nil {
		t.Fatalf("narrowing refused: %v", err)
	}
	if strings.Contains(logBuf.String(), "rule-widen") {
		t.Fatal("narrowing logged as widening")
	}
	// confirmed widening: logged with the detail
	nr.AllowedOrigins = []string{"https://api.example.com", "https://other.example.com"}
	if _, err := k.UpdateRule("w", nr, true); err != nil {
		t.Fatal(err)
	}
	if lg := logBuf.String(); !strings.Contains(lg, `"result":"rule-widen"`) || !strings.Contains(lg, "origins +https://other.example.com") {
		t.Fatalf("log: %s", lg)
	}
}

func TestRemoveDeniesPendingAndRenameBlocksRace(t *testing.T) {
	k := newCore(t)
	if _, err := k.AddOpts("a", []byte("0123456789abcdef"), rule0, AddOpts{}); err != nil {
		t.Fatal(err)
	}
	if _, err := k.CreateRequest("a", []string{"POST"}, nil, "besoin", "t"); err != nil {
		t.Fatal(err)
	}
	if err := k.Remove("a"); err != nil {
		t.Fatal(err)
	}
	if rs := k.ListRequests("pending"); len(rs) != 0 {
		t.Fatalf("pending request kept after deletion: %+v", rs)
	}
	// a new secret of the same name does not receive the old request
	if _, err := k.AddOpts("a", []byte("fedcba9876543210"), rule0, AddOpts{}); err != nil {
		t.Fatal(err)
	}
	if rs := k.ListRequests("pending"); len(rs) != 0 {
		t.Fatal("old request attached to the new secret")
	}
	// a request on a name that no longer exists is refused
	if _, err := k.CreateRequest("gone", []string{"POST"}, nil, "x", "t"); err == nil {
		t.Fatal("request on a nonexistent secret accepted")
	}
}
