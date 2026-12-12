package admin

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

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
	if _, err := k.AddOpts("acct/pwd", []byte(val), r, AddOpts{}); err != nil {
		t.Fatal(err)
	}
	argv := []string{echo, "hello", "{acct/pwd}"}
	// sans liste blanche : refus + journal
	if _, err := k.Exec(ExecReq{Secrets: []string{"acct/pwd"}, Argv: argv}); err == nil || !strings.Contains(err.Error(), "liste blanche") {
		t.Fatalf("exec sans liste blanche : %v", err)
	}
	if !strings.Contains(logBuf.String(), "exec-denied") {
		t.Fatal("refus non journalisé")
	}
	// liste blanche avec préfixe d'arguments
	r.ExecAllow = []string{echo + ":hello"}
	if _, err := k.UpdateRule("acct/pwd", r); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Exec(ExecReq{Secrets: []string{"acct/pwd"}, Argv: []string{echo, "bye", "{acct/pwd}"}}); err == nil {
		t.Fatal("préfixe d'arguments non respecté")
	}
	if _, err := k.Exec(ExecReq{Secrets: []string{"acct/pwd"}, Argv: []string{"/bin/ls", "hello", "{acct/pwd}"}}); err == nil {
		t.Fatal("autre commande acceptée")
	}
	if _, err := k.Exec(ExecReq{Secrets: []string{"acct/pwd"}, Argv: []string{echo, "hello"}}); err == nil {
		t.Fatal("secret déclaré mais absent des arguments")
	}
	if _, err := k.Exec(ExecReq{Secrets: []string{"acct/pwd"}, Argv: []string{"./echo", "hello", "{acct/pwd}"}}); err == nil {
		t.Fatal("chemin relatif accepté")
	}
	resp, err := k.Exec(ExecReq{Secrets: []string{"acct/pwd"}, Argv: argv})
	if err != nil || resp.ExitCode != 0 {
		t.Fatalf("%+v %v", resp, err)
	}
	if strings.Contains(resp.Stdout, "Tr0ub4dor") || !strings.Contains(resp.Stdout, "hello ***") {
		t.Fatalf("sortie non filtrée : %q", resp.Stdout)
	}
	log := logBuf.String()
	if !strings.Contains(log, `"result":"exec"`) || !strings.Contains(log, "{acct/pwd}") || !strings.Contains(log, "(sortie 0)") || strings.Contains(log, "Tr0ub4dor") {
		t.Fatalf("journal : %s", log)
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
	if _, err := k.AddOpts("s", []byte("valeur-secrete-stdin"), r, AddOpts{}); err != nil {
		t.Fatal(err)
	}
	resp, err := k.Exec(ExecReq{StdinSecret: "s", Argv: []string{cat}})
	if err != nil || resp.ExitCode != 0 || strings.Contains(resp.Stdout, "secrete") || resp.Stdout != "***" {
		t.Fatalf("%+v %v", resp, err)
	}
	resp, err = k.Exec(ExecReq{StdinSecret: "s", Argv: []string{cat, "/nonexistent-file-xyz"}})
	if err != nil || resp.ExitCode == 0 {
		t.Fatalf("code de sortie non renvoyé : %+v %v", resp, err)
	}
	if _, err := k.Exec(ExecReq{Secrets: []string{"nope"}, Argv: []string{cat, "{nope}"}}); err == nil {
		t.Fatal("secret inconnu")
	}
	if _, err := k.AddOpts("agg", []byte("AKIA0123456789ABCDEF:secretsecretsecret1234"), model.Rule{AllowedOrigins: []string{"https://*.amazonaws.com"}, Methods: []string{"GET"}, MaxOccurrences: 1, ExecAllow: []string{cat}}, AddOpts{Profile: "aws"}); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Exec(ExecReq{StdinSecret: "agg", Argv: []string{cat}}); err == nil {
		t.Fatal("secret composé accepté")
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
			t.Errorf("règle acceptée : %+v", rr)
		}
	}
}
