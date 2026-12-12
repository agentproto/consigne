package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckEnvName(t *testing.T) {
	for _, ok := range []string{"STRIPE_API_KEY", "OPENAI_API_KEY", "GITHUB_TOKEN", "NPM_TOKEN", "AWS_SECRET_ACCESS_KEY"} {
		if err := checkEnvName(ok); err != nil {
			t.Errorf("%s refusé : %v", ok, err)
		}
	}
	for _, bad := range []string{"NODE_OPTIONS", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "PATH", "BASH_ENV", "ENV", "PYTHONSTARTUP", "PERL5OPT", "RUBYOPT", "GIT_SSH_COMMAND", "HTTPS_PROXY", "SSL_CERT_FILE", "CONSIGNE_STATE", "NPM_CONFIG_SCRIPT_SHELL", "AWS_CONFIG_FILE", "SSH_ASKPASS", "RUSTC_WRAPPER", "ZDOTDIR", "LESSOPEN", "DOCKER_HOST", "KUBECONFIG", "SSH_AUTH_SOCK", "MY_VAR", "minuscule", "A B", "", "1ABC"} {
		if checkEnvName(bad) == nil {
			t.Errorf("%q accepté", bad)
		}
	}
}

func TestCheckRunReply(t *testing.T) {
	if checkRunReply("127.0.0.1:8899", "") == nil {
		t.Fatal("autorité vide acceptée")
	}
	if checkRunReply("evil.example:8899", "x") == nil || checkRunReply("10.0.0.5:1", "x") == nil {
		t.Fatal("proxy hors boucle locale accepté")
	}
}

func TestTrustSock(t *testing.T) {
	base := t.TempDir()
	state := filepath.Join(base, "state")
	os.Mkdir(state, 0o700)
	sock := filepath.Join(state, "agent.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := trustSock(sock, state); err != nil {
		t.Fatalf("socket du même utilisateur refusé : %v", err)
	}
	// lien symbolique refusé
	lnk := filepath.Join(base, "lien.sock")
	os.Symlink(sock, lnk)
	if trustSock(lnk, state) == nil {
		t.Fatal("lien symbolique accepté")
	}
	// fichier ordinaire refusé
	f := filepath.Join(base, "f")
	os.WriteFile(f, nil, 0o600)
	if err := trustSock(f, state); err == nil || !strings.Contains(err.Error(), "socket") {
		t.Fatal("fichier ordinaire accepté")
	}
	// dossier parent inscriptible par tous : refusé
	open := filepath.Join(base, "ouvert")
	os.Mkdir(open, 0o700)
	os.Chmod(open, 0o777)
	s2 := filepath.Join(open, "a.sock")
	l2, err := net.Listen("unix", s2)
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	if trustSock(s2, state) == nil {
		t.Fatal("dossier inscriptible par tous accepté")
	}
}

// Aucun candidat de confiance : erreur, jamais un chemin non contrôlé (et pas de repli quand la variable est rejetée).
func TestResolveAgentSockNoFallback(t *testing.T) {
	base, _ := os.MkdirTemp("", "cs")
	defer os.RemoveAll(base)
	state := filepath.Join(base, "state")
	os.Mkdir(state, 0o700)
	pub := state + ".pub"
	os.Mkdir(pub, 0o700)
	os.Chmod(pub, 0o777) // dossier inscriptible par tous : jamais de confiance
	l, err := net.Listen("unix", filepath.Join(pub, "agent.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	t.Setenv("CONSIGNE_AGENT_SOCK", "")
	t.Setenv("CONSIGNE_TRUST_SOCK", "")
	if p, err := resolveAgentSock(state); err == nil || p != "" || errors.Is(err, errNoSock) {
		t.Fatalf("socket écarté renvoyé : %q %v", p, err)
	}
	// variable rejetée : erreur, pas de découverte de remplacement
	good := filepath.Join(state, "agent.sock")
	gl, _ := net.Listen("unix", good)
	defer gl.Close()
	t.Setenv("CONSIGNE_AGENT_SOCK", filepath.Join(pub, "agent.sock"))
	if p, err := resolveAgentSock(state); err == nil || p != "" {
		t.Fatalf("repli silencieux : %q %v", p, err)
	}
	// option explicite de développement
	t.Setenv("CONSIGNE_TRUST_SOCK", "1")
	if p, err := resolveAgentSock(state); err != nil || p == "" {
		t.Fatalf("CONSIGNE_TRUST_SOCK=1 : %q %v", p, err)
	}
	// rien du tout : errNoSock
	t.Setenv("CONSIGNE_AGENT_SOCK", "")
	t.Setenv("CONSIGNE_TRUST_SOCK", "")
	if _, err := resolveAgentSock(filepath.Join(base, "vide")); !errors.Is(err, errNoSock) {
		t.Fatalf("attendu errNoSock : %v", err)
	}
}
