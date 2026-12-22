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
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"NODE_OPTIONS", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "PATH", "BASH_ENV", "ENV", "PYTHONSTARTUP", "PERL5OPT", "RUBYOPT", "GIT_SSH_COMMAND", "HTTPS_PROXY", "SSL_CERT_FILE", "CONSIGNE_STATE", "NPM_CONFIG_SCRIPT_SHELL", "AWS_CONFIG_FILE", "SSH_ASKPASS", "RUSTC_WRAPPER", "ZDOTDIR", "LESSOPEN", "DOCKER_HOST", "KUBECONFIG", "SSH_AUTH_SOCK", "MY_VAR", "minuscule", "A B", "", "1ABC"} {
		if checkEnvName(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestCheckRunReply(t *testing.T) {
	if checkRunReply("127.0.0.1:8899", "") == nil {
		t.Fatal("empty authority accepted")
	}
	if checkRunReply("evil.example:8899", "x") == nil || checkRunReply("10.0.0.5:1", "x") == nil {
		t.Fatal("non-loopback proxy accepted")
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
		t.Fatalf("same-user socket refused: %v", err)
	}
	// symbolic link refused
	lnk := filepath.Join(base, "lien.sock")
	os.Symlink(sock, lnk)
	if trustSock(lnk, state) == nil {
		t.Fatal("symbolic link accepted")
	}
	// ordinary file refused
	f := filepath.Join(base, "f")
	os.WriteFile(f, nil, 0o600)
	if err := trustSock(f, state); err == nil || !strings.Contains(err.Error(), "socket") {
		t.Fatal("ordinary file accepted")
	}
	// parent directory writable by everyone: refused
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
		t.Fatal("directory writable by everyone accepted")
	}
}

// No trusted candidate: error, never an unchecked path (and no fallback when the variable is rejected).
func TestResolveAgentSockNoFallback(t *testing.T) {
	base, _ := os.MkdirTemp("", "cs")
	defer os.RemoveAll(base)
	state := filepath.Join(base, "state")
	os.Mkdir(state, 0o700)
	pub := state + ".pub"
	os.Mkdir(pub, 0o700)
	os.Chmod(pub, 0o777) // directory writable by everyone: never trusted
	l, err := net.Listen("unix", filepath.Join(pub, "agent.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	t.Setenv("CONSIGNE_AGENT_SOCK", "")
	t.Setenv("CONSIGNE_TRUST_SOCK", "")
	if p, err := resolveAgentSock(state); err == nil || p != "" || errors.Is(err, errNoSock) {
		t.Fatalf("discarded socket returned: %q %v", p, err)
	}
	// rejected variable: error, no replacement discovery
	good := filepath.Join(state, "agent.sock")
	gl, _ := net.Listen("unix", good)
	defer gl.Close()
	t.Setenv("CONSIGNE_AGENT_SOCK", filepath.Join(pub, "agent.sock"))
	if p, err := resolveAgentSock(state); err == nil || p != "" {
		t.Fatalf("repli silencieux : %q %v", p, err)
	}
	// explicit development option
	t.Setenv("CONSIGNE_TRUST_SOCK", "1")
	if p, err := resolveAgentSock(state); err != nil || p == "" {
		t.Fatalf("CONSIGNE_TRUST_SOCK=1 : %q %v", p, err)
	}
	// nothing at all: errNoSock
	t.Setenv("CONSIGNE_AGENT_SOCK", "")
	t.Setenv("CONSIGNE_TRUST_SOCK", "")
	if _, err := resolveAgentSock(filepath.Join(base, "vide")); !errors.Is(err, errNoSock) {
		t.Fatalf("expected errNoSock: %v", err)
	}
}
