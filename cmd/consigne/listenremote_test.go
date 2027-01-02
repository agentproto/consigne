package main

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// serve --listen-remote must actually start the relay-only listener on the requested port, with the same
// hardening as the handler unit tests: no `OPTIONS *`, relay only, session still required.
func TestServeListenRemoteWiring(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	root, err := os.MkdirTemp("", "cselr")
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
	if out, err := exec.Command(bin, "init", "--state", state, "--passphrase-file", pf).CombinedOutput(); err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}

	// Reserve a port, give it back, and let serve bind it (retried: another process may take it).
	var addr string
	for try := 0; try < 5 && addr == ""; try++ {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		cand := l.Addr().String()
		l.Close()
		if free, _ := dialable(cand); free {
			addr = cand
		}
	}
	if addr == "" {
		t.Fatal("no free port")
	}

	srv := exec.Command(bin, "serve", "--state", state, "--passphrase-file", pf, "--listen", "127.0.0.1:0", "--listen-remote", addr)
	srv.Env = env
	var logs bytes.Buffer
	srv.Stdout, srv.Stderr = &logs, &logs
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { srv.Process.Kill(); srv.Wait() }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("remote listener never came up on %s: %s", addr, logs.String())
		}
		time.Sleep(100 * time.Millisecond)
	}

	// A secret with a rule, so the relay route exists: the session check is then what refuses.
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(filepath.Join(state, "admin.sock")); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	add := exec.Command(bin, "add", "acme/dev/api/KEY", "--state", state, "--origin", "https://api.example.invalid", "--env", "A_KEY")
	add.Env = env
	add.Stdin = strings.NewReader("QA-CANARY-listen-remote-7c1e\n")
	if out, err := add.CombinedOutput(); err != nil {
		t.Fatalf("add: %v\n%s", err, out)
	}

	raw := func(req string) (int, string) {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write([]byte(req)); err != nil {
			t.Fatalf("write: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatalf("no response: %v", err)
		}
		defer resp.Body.Close()
		return resp.StatusCode, resp.Header.Get("Content-Type")
	}
	// `OPTIONS *` is not served on the remote listener.
	if code, _ := raw("OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n"); code != 404 {
		t.Errorf("OPTIONS * on --listen-remote: %d, want 404", code)
	}
	// A path other than the relay is refused.
	if code, _ := raw("GET /v1/secrets HTTP/1.1\r\nHost: x\r\n\r\n"); code != 404 {
		t.Errorf("non-relay path on --listen-remote: %d, want 404", code)
	}
	// The relay still demands a session.
	code, ct := raw("GET /relay/acme~dev~api~key/ HTTP/1.1\r\nHost: x\r\n\r\n")
	if code != 401 {
		t.Errorf("relay without a session on --listen-remote: %d, want 401", code)
	}
	if !strings.Contains(ct, "json") {
		t.Errorf("relay refusal content-type: %q", ct)
	}
	// The startup line names the listener and the TLS warning.
	if !strings.Contains(logs.String(), addr) || !strings.Contains(logs.String(), "no TLS") {
		t.Errorf("serve did not announce the remote listener: %s", fmt.Sprintf("%.400s", logs.String()))
	}
}

// dialable reports whether nothing listens there yet.
func dialable(addr string) (bool, error) {
	c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
	if err != nil {
		return true, nil
	}
	c.Close()
	return false, nil
}
