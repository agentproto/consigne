package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentproto/consigne/internal/proxy"
)

// serveFixture builds the binary and an initialized state in a short temporary directory (socket paths).
type serveFixture struct {
	bin, state, pass string
	env              []string
}

func newServeFixture(t *testing.T) *serveFixture {
	t.Helper()
	if testing.Short() {
		t.Skip("short")
	}
	root, err := os.MkdirTemp("", "cselw")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	f := &serveFixture{bin: filepath.Join(root, "consigne"), state: filepath.Join(root, "state"), pass: filepath.Join(root, "pf"),
		env: append(os.Environ(), "CONSIGNE_TRUST_SOCK=1", "CONSIGNE_HOME=", "CONSIGNE_AGENT_SOCK=")}
	if out, err := exec.Command("go", "build", "-o", f.bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	os.WriteFile(f.pass, []byte("test passphrase 123\n"), 0o600)
	cmd := exec.Command(f.bin, "init", "--state", f.state, "--passphrase-file", f.pass)
	cmd.Env = f.env
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	return f
}

func (f *serveFixture) serveCmd(ctx context.Context, extra ...string) *exec.Cmd {
	args := append([]string{"serve", "--state", f.state, "--passphrase-file", f.pass, "--listen", "127.0.0.1:0"}, extra...)
	cmd := exec.CommandContext(ctx, f.bin, args...)
	cmd.Env = f.env
	return cmd
}

// start runs serve and returns the local proxy address and a session opened on the admin socket.
func (f *serveFixture) start(t *testing.T) (addr, session string) {
	t.Helper()
	srv := f.serveCmd(context.Background())
	var logs bytes.Buffer
	srv.Stdout, srv.Stderr = &logs, &logs
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Process.Kill(); srv.Wait() })
	admin := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(f.state, "admin.sock"))
	}}}
	deadline := time.Now().Add(10 * time.Second)
	for {
		var info struct {
			Listen string `json:"listen"`
		}
		b, _ := os.ReadFile(filepath.Join(f.state, "serve.json"))
		if json.Unmarshal(b, &info) == nil && info.Listen != "" {
			resp, err := admin.Post("http://consigne/v1/sessions", "application/json", nil)
			if err == nil {
				var s struct {
					ID string `json:"session_id"`
				}
				err = json.NewDecoder(resp.Body).Decode(&s)
				resp.Body.Close()
				if err != nil || s.ID == "" {
					t.Fatalf("session: %d %v", resp.StatusCode, err)
				}
				return info.Listen, s.ID
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("serve never came up: %s", logs.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func exchange(t *testing.T, addr, req string, method string, wait time.Duration) (net.Conn, int) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(wait))
	if _, err := c.Write([]byte(req)); err != nil {
		t.Fatalf("write: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: method})
	if err != nil {
		t.Fatalf("no response: %v", err)
	}
	return c, resp.StatusCode
}

// Open tunnels do not prevent the local proxy from accepting the next request.
func TestServeLocalListenerTunnelsDoNotBlock(t *testing.T) {
	f := newServeFixture(t)
	addr, sess := f.start(t)
	dest, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dest.Close()
	go func() {
		for {
			c, err := dest.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	connect := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: x\r\nX-Broker-Session: %s\r\n\r\n", dest.Addr(), sess)
	for i := 0; i < proxy.MaxConns; i++ {
		if _, code := exchange(t, addr, connect, "CONNECT", 5*time.Second); code != 200 {
			t.Fatalf("tunnel %d: %d", i, code)
		}
	}
	req := "GET /relay/none/ HTTP/1.1\r\nHost: x\r\nX-Broker-Session: " + sess + "\r\n\r\n"
	if _, code := exchange(t, addr, req, "GET", 5*time.Second); code != 404 {
		t.Fatalf("request with %d open tunnels: %d, want 404", proxy.MaxConns, code)
	}
}

// In absolute form, a Host header that differs from the contacted host is refused.
func TestServeLocalListenerChecksHost(t *testing.T) {
	f := newServeFixture(t)
	addr, sess := f.start(t)
	req := "GET http://127.0.0.1:1/x HTTP/1.1\r\nHost: other.example\r\nX-Broker-Session: " + sess + "\r\n\r\n"
	if _, code := exchange(t, addr, req, "GET", 5*time.Second); code != 400 {
		t.Fatalf("Host that differs from the contacted host: %d, want 400", code)
	}
}

// --listen-remote asks for a host: an empty one would mean every interface.
func TestServeListenRemoteRefusesEmptyHost(t *testing.T) {
	f := newServeFixture(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(l.Addr().String())
	l.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := f.serveCmd(ctx, "--listen-remote", ":"+port).CombinedOutput()
	if ctx.Err() != nil || err == nil || !strings.Contains(string(out), "HOST:PORT") {
		t.Fatalf("an empty host must be refused at startup: %v %s", err, out)
	}
}

// A remote port that cannot be used stops serve before it writes serve.json or creates a socket.
func TestServeListenRemoteFailureLeavesNothing(t *testing.T) {
	f := newServeFixture(t)
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	for _, remote := range []string{taken.Addr().String(), "127.0.0.1:99999"} {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		out, err := f.serveCmd(ctx, "--listen-remote", remote).CombinedOutput()
		timedOut := ctx.Err() != nil
		cancel()
		if timedOut || err == nil {
			t.Fatalf("%s: serve must fail: %v %s", remote, err, out)
		}
		for _, name := range []string{"serve.json", "admin.sock", "agent.sock"} {
			if _, err := os.Lstat(filepath.Join(f.state, name)); err == nil {
				t.Errorf("%s: %s left behind", remote, name)
			}
		}
	}
}
