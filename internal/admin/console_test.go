package admin

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/agentproto/consigne/internal/audit"
)

func consoleHTTP(t *testing.T, sock string, method, path string) (int, map[string]string, []byte) {
	t.Helper()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	req, _ := http.NewRequest(method, "http://console"+path, nil)
	if err := req.Write(c); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b := make([]byte, 0)
	buf := make([]byte, 4096)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			b = append(b, buf[:n]...)
		}
		if rerr != nil {
			break
		}
	}
	h := map[string]string{}
	for k, v := range resp.Header {
		if len(v) > 0 {
			h[k] = v[0]
		}
	}
	return resp.StatusCode, h, b
}

func TestConsoleSocketMode(t *testing.T) {
	k := newCore(t)
	sock := filepath.Join(t.TempDir(), "console.sock")
	ln, err := k.ServeConsoleSocket(sock, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	st, err := os.Stat(sock)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode()&os.ModeSocket == 0 || st.Mode().Perm() != 0o666 {
		t.Fatalf("console socket mode = %v, want socket 0666", st.Mode())
	}
}

func TestConsoleSocketRefusesNonAllowedUID(t *testing.T) {
	k := newCore(t)
	uid := os.Getuid()
	peerUID := uid + 1
	pid := 4242
	oldPeerCred := consolePeerCred
	consolePeerCred = func(net.Conn) (int, int, bool) { return peerUID, pid, true }
	defer func() { consolePeerCred = oldPeerCred }()

	logBuf.Reset()
	sock := filepath.Join(t.TempDir(), "console.sock")
	ln, err := k.ServeConsoleSocket(sock, uid)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	code, _, body := consoleHTTP(t, sock, http.MethodGet, "/v1/console/status")
	if code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d: %s", code, string(body))
	}
	if strings.Contains(string(body), "version") || strings.Contains(string(body), "locked") {
		t.Fatalf("refused peer received route output: %s", string(body))
	}
	logged := logBuf.String()
	if !strings.Contains(logged, "console-denied") || !strings.Contains(logged, "uid refused") {
		t.Fatalf("uid refusal not logged: %s", logged)
	}
	if !strings.Contains(logged, "uid="+strconv.Itoa(peerUID)) || !strings.Contains(logged, "pid="+strconv.Itoa(pid)) {
		t.Fatalf("refused peer not logged: %s", logged)
	}
}

func TestConsoleSocketRefusesCredentialFailure(t *testing.T) {
	k := newCore(t)
	oldPeerCred := consolePeerCred
	consolePeerCred = func(net.Conn) (int, int, bool) { return os.Getuid(), 1, false }
	defer func() { consolePeerCred = oldPeerCred }()

	logBuf.Reset()
	sock := filepath.Join(t.TempDir(), "console.sock")
	ln, err := k.ServeConsoleSocket(sock, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	code, _, body := consoleHTTP(t, sock, http.MethodGet, "/v1/console/status")
	if code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d: %s", code, string(body))
	}
	if strings.Contains(string(body), "version") || strings.Contains(string(body), "locked") {
		t.Fatalf("refused peer received route output: %s", string(body))
	}
	logged := logBuf.String()
	if !strings.Contains(logged, "console-denied") || !strings.Contains(logged, "uid=? pid=?") {
		t.Fatalf("credential failure not logged: %s", logged)
	}
}

func TestConsoleSocketRefusalsAreCoalesced(t *testing.T) {
	k := newCore(t)
	oldPeerCred := consolePeerCred
	consolePeerCred = func(net.Conn) (int, int, bool) { return os.Getuid() + 1, 7, true }
	defer func() { consolePeerCred = oldPeerCred }()

	logBuf.Reset()
	sock := filepath.Join(t.TempDir(), "console.sock")
	ln, err := k.ServeConsoleSocket(sock, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	for i := 0; i < 5; i++ {
		if code, _, _ := consoleHTTP(t, sock, http.MethodGet, "/v1/console/status"); code != http.StatusForbidden {
			t.Fatalf("expected 403, got %d", code)
		}
	}
	if n := strings.Count(logBuf.String(), "console-denied"); n != 1 {
		t.Fatalf("expected 1 coalesced refusal line, got %d: %s", n, logBuf.String())
	}
}

func TestDenialLimiter(t *testing.T) {
	d := newDenialLimiter(10*time.Second, 2)
	t0 := time.Unix(1000, 0)
	if ok, n := d.allow(1, t0); !ok || n != 0 {
		t.Fatalf("first refusal must log, got %v %d", ok, n)
	}
	for i := 0; i < 3; i++ {
		if ok, _ := d.allow(1, t0.Add(time.Second)); ok {
			t.Fatal("refusal inside the window must be suppressed")
		}
	}
	if ok, n := d.allow(2, t0); !ok || n != 0 {
		t.Fatal("another UID has its own window")
	}
	if ok, _ := d.allow(3, t0.Add(time.Second)); ok {
		t.Fatal("full table of active peers must not grow")
	}
	if ok, n := d.allow(1, t0.Add(11*time.Second)); !ok || n != 3 {
		t.Fatalf("after the window expected a line with 3 suppressed, got %v %d", ok, n)
	}
	if ok, _ := d.allow(3, t0.Add(30*time.Second)); !ok {
		t.Fatal("expired entries must be evicted to admit new peers")
	}
}

func TestConsoleSocketRefusesLiveSocket(t *testing.T) {
	k := newCore(t)
	sock := filepath.Join(t.TempDir(), "console.sock")
	ln, err := k.ServeConsoleSocket(sock, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if ln2, err := k.ServeConsoleSocket(sock, os.Getuid()); err == nil {
		ln2.Close()
		t.Fatal("second listener must not steal a live socket")
	}
	if code, _, _ := consoleHTTP(t, sock, http.MethodGet, "/v1/console/status"); code != 200 {
		t.Fatalf("first listener broken, code %d", code)
	}
}

func TestConsoleSocketReadOnlyAndUID(t *testing.T) {
	k := newCore(t)
	sock := filepath.Join(t.TempDir(), "console.sock")
	ln, err := k.ServeConsoleSocket(sock, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// status
	code, _, body := consoleHTTP(t, sock, http.MethodGet, "/v1/console/status")
	if code != 200 {
		t.Fatalf("status code=%d body=%s", code, string(body))
	}
	var st struct {
		Locked  bool           `json:"locked"`
		Version string         `json:"version"`
		Counts  *consoleCounts `json:"counts"`
	}
	if err := json.Unmarshal(body, &st); err != nil {
		t.Fatalf("json: %v body=%s", err, string(body))
	}
	if st.Locked || st.Counts == nil || strings.Contains(string(body), "passkeys") {
		t.Fatalf("unexpected status: %+v", st)
	}

	// unknown route refused and logged
	code, _, body = consoleHTTP(t, sock, http.MethodGet, "/v1/secrets")
	if code != 404 {
		t.Fatalf("expected 404, got %d: %s", code, string(body))
	}
	if !strings.Contains(logBuf.String(), "console-denied") || !strings.Contains(logBuf.String(), "GET /v1/secrets") {
		t.Fatalf("denial not logged: %s", logBuf.String())
	}
	if !strings.Contains(logBuf.String(), "uid=") {
		t.Fatalf("peer not logged: %s", logBuf.String())
	}

	// wrong method refused
	code, _, _ = consoleHTTP(t, sock, http.MethodPost, "/v1/console/status")
	if code != 404 {
		t.Fatalf("expected 404 for POST, got %d", code)
	}

	// wrong uid refused
	sock2 := filepath.Join(t.TempDir(), "console2.sock")
	ln2, err := k.ServeConsoleSocket(sock2, os.Getuid()+99999)
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	code, _, body = consoleHTTP(t, sock2, http.MethodGet, "/v1/console/status")
	if code != 403 {
		t.Fatalf("expected 403, got %d: %s", code, string(body))
	}
	if !strings.Contains(logBuf.String(), "uid refused") {
		t.Fatalf("uid refusal not logged: %s", logBuf.String())
	}
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func TestConsoleNeverLeaksSecretValue(t *testing.T) {
	logBuf.Reset()
	k := newCore(t)
	canary := "QA-CANARI-CONSIGNE-" + randomHex(8)
	if _, err := k.AddOpts("svc/console", []byte(canary), rule0, AddOpts{Env: "SVC_TOKEN", Note: "note without secret"}); err != nil {
		t.Fatal(err)
	}
	// generate some audit entries including a deny on the secret
	k.E.Audit.Record(audit.Event{Result: "allow", Secret: "svc/console", Reason: "test"})
	k.E.Audit.Record(audit.Event{Result: "deny", Secret: "svc/console", Reason: "test"})

	sock := filepath.Join(t.TempDir(), "console.sock")
	ln, err := k.ServeConsoleSocket(sock, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	paths := []string{
		"/v1/console/status",
		"/v1/console/secrets",
		"/v1/console/log",
		"/v1/console/log?secret=svc/console&n=50",
	}
	var all []byte
	for _, p := range paths {
		code, _, body := consoleHTTP(t, sock, http.MethodGet, p)
		if code != 200 {
			t.Fatalf("%s code=%d body=%s", p, code, string(body))
		}
		all = append(all, body...)
		all = append(all, '\n')
	}
	// also include audit log on disk
	auditBytes, _ := os.ReadFile(k.AuditPath())
	all = append(all, auditBytes...)

	forbidden := []string{
		canary,
		base64.StdEncoding.EncodeToString([]byte(canary)),
		base64.RawURLEncoding.EncodeToString([]byte(canary)),
		base64.RawStdEncoding.EncodeToString([]byte(canary)),
		hex.EncodeToString([]byte(canary)),
	}
	for _, f := range forbidden {
		if f == "" {
			continue
		}
		if strings.Contains(string(all), f) {
			t.Fatalf("forbidden value found in console output/audit: %q", f)
		}
	}
	// sanity: secret name and note present
	if !strings.Contains(string(all), "svc/console") {
		t.Fatalf("expected secret name in output: %s", string(all))
	}
	if !strings.Contains(string(all), "note without secret") {
		t.Fatalf("expected note in output: %s", string(all))
	}
	// no fake token either
	metas := k.List()
	if len(metas) != 1 {
		t.Fatalf("metas=%d", len(metas))
	}
	if strings.Contains(string(all), metas[0].Fake) {
		t.Fatalf("fake token leaked in console output")
	}
	// console list should include expected fields
	var secrets []map[string]any
	_, _, body := consoleHTTP(t, sock, http.MethodGet, "/v1/console/secrets")
	if err := json.Unmarshal(body, &secrets); err != nil {
		t.Fatal(err)
	}
	if len(secrets) != 1 {
		t.Fatalf("secrets=%d", len(secrets))
	}
	s := secrets[0]
	for _, key := range []string{"name", "rule", "env_var", "note", "created", "replaced", "last_used"} {
		if _, ok := s[key]; !ok {
			t.Fatalf("missing key %s in %v", key, s)
		}
	}
	// last_used should be set from audit
	if s["last_used"] == "" {
		t.Fatalf("last_used not set: %v", s)
	}
	// ensure no fake field
	if _, ok := s["fake"]; ok {
		t.Fatalf("fake field exposed: %v", s)
	}
}

func TestConsoleLogPaginationAndChain(t *testing.T) {
	k := newCore(t)
	// create some events
	for i := 0; i < 5; i++ {
		k.E.Audit.Record(audit.Event{Result: "admin", Secret: "s1", Reason: "e"})
	}
	sock := filepath.Join(t.TempDir(), "console.sock")
	ln, err := k.ServeConsoleSocket(sock, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	code, _, body := consoleHTTP(t, sock, http.MethodGet, "/v1/console/log?n=2")
	if code != 200 {
		t.Fatalf("code=%d body=%s", code, string(body))
	}
	var resp struct {
		Lines []json.RawMessage `json:"lines"`
		Chain struct {
			OK    bool `json:"ok"`
			Lines int  `json:"lines"`
		} `json:"chain"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.Chain.OK || resp.Chain.Lines == 0 {
		t.Fatalf("chain: %+v", resp.Chain)
	}
	if len(resp.Lines) != 2 {
		t.Fatalf("lines=%d", len(resp.Lines))
	}

	// tamper audit
	b, _ := os.ReadFile(k.AuditPath())
	// corrupt a character
	if len(b) > 20 {
		b[20] = 'X'
	}
	if err := os.WriteFile(k.AuditPath(), b, 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, body = consoleHTTP(t, sock, http.MethodGet, "/v1/console/log?n=2")
	if code != 200 {
		t.Fatalf("code=%d", code)
	}
	var resp2 struct {
		Chain struct {
			OK           bool `json:"ok"`
			AlteredAfter *int `json:"altered_after"`
		} `json:"chain"`
	}
	if err := json.Unmarshal(body, &resp2); err != nil {
		t.Fatal(err)
	}
	if resp2.Chain.OK || resp2.Chain.AlteredAfter == nil {
		t.Fatalf("expected altered chain: %s", string(body))
	}

}

func TestConsoleRefusedSilentPeerGets403Quickly(t *testing.T) {
	k := newCore(t)
	oldPeerCred := consolePeerCred
	consolePeerCred = func(net.Conn) (int, int, bool) { return os.Getuid() + 1, 7, true }
	defer func() { consolePeerCred = oldPeerCred }()

	sock := filepath.Join(t.TempDir(), "console.sock")
	ln, err := k.ServeConsoleSocket(sock, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	b, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "403") {
		t.Fatalf("expected 403, got %q", b)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("silent refused peer held for %s", d)
	}
}

func TestDrainRefusedRequestEndsOnSplitHead(t *testing.T) {
	srv, cli := net.Pipe()
	defer srv.Close()
	defer cli.Close()
	go func() {
		_, _ = cli.Write([]byte("GET / HTTP/1.1\r\n\r"))
		time.Sleep(20 * time.Millisecond)
		_, _ = cli.Write([]byte("\n"))
	}()
	start := time.Now()
	drainRefusedRequest(srv)
	if d := time.Since(start); d > 200*time.Millisecond {
		t.Fatalf("drain did not end on the split head terminator: %s", d)
	}
}
