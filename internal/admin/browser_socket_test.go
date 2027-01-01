package admin

import (
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestBrowserSignedIntent(t *testing.T) {
	k := newCore(t)
	pub, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	scope := BrowserCredential{Name: "qa", Account: "test@example.com", Principal: "test", Instance: "test", Access: "free", Origin: "https://example.com"}
	const marker = "fictional-test-marker"
	if _, err := k.changeBrowser(scope.Name, &scope, []byte(marker), "POST", ""); err != nil {
		t.Fatal(err)
	}
	var signed browserWire
	spec := browserIntent{Operation: "fill_password", Reference: scope.Name, Principal: scope.Principal,
		Instance: scope.Instance, Origin: scope.Origin, Target: "target", Loader: "loader",
		Selector: "#password", AccountSelector: "#username"}
	run := func(intent browserIntent, want string, replay bool) string {
		t.Helper()
		server, client := net.Pipe()
		defer client.Close()
		client.SetDeadline(time.Now().Add(time.Second))
		go func() { defer server.Close(); k.browserExchange(server, pub, Peer{}, nil) }()
		dec, enc := json.NewDecoder(client), json.NewEncoder(client)
		receive := func() browserWire {
			t.Helper()
			var message browserWire
			if err := dec.Decode(&message); err != nil {
				t.Fatal(err)
			}
			return message
		}
		challenge := receive()
		if !replay {
			intent.Challenge = challenge.Challenge
			intent.ExpiresAt = time.Now().Add(time.Second).UnixMilli()
			body, err := json.Marshal(intent)
			if err != nil {
				t.Fatal(err)
			}
			signed = browserWire{Payload: body, Signature: ed25519.Sign(private, body)}
		}
		if err := enc.Encode(signed); err != nil {
			t.Fatal(err)
		}
		values := 0
		for {
			msg := receive()
			if msg.Error != "" || msg.Receipt != "" || msg.Access != "" {
				if want != msg.Error {
					t.Fatalf("error = %q, want %q", msg.Error, want)
				}
				wantValues := 0
				if want == "" && intent.Operation == "fill_password" {
					wantValues = 1
				}
				if values != wantValues {
					t.Fatalf("CDP calls carrying the QA value = %d, want %d", values, wantValues)
				}
				if intent.Operation == "browser_policy" && msg.Error == "" {
					return msg.Access + ":" + msg.Revision
				}
				return msg.Receipt
			}
			var result string
			switch msg.Method {
			case "Page.getFrameTree":
				result = `{"frameTree":{"frame":{"id":"root","loaderId":"loader","securityOrigin":"https://example.com","url":"https://example.com/` + strings.Repeat("x", 12<<10) + `"}}}`
			case "Page.createIsolatedWorld":
				result = `{"executionContextId":12}`
			case "Runtime.evaluate":
				result = `{"result":{"objectId":"element"}}`
			case "Runtime.callFunctionOn":
				b, _ := json.Marshal(msg.Params)
				if strings.Contains(string(b), marker) {
					values++
				}
				result = `{"result":{"value":{"s":"ok","origin":"https://example.com","type":"password"}}}`
			default:
				t.Fatalf("unexpected method %s", msg.Method)
			}
			if err := enc.Encode(browserWire{Result: json.RawMessage(result)}); err != nil {
				t.Fatal(err)
			}
		}
	}
	other := spec
	other.Principal = "other"
	run(other, "scope_denied", false)
	other = spec
	other.Origin = "https://other.example.com"
	run(other, "scope_denied", false)
	other = spec
	other.Loader = "changed"
	run(other, "document_denied", false)
	receipt := run(spec, "", false)
	run(spec, "attestation_invalid", true)
	submit := spec
	submit.Operation, submit.Receipt = "submit_login", receipt
	run(submit, "", false)
	run(submit, "receipt_denied", false)
	submit.Receipt = run(spec, "", false)
	policy := spec
	policy.Operation = "browser_policy"
	if got := run(policy, "", false); !strings.HasPrefix(got, "free:") {
		t.Fatal("free policy unavailable")
	}
	for _, access := range []string{"human", "agent:reviewer@owner/workspace"} {
		stored, err := k.changeBrowser(scope.Name, nil, nil, "PATCH", access)
		if err != nil || run(policy, "", false) != access+":"+stored.Revision || stored.Revision == "" {
			t.Fatal("approval policy unavailable")
		}
		run(spec, "approval_required", false)
		approved := spec
		approved.ApprovedRevision = stored.Revision
		run(approved, "", false)
		if _, err := k.changeBrowser(scope.Name, nil, []byte(marker), "PUT", ""); err != nil {
			t.Fatal(err)
		}
		run(approved, "approval_required", false)
	}
	if _, err := k.changeBrowser(scope.Name, nil, nil, "PATCH", "deny"); err != nil {
		t.Fatal(err)
	}
	run(policy, "scope_denied", false)
	run(spec, "scope_denied", false)
	if _, err := k.changeBrowser(scope.Name, nil, nil, "DELETE", ""); err != nil {
		t.Fatal(err)
	}
	run(submit, "scope_denied", false)
}

func TestBrowserSocketDirectoryRefusesUntrustedAncestors(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(root, "safe")
	if err := os.Mkdir(child, 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := openBrowserSocketDirectory(child)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	link := filepath.Join(root, "link")
	if err := os.Symlink(child, link); err != nil {
		t.Fatal(err)
	}
	if f, err := openBrowserSocketDirectory(link); err == nil {
		f.Close()
		t.Fatal("symlink accepted")
	}
	if err := os.Chmod(root, 0o777); err != nil {
		t.Fatal(err)
	}
	if f, err := openBrowserSocketDirectory(child); err == nil {
		f.Close()
		t.Fatal("writable ancestor accepted")
	}
}

// browserOverSocket runs one signed exchange on the daemon's socket, so the
// peer credentials come from the kernel, and returns the last message.
func browserOverSocket(t *testing.T, sock string, private ed25519.PrivateKey, intent browserIntent) browserWire {
	t.Helper()
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	dec, enc := json.NewDecoder(conn), json.NewEncoder(conn)
	var challenge browserWire
	if err := dec.Decode(&challenge); err != nil {
		t.Fatalf("challenge: %v", err)
	}
	intent.Challenge = challenge.Challenge
	intent.ExpiresAt = time.Now().Add(time.Second).UnixMilli()
	body, err := json.Marshal(intent)
	if err != nil {
		t.Fatal(err)
	}
	if err := enc.Encode(browserWire{Payload: body, Signature: ed25519.Sign(private, body)}); err != nil {
		t.Fatal(err)
	}
	var last browserWire
	for {
		if err := dec.Decode(&last); err != nil {
			return last
		}
		if last.Error != "" || last.Receipt != "" || last.Access != "" {
			return last
		}
		// Any other message is a CDP call: the refusals and the policy read
		// exercised here never send one, which this test checks.
		t.Fatalf("unexpected call %s", last.Method)
	}
}

// One audit line per refusal and per acceptance, carrying the operation and
// the peer identity read from the kernel, never the value.
func TestBrowserSocketJournal(t *testing.T) {
	k := newCore(t)
	pub, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	const marker = "fictional-journal-marker"
	scope := BrowserCredential{Name: "qa", Account: "test@example.com", Principal: "test", Instance: "test", Access: "free", Origin: "https://example.com"}
	if _, err := k.changeBrowser(scope.Name, &scope, []byte(marker), "POST", ""); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(shortSocketDir(t), "browser.sock")
	ln, err := k.ServeBrowserSocket(sock, pub, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	spec := browserIntent{Operation: "fill_password", Reference: scope.Name, Principal: scope.Principal,
		Instance: scope.Instance, Origin: scope.Origin, Target: "target", Loader: "loader", Selector: "#password"}
	unknown := spec
	unknown.Reference = "absent"
	if msg := browserOverSocket(t, sock, private, unknown); msg.Error != "scope_denied" {
		t.Fatalf("unknown reference = %q, want scope_denied", msg.Error)
	}
	policy := spec
	policy.Operation = "browser_policy"
	if msg := browserOverSocket(t, sock, private, policy); msg.Error != "" || msg.Access != "free" {
		t.Fatalf("policy read = %q / %q", msg.Error, msg.Access)
	}

	lines := auditLines(t, k)
	denied := linesWithResult(lines, "browser-denied")
	if len(denied) != 1 || denied[0]["reason"] != "scope_denied (fill_password)" {
		t.Fatalf("refusal lines = %v, want one scope_denied (fill_password)", denied)
	}
	allowed := linesWithResult(lines, "browser-policy")
	if len(allowed) != 1 || allowed[0]["reason"] != "browser access read (browser_policy)" || allowed[0]["secret"] != scope.Name {
		t.Fatalf("acceptance lines = %v, want one browser_policy read of qa", allowed)
	}
	name, _ := user.LookupId(strconv.Itoa(os.Getuid()))
	want := "uid=" + strconv.Itoa(os.Getuid())
	if name != nil {
		want += " user=" + name.Username
	}
	for _, line := range append(denied, allowed...) {
		peer, _ := line["peer"].(string)
		if !strings.HasPrefix(peer, want) {
			t.Fatalf("peer = %q, want it to start with %q", peer, want)
		}
	}
	if b, err := os.ReadFile(k.AuditPath()); err != nil {
		t.Fatal(err)
	} else if strings.Contains(string(b), marker) {
		t.Fatal("the value reached the log")
	} else if chain := verifyChain(b); !chain.OK {
		t.Fatal("the audit chain is broken")
	}
}

// A connection from a UID the socket does not serve is one refusal, coalesced.
func TestBrowserSocketRefusedPeerIsJournaled(t *testing.T) {
	k := newCore(t)
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(shortSocketDir(t), "browser.sock")
	ln, err := k.ServeBrowserSocket(sock, pub, os.Getuid()+1)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	for i := 0; i < 2; i++ {
		conn, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 16)
		if n, _ := conn.Read(buf); n != 0 {
			t.Fatalf("refused peer got %q", buf[:n])
		}
		conn.Close()
	}
	denied := linesWithResult(auditLines(t, k), "browser-denied")
	if len(denied) != 1 {
		t.Fatalf("refusal lines = %v, want one line for both connections", denied)
	}
	reason, _ := denied[0]["reason"].(string)
	peer, _ := denied[0]["peer"].(string)
	if reason != "peer uid refused" || !strings.HasPrefix(peer, "uid="+strconv.Itoa(os.Getuid())+" user=") {
		t.Fatalf("refusal = %q / %q", reason, peer)
	}
}

// linesWithResult keeps the audit lines carrying one result.
func linesWithResult(lines []map[string]any, result string) []map[string]any {
	var out []map[string]any
	for _, line := range lines {
		if r, _ := line["result"].(string); r == result {
			out = append(out, line)
		}
	}
	return out
}

// shortSocketDir: a directory outside the long temporary path of a test, since a Unix socket path is limited to
// about a hundred bytes.
func shortSocketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "consigne-browser")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// waitForAudit polls the audit file until it holds at least n lines of one result.
func waitForAudit(t *testing.T, k *Core, result string, n int) []map[string]any {
	t.Helper()
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); {
		if lines := linesWithResult(auditLines(t, k), result); len(lines) >= n {
			return lines
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("no %d line(s) with result %q in the audit log", n, result)
	return nil
}

// A burst of refusals from one peer is one line, and the balance of the window
// is written when the window closes and when the socket shuts down.
func TestBrowserDenialsCoalesce(t *testing.T) {
	k := newCore(t)
	d := newBrowserDenials(k, 40*time.Millisecond)
	const peer = "uid=450 user=svc pid=1"
	for i := 0; i < 100; i++ {
		d.note("attestation_missing", 450, peer, time.Now())
	}
	if lines := linesWithResult(auditLines(t, k), "browser-denied"); len(lines) != 1 {
		t.Fatalf("lines = %d, want the burst coalesced into one", len(lines))
	}
	// End of the window: the 99 refusals it counted are reported, not lost.
	lines := waitForAudit(t, k, "browser-denied", 2)
	if len(lines) != 2 || lines[1]["reason"] != "attestation_missing (99 similar refusals suppressed)" || lines[1]["peer"] != peer {
		t.Fatalf("summary = %v", lines)
	}
	// Shutdown: the balance of the open window is reported too.
	other := newCore(t)
	long := newBrowserDenials(other, time.Hour)
	long.note("attestation_invalid", 450, peer, time.Now())
	long.note("attestation_invalid", 450, peer, time.Now())
	if lines := linesWithResult(auditLines(t, other), "browser-denied"); len(lines) != 1 {
		t.Fatalf("lines = %d, want one", len(lines))
	}
	long.flush()
	if lines := linesWithResult(auditLines(t, other), "browser-denied"); len(lines) != 2 ||
		lines[1]["reason"] != "attestation_invalid (1 similar refusals suppressed)" {
		t.Fatalf("flush = %v", lines)
	}
	// A refused connection of another code is its own window.
	if lines := linesWithResult(auditLines(t, other), "browser-denied"); len(lines) != 2 {
		t.Fatalf("lines = %d, want 2", len(lines))
	}
	long.flush()
	if lines := linesWithResult(auditLines(t, other), "browser-denied"); len(lines) != 2 {
		t.Fatalf("a flushed window must not write twice: %v", lines)
	}
}

// A connection that says nothing costs one line for the whole burst, and the
// balance is written when the socket is closed.
func TestBrowserQuietConnectionsAreCoalesced(t *testing.T) {
	k := newCore(t)
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(shortSocketDir(t), "browser.sock")
	ln, err := k.ServeBrowserSocket(sock, pub, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	quiet := func() {
		t.Helper()
		conn, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		// Say nothing and close the sending side: the daemon reads an end of
		// file where an attestation should be.
		if err := conn.(*net.UnixConn).CloseWrite(); err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, conn)
	}
	for i := 0; i < 100; i++ {
		quiet()
	}
	lines := waitForAudit(t, k, "browser-denied", 1)
	time.Sleep(100 * time.Millisecond)
	lines = linesWithResult(auditLines(t, k), "browser-denied")
	if len(lines) != 1 || lines[0]["reason"] != "attestation_missing" {
		t.Fatalf("lines = %v, want one attestation_missing for the burst", lines)
	}
	// Closing the socket reports the balance of the window.
	flusher, ok := ln.(*browserFlushListener)
	if !ok {
		t.Fatal("the socket does not flush its pending refusal lines on close")
	}
	flusher.denials.note("attestation_invalid", os.Getuid(), "uid=x", time.Now())
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	lines = waitForAudit(t, k, "browser-denied", 3)
	summary := false
	for _, line := range lines {
		if reason, _ := line["reason"].(string); strings.HasPrefix(reason, "attestation_missing (") && strings.Contains(reason, "similar refusals suppressed") {
			summary = true
		}
	}
	if !summary {
		t.Fatalf("lines = %v, want the balance of the burst written on close", lines)
	}
}
