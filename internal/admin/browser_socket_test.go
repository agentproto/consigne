package admin

import (
	"crypto/ed25519"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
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
		go func() { defer server.Close(); k.browserExchange(server, pub) }()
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
