package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestBrowserCredentialLifecycle(t *testing.T) {
	k := newCore(t)
	const name = "qa/browser"
	const requestPath = "/v1/browser-secrets/qa%2Fbrowser"
	const marker = "fictional-password-test-marker"
	const replacement = "fictional-password-test-replaced"
	headers := map[string]string{
		"X-Browser-Account": "qa@example.com", "X-Browser-Origin": "https://login.example.com",
		"X-Browser-Access": "free", "X-Browser-Principal": "qa-agent", "X-Browser-Instance": "qa-profile",
	}
	call := func(handler http.Handler, method, value string, want int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, requestPath, strings.NewReader(value))
		for key, val := range headers {
			req.Header.Set(key, val)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("%s: status = %d, want %d", method, rec.Code, want)
		}
		if strings.Contains(rec.Body.String(), marker) || strings.Contains(rec.Body.String(), replacement) {
			t.Fatal("response contains credential value")
		}
		return rec
	}
	h := k.Handler()
	call(h, "POST", strings.Repeat("x", (16<<10)+1), 400)
	call(h, "POST", "", 400)
	call(h, "POST", marker, 200)
	call(h, "POST", replacement, 409)
	if len(k.List()) != 0 || k.E.SecretCount() != 0 {
		t.Fatal("browser credential exposed by the legacy engine")
	}
	if _, err := k.Add(name, []byte(replacement), rule0, ""); err == nil {
		t.Fatal("legacy add reused a browser reference")
	}
	call(h, "PUT", replacement, 200)
	k.Lock()
	call(h, "GET", "", 423)
	if err := k.Unlock([]byte("test passphrase 123")); err != nil {
		t.Fatal(err)
	}
	rec := call(h, "GET", "", 200)
	var metadata BrowserCredential
	if err := json.Unmarshal(rec.Body.Bytes(), &metadata); err != nil || metadata.Name != name ||
		metadata.Origin != headers["X-Browser-Origin"] || metadata.Principal != headers["X-Browser-Principal"] ||
		metadata.Instance != headers["X-Browser-Instance"] || metadata.Account != headers["X-Browser-Account"] {
		t.Fatal("scope missing after unlock")
	}
	_, stored, err := decodeBrowser(k.c.Values[browserKeyPrefix+name].Bytes())
	if err != nil || !bytes.Equal(stored, []byte(replacement)) {
		t.Fatal("replacement missing after unlock")
	}
	for _, handler := range []http.Handler{k.AgentHandler(), k.PublicAgentHandler()} {
		call(handler, "POST", marker, 404)
	}
	call(h, "DELETE", "", 200)
	call(h, "GET", "", 404)
	content, err := os.ReadFile(k.VaultPath())
	if err != nil || bytes.Contains(content, []byte(marker)) || bytes.Contains(content, []byte(replacement)) ||
		bytes.Contains(logBuf.Bytes(), []byte(marker)) || bytes.Contains(logBuf.Bytes(), []byte(replacement)) {
		t.Fatal("credential was present in persisted output")
	}
}

func TestBrowserExactOrigin(t *testing.T) {
	m := BrowserCredential{Name: "qa", Account: "test", Principal: "test", Instance: "test", Access: "free"}
	for _, origin := range []string{"https://example.com", "https://example.com:8443", "https://[::1]:8443"} {
		m.Origin = origin
		if err := m.Validate(); err != nil {
			t.Errorf("rejected %s: %v", origin, err)
		}
	}
	for _, origin := range []string{
		"http://example.com", "https://*.example.com", "https://example.com/", "https://example.com?",
		"https://user@example.com", "https://example.com:443", "https://example.com:00080",
		"https://example.com:", "https://example.com/#fragment", "https://Example.com",
		"https://127.1", "https://2130706433", "https://0x7f000001", "https://example.123",
	} {
		m.Origin = origin
		if err := m.Validate(); err == nil {
			t.Errorf("accepted %s", origin)
		}
	}
}

func TestBrowserSubmitMode(t *testing.T) {
	m := BrowserCredential{Name: "qa", Account: "test", Principal: "test", Instance: "test", Access: "free", Origin: "https://example.com"}
	for submit, ok := range map[string]bool{"": true, "post": true, "script": true, "get": false, "Script": false} {
		m.Submit = submit
		if err := m.Validate(); (err == nil) != ok {
			t.Errorf("submit %q: %v", submit, err)
		}
	}
	// A record written before the field existed is a post-only enrollment.
	old, value, err := decodeBrowser([]byte(`{"name":"qa","account":"a","principal":"p","instance":"i","origin":"https://example.com"}` + "\nv"))
	if err != nil || old.SubmitMode() != "post" || string(value) != "v" {
		t.Fatalf("old record: %+v %v", old, err)
	}
}

func TestBrowserSubmitModeEnrollment(t *testing.T) {
	k := newCore(t)
	h := k.Handler()
	for name, submit := range map[string]string{"plain": "", "scripted": "script"} {
		req := httptest.NewRequest("POST", "/v1/browser-secrets/"+name, strings.NewReader("fictional-password"))
		for key, val := range map[string]string{
			"X-Browser-Account": "qa@example.com", "X-Browser-Origin": "https://login.example.com",
			"X-Browser-Access": "free", "X-Browser-Principal": "qa-agent", "X-Browser-Instance": "qa-profile",
			"X-Browser-Submit": submit,
		} {
			req.Header.Set(key, val)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		want := map[string]string{"plain": "post", "scripted": "script"}[name]
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"submit":"`+want+`"`) {
			t.Fatalf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
		// A change of policy keeps the declared mode.
		stored, err := k.changeBrowser(name, nil, nil, "PATCH", "human")
		if err != nil || stored.SubmitMode() != want {
			t.Fatalf("%s after update: %+v %v", name, stored, err)
		}
	}
}
