package admin

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/agentproto/consigne/internal/engine"
)

// A path limit does not accept "." or ".." segments, plain or encoded.
func TestPathPrefixRefusesDotSegments(t *testing.T) {
	k := newCore(t)
	k.Listen = "127.0.0.1:1"
	limited := ruleFor("prod.example.com")
	limited.PathPrefixes = []string{"/v1/"}
	if _, err := k.AddOpts("acme/prod/KEY", []byte(canaryValue(t)), limited, AddOpts{}); err != nil {
		t.Fatal(err)
	}
	free := ruleFor("free.example.com")
	free.PathPrefixes = nil
	if _, err := k.AddOpts("acme/prod/FREE", []byte(canaryValue(t)), free, AddOpts{}); err != nil {
		t.Fatal(err)
	}
	sess := k.E.NewSession("t", time.Hour)
	decide := func(name, host, target string) *engine.Decision {
		h := http.Header{"Authorization": {"Bearer " + fakeOf(t, k, name)}}
		return k.E.Evaluate(&engine.Req{Session: sess.ID, Scheme: "https", Authority: host + ":443", Method: "GET", Target: target, Header: h})
	}
	for _, target := range []string{
		"/v1/../admin", "/v1/./x", "/v1/..", "/v1/%2e%2e/admin", "/v1/%2E./admin", "/v1/.%2e", "/v1/%2e/x",
		"/v1/..%2fadmin", "/v1/x%2f..%2f..%2fadmin", "/v1/..%5cadmin", "/v1/..\\admin", "/v1/..;/admin",
		"/v1/%252e%252e/admin", "/v1/x%3f/../admin", "/v1/x%23/../admin", "/v1/..#x", "/v1/..?q=1",
		// A "%" left over after a first decoding does not stop the check.
		"/v1/%252e%252e/admin/%25", "/v1/..%252fadmin/100%25",
		// A very long path, encoded over and over.
		"/v1/%" + strings.Repeat("25", 15000) + "41",
	} {
		if d := decide("acme/prod/KEY", "prod.example.com", target); d.Allow || d.Status != 403 {
			t.Errorf("%q: allow=%v status=%d, want 403", target, d.Allow, d.Status)
		}
	}
	for _, target := range []string{
		"/v1/x", "/v1/", "/v1/.well-known/x", "/v1/a..b", "/v1/...", "/v1/x?path=../y", "/v1/x#/..", "/v1/100%25",
	} {
		if d := decide("acme/prod/KEY", "prod.example.com", target); !d.Allow {
			t.Errorf("%q: refused: %s", target, d.Reason)
		}
	}
	// Without a path limit, nothing changes.
	if d := decide("acme/prod/FREE", "free.example.com", "/v1/../admin"); !d.Allow {
		t.Errorf("no path limit: refused: %s", d.Reason)
	}
}
