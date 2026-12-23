package mcp

import (
	"bytes"
	"encoding/json"
	"regexp"
	"sort"
	"strings"
	"testing"
)

type fake struct{ calls []string }

func (f *fake) Do(method, path string, body []byte) (int, []byte, error) {
	f.calls = append(f.calls, method+" "+path+" "+string(body))
	switch {
	case path == "/v1/secrets":
		return 200, []byte(`[{"name":"ANTHROPIC","profile":"anthropic","origins":["https://api.anthropic.com"],"methods":["GET"]}]`), nil
	case path == "/v1/status":
		return 200, []byte(`{"locked":false,"secrets":1,"sessions":0}`), nil
	case strings.HasPrefix(path, "/v1/log"):
		return 200, []byte(`[{"t":"x","result":"allow","reason":"ok","secret":"ANTHROPIC","note":"Bearer sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAA"}]`), nil // a simulated daemon leak
	case path == "/v1/requests":
		return 200, []byte(`{"id":"req_0123456789","status":"pending"}`), nil
	}
	return 404, []byte(`{"error":"unknown"}`), nil
}

func rpc(t *testing.T, s *Server, msgs ...string) []map[string]any {
	var out bytes.Buffer
	if err := s.Serve(strings.NewReader(strings.Join(msgs, "\n")+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	var res []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("non-JSON output: %q", l)
		}
		res = append(res, m)
	}
	return res
}

func TestProtocol(t *testing.T) {
	s := &Server{Backend: &fake{}, Version: "t"}
	r := rpc(t, s,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","clientInfo":{"name":"x","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":4,"method":"secrets/write"}`,
		`not json`,
		`[{"jsonrpc":"2.0","id":5,"method":"ping"}]`)
	if len(r) != 6 { // the notification gets no response
		t.Fatalf("%d responses: %v", len(r), r)
	}
	if r[0]["result"].(map[string]any)["protocolVersion"] != "2024-11-05" {
		t.Error("version negotiation")
	}
	tools := r[1]["result"].(map[string]any)["tools"].([]any)
	names := map[string]bool{}
	for _, x := range tools {
		names[x.(map[string]any)["name"].(string)] = true
	}
	for _, n := range []string{"secrets_list", "secrets_profiles", "secrets_status", "secrets_audit_tail", "secrets_request_access", "secrets_request_status"} {
		if !names[n] {
			t.Errorf("outil manquant : %s", n)
		}
	}
	for n := range names {
		if strings.Contains(n, "add") || strings.Contains(n, "unlock") || strings.Contains(n, "approve") || strings.Contains(n, "get_value") || strings.Contains(n, "reveal") {
			t.Errorf("forbidden tool exposed: %s", n)
		}
	}
	if r[3]["error"].(map[string]any)["code"].(float64) != -32601 || r[4]["error"].(map[string]any)["code"].(float64) != -32700 || r[5]["error"].(map[string]any)["code"].(float64) != -32600 {
		t.Errorf("error codes: %v %v %v", r[3], r[4], r[5])
	}
}

func call(name, args string) string {
	return `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"` + name + `","arguments":` + args + `}}`
}

func TestToolsAndRefusals(t *testing.T) {
	f := &fake{}
	s := &Server{Backend: f, Version: "t"}
	for _, bad := range []string{
		call("secrets_add", `{"name":"X","value":"v"}`), call("secrets_unlock", `{"passphrase":"p"}`), call("secrets_approve", `{"id":"req_0123456789"}`),
		call("secrets_request_access", `{"secret":"ANTHROPIC","reason":"r","methods":["POST"],"value":"sk-x"}`), // unknown field refused
		call("secrets_list", `{"reveal":true}`), call("secrets_request_status", `{"id":"../admin"}`), call("secrets_audit_tail", `{"n":1000}`),
	} {
		r := rpc(t, s, bad)
		if r[0]["error"] == nil {
			t.Errorf("must be refused: %s → %v", bad, r[0])
		}
	}
	if len(f.calls) != 0 {
		t.Fatalf("no call to the daemon for refused requests: %v", f.calls)
	}
	r := rpc(t, s, call("secrets_request_access", `{"secret":"ANTHROPIC","reason":"need to write","methods":["POST"],"path_prefixes":["/v1/"]}`))
	if r[0]["error"] != nil || r[0]["result"].(map[string]any)["isError"] != false {
		t.Fatal(r[0])
	}
	if len(f.calls) != 1 || !strings.HasPrefix(f.calls[0], "POST /v1/requests ") || strings.Contains(f.calls[0], "value") {
		t.Fatalf("%v", f.calls)
	}
	// guard: a secret in the reason never reaches the daemon
	f.calls = nil
	r = rpc(t, s, call("secrets_request_access", `{"secret":"A","reason":"my key is sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAA"}`))
	if r[0]["result"].(map[string]any)["isError"] != true || len(f.calls) != 0 {
		t.Fatal("a request containing a key must be refused on the MCP server side")
	}
	// guard: a simulated daemon leak is masked in the MCP response
	r = rpc(t, s, call("secrets_audit_tail", `{"n":5}`))
	txt := r[0]["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if strings.Contains(txt, "sk-ant-api03-AAAA") || !strings.Contains(txt, "[REDACTED]") {
		t.Fatalf("output guard: %s", txt)
	}
	// profiles: 8 providers, no value
	r = rpc(t, s, call("secrets_profiles", `{}`))
	txt = r[0]["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if strings.Count(txt, `"name"`) != 8 {
		t.Fatalf("profils : %s", txt)
	}
}

func TestGuardNoFalsePositive(t *testing.T) {
	for _, ok := range []string{"task-manager-service-name-long", "ANTHROPIC", "https://api.anthropic.com/v1/messages", "GET,HEAD", "pending"} {
		if Guard(ok) != ok {
			t.Errorf("false positive: %s", ok)
		}
	}
	for _, bad := range []string{"sk_live_" + strings.Repeat("a", 20), "Authorization: Bearer abcdefghijklmnopqrstuvwx", "-----BEGIN PRIVATE KEY-----", "AKIA" + strings.Repeat("A", 16)} {
		if Guard(bad) == bad {
			t.Errorf("not masked: %s", bad)
		}
	}
}

// publicFake mimics the public agent lane: allowlisted routes only, reduced answers, no log.
type publicFake struct{ calls []string }

func (f *publicFake) Lane() string { return LanePublic }
func (f *publicFake) Do(method, path string, body []byte) (int, []byte, error) {
	f.calls = append(f.calls, method+" "+path)
	switch {
	case strings.HasPrefix(path, "/v1/secrets"):
		return 200, []byte(`[{"name":"ANTHROPIC","env_vars":["ANTHROPIC_API_KEY"]}]`), nil
	case path == "/v1/status":
		return 200, []byte(`{"locked":false}`), nil
	case path == "/v1/requests":
		return 200, []byte(`{"id":"req_0123456789","status":"pending"}`), nil
	case strings.HasPrefix(path, "/v1/requests/"):
		return 200, []byte(`{"id":"req_0123456789","status":"pending"}`), nil
	}
	return 404, []byte(`{"error":"not available through agent.sock"}`), nil
}

func resultOf(t *testing.T, m map[string]any) (map[string]any, bool) {
	t.Helper()
	res, _ := m["result"].(map[string]any)
	if res == nil {
		t.Fatalf("no result: %v", m)
	}
	txt := res["content"].([]any)[0].(map[string]any)["text"].(string)
	var v map[string]any
	if err := json.Unmarshal([]byte(txt), &v); err != nil {
		t.Fatalf("not JSON: %q", txt)
	}
	return v, res["isError"] == true
}

func TestPublicLane(t *testing.T) {
	f := &publicFake{}
	s := &Server{Backend: f, Version: "t"}
	// allowed tools keep working
	for _, c := range []struct{ call, key string }{
		{call("secrets_list", `{}`), "secrets"},
		{call("secrets_status", `{}`), "locked"},
		{call("secrets_request_access", `{"secret":"ANTHROPIC","reason":"need it","methods":["POST"]}`), "id"},
		{call("secrets_request_status", `{"id":"req_0123456789"}`), "status"},
	} {
		v, isErr := resultOf(t, rpc(t, s, c.call)[0])
		if isErr || v[c.key] == nil {
			t.Errorf("%s must work on the public lane: %v", c.call, v)
		}
	}
	// admin-only tools answer a structured lane_unavailable, without calling the daemon
	f.calls = nil
	for _, c := range []string{call("secrets_audit_tail", `{"n":5}`), call("secrets_profiles", `{}`)} {
		v, isErr := resultOf(t, rpc(t, s, c)[0])
		if !isErr || v["code"] != CodeLaneUnavailable || v["lane"] != LanePublic || v["tool"] == nil {
			t.Errorf("expected lane_unavailable: %v", v)
		}
	}
	if len(f.calls) != 0 {
		t.Fatalf("lane-gated tools must not reach the daemon: %v", f.calls)
	}
	// explicit lane on the server wins over the backend; the agent lane serves every tool
	s = &Server{Backend: &fake{}, Version: "t", Lane: LaneAgent}
	if v, isErr := resultOf(t, rpc(t, s, call("secrets_audit_tail", `{"n":5}`))[0]); isErr {
		t.Errorf("agent lane: %v", v)
	}
}

func TestEveryToolHasLanes(t *testing.T) {
	for _, d := range toolDefs() {
		if len(toolLanes[d.Name]) == 0 {
			t.Errorf("tool %s has no lane declared", d.Name)
		}
	}
	if len(toolLanes) != len(toolDefs()) {
		t.Error("toolLanes lists a tool that does not exist")
	}
}

// Structure test: no tool schema may accept (or be named after) a secret value, passphrase, token or fake token.
func TestSchemasAcceptNoValue(t *testing.T) {
	// the exact allowed property set per tool: adding any property (whatever its name) must be a conscious change here
	wantProps := map[string][]string{
		"secrets_list": {"spaces"}, "secrets_profiles": {}, "secrets_status": {},
		"secrets_audit_tail":     {"n"},
		"secrets_request_access": {"label", "methods", "path_prefixes", "reason", "secret", "space", "ttl"},
		"secrets_request_status": {"id"},
		"spaces_list":            {},
		"space_names":            {"space"},
		"space_request_access":   {"duration", "label", "reason", "space"},
	}
	bad := regexp.MustCompile(`(?i)value|passphrase|password|token|fake|key|credential|secret_value|plaintext`)
	for _, d := range toolDefs() {
		if d.InputSchema["additionalProperties"] != false {
			t.Errorf("%s: schema must be closed", d.Name)
		}
		props, _ := d.InputSchema["properties"].(map[string]any)
		var got []string
		for k, v := range props {
			got = append(got, k)
			if bad.MatchString(k) {
				t.Errorf("%s: property %q could carry a value", d.Name, k)
			}
			// no nested object, no free-form schema: only scalars and flat lists
			pm, _ := v.(map[string]any)
			switch pm["type"] {
			case "string":
				// every string is bounded: an enum, or a maxLength small enough not to carry a credential-sized payload
				ml, _ := pm["maxLength"].(int)
				_, en := pm["enum"]
				if !en && (ml < 1 || ml > 200) {
					t.Errorf("%s.%s: string needs an enum or a maxLength of 200 at most (got %v)", d.Name, k, pm["maxLength"])
				}
				if (k == "reason" && ml > MaxReason) || (k == "label" && ml > MaxLabel) {
					t.Errorf("%s.%s: maxLength %d too large", d.Name, k, ml)
				}
			case "integer":
			case "array":
				it, _ := pm["items"].(map[string]any)
				if it["type"] != "string" {
					t.Errorf("%s.%s: array items must be strings: %v", d.Name, k, it)
				}
				if mi, _ := pm["maxItems"].(int); mi < 1 || mi > 16 {
					t.Errorf("%s.%s: array needs a maxItems of 16 at most", d.Name, k)
				}
				if iml, _ := it["maxLength"].(int); it["enum"] == nil && (iml < 1 || iml > 200) {
					t.Errorf("%s.%s: array items need an enum or a maxLength of 200 at most", d.Name, k)
				}
			default:
				t.Errorf("%s.%s: unexpected schema type %v", d.Name, k, pm["type"])
			}
		}
		sort.Strings(got)
		if want := wantProps[d.Name]; strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%s: properties %v, expected exactly %v", d.Name, got, want)
		}
		if bad.MatchString(d.Name) {
			t.Errorf("tool name %q suggests a value", d.Name)
		}
	}
}

func TestSecretsListForwardsSpaces(t *testing.T) {
	f := &publicFake{}
	s := &Server{Backend: f, Version: "t"}
	if v, isErr := resultOf(t, rpc(t, s, call("secrets_list", `{"spaces":["acme/prod","legacy"]}`))[0]); isErr || v["secrets"] == nil {
		t.Fatalf("%v", v)
	}
	if got := f.calls[len(f.calls)-1]; got != "GET /v1/secrets?space=acme%2Fprod&space=legacy" {
		t.Fatalf("forwarded %q", got)
	}
	for _, bad := range []string{`{"spaces":["../x"]}`, `{"spaces":["Acme/prod"]}`, `{"spaces":"acme/prod"}`, `{"spaces":["a/b","c/d","e/f","g/h","i/j","k/l","m/n","o/p","q/r","s/t","u/v","w/x","y/z","a/a","b/b","c/c","d/d"]}`} {
		n := len(f.calls)
		rpc(t, s, call("secrets_list", bad))
		if len(f.calls) != n {
			t.Errorf("%s reached the daemon", bad)
		}
	}
}

// spaceFake answers the space routes and hides a canary that must never be returned.
type spaceFake struct {
	calls []string
	lane  string
}

func (f *spaceFake) Lane() string {
	if f.lane != "" {
		return f.lane
	}
	return LaneAgent
}
func (f *spaceFake) Do(method, path string, body []byte) (int, []byte, error) {
	f.calls = append(f.calls, method+" "+path+" "+string(body))
	switch {
	case path == "/v1/spaces":
		return 200, []byte(`[{"space":"acme/prod","policy":"approval","access":"granted","names":2}]`), nil
	case strings.HasPrefix(path, "/v1/space-names?space="):
		return 200, []byte(`[{"name":"acme/prod/KEY","origins":["https://x.example"],"methods":["GET"]}]`), nil
	case path == "/v1/requests":
		// the daemon answers with more fields than the agent should see
		return 200, []byte(`{"id":"req_0123456789","status":"pending","deduped":true,"uid":501,"reason":"r","note":"CANARY-LEAK"}`), nil
	}
	return 404, []byte(`{"error":"unknown"}`), nil
}

func TestSpaceTools(t *testing.T) {
	f := &spaceFake{}
	s := &Server{Backend: f, Version: "t"}
	v, isErr := resultOf(t, rpc(t, s, call("spaces_list", `{}`))[0])
	if isErr || v["spaces"] == nil {
		t.Fatalf("spaces_list: %v", v)
	}
	v, isErr = resultOf(t, rpc(t, s, call("space_names", `{"space":"acme/prod"}`))[0])
	if isErr || v["names"] == nil || f.calls[len(f.calls)-1] != "GET /v1/space-names?space=acme%2Fprod " {
		t.Fatalf("space_names: %v %v", v, f.calls)
	}
	v, isErr = resultOf(t, rpc(t, s, call("space_request_access", `{"space":"acme/prod","reason":"deploy","duration":"30m"}`))[0])
	if isErr || v["id"] != "req_0123456789" || v["status"] != "pending" || v["deduped"] != true || len(v) != 3 {
		t.Fatalf("space_request_access: %v", v)
	}
	if got := f.calls[len(f.calls)-1]; !strings.Contains(got, `"ttl":"30m"`) || !strings.Contains(got, `"space":"acme/prod"`) || !strings.Contains(got, `"label":"mcp"`) {
		t.Fatalf("forwarded %q", got)
	}
}

func TestSpaceToolsRefuseBadInput(t *testing.T) {
	f := &spaceFake{}
	s := &Server{Backend: f, Version: "t"}
	for _, c := range []string{
		call("space_names", `{"space":"../x"}`), call("space_names", `{}`), call("space_names", `{"space":"Acme/prod"}`),
		call("space_request_access", `{"space":"acme/prod"}`),
		call("space_request_access", `{"space":"acme/prod","reason":""}`),
		call("space_request_access", `{"space":"acme/prod","reason":"`+strings.Repeat("x", 201)+`"}`),
		call("space_request_access", `{"space":"acme/prod","reason":"r","duration":"48h"}`),
		call("space_request_access", `{"space":"acme/prod","reason":"r","duration":"1h","value":"x"}`),
		call("space_request_access", `{"space":"acme/prod","reason":"r","label":"`+strings.Repeat("l", 33)+`"}`),
		call("space_request_access", `{"space":"nope","reason":"r"}`),
		call("spaces_list", `{"space":"acme/prod"}`),
	} {
		n := len(f.calls)
		m := rpc(t, s, c)[0]
		if m["error"] == nil {
			t.Errorf("%s: expected a protocol error, got %v", c, m)
		}
		if len(f.calls) != n {
			t.Errorf("%s reached the daemon", c)
		}
	}
	// a value-shaped reason is refused locally
	n := len(f.calls)
	v, isErr := resultOf(t, rpc(t, s, call("space_request_access", `{"space":"acme/prod","reason":"key sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAA"}`))[0])
	if !isErr || len(f.calls) != n {
		t.Errorf("value in reason must be refused locally: %v", v)
	}
}

func TestSpaceToolsLanes(t *testing.T) {
	f := &spaceFake{lane: LanePublic}
	s := &Server{Backend: f, Version: "t"}
	for _, c := range []string{call("spaces_list", `{}`), call("space_names", `{"space":"acme/prod"}`)} {
		v, isErr := resultOf(t, rpc(t, s, c)[0])
		if !isErr || v["code"] != CodeLaneUnavailable {
			t.Errorf("expected lane_unavailable: %v", v)
		}
	}
	if len(f.calls) != 0 {
		t.Errorf("daemon called: %v", f.calls)
	}
	if v, isErr := resultOf(t, rpc(t, s, call("space_request_access", `{"space":"acme/prod","reason":"r"}`))[0]); isErr || v["id"] == nil {
		t.Errorf("space_request_access on the public lane: %v", v)
	}
}
