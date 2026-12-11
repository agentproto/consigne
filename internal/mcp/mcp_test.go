package mcp

import (
	"bytes"
	"encoding/json"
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
		return 200, []byte(`[{"t":"x","result":"allow","reason":"ok","secret":"ANTHROPIC","note":"Bearer sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAA"}]`), nil // une fuite simulée du démon
	case path == "/v1/requests":
		return 200, []byte(`{"id":"req_0123456789","status":"pending"}`), nil
	}
	return 404, []byte(`{"error":"inconnu"}`), nil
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
			t.Fatalf("sortie non JSON : %q", l)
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
	if len(r) != 6 { // la notification ne reçoit pas de réponse
		t.Fatalf("%d réponses : %v", len(r), r)
	}
	if r[0]["result"].(map[string]any)["protocolVersion"] != "2024-11-05" {
		t.Error("négociation de version")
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
			t.Errorf("outil interdit exposé : %s", n)
		}
	}
	if r[3]["error"].(map[string]any)["code"].(float64) != -32601 || r[4]["error"].(map[string]any)["code"].(float64) != -32700 || r[5]["error"].(map[string]any)["code"].(float64) != -32600 {
		t.Errorf("codes d'erreur : %v %v %v", r[3], r[4], r[5])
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
		call("secrets_request_access", `{"secret":"ANTHROPIC","reason":"r","methods":["POST"],"value":"sk-x"}`), // champ inconnu refusé
		call("secrets_list", `{"reveal":true}`), call("secrets_request_status", `{"id":"../admin"}`), call("secrets_audit_tail", `{"n":1000}`),
	} {
		r := rpc(t, s, bad)
		if r[0]["error"] == nil {
			t.Errorf("doit être refusé : %s → %v", bad, r[0])
		}
	}
	if len(f.calls) != 0 {
		t.Fatalf("aucun appel au démon pour les requêtes refusées : %v", f.calls)
	}
	r := rpc(t, s, call("secrets_request_access", `{"secret":"ANTHROPIC","reason":"besoin d'écrire","methods":["POST"],"path_prefixes":["/v1/"]}`))
	if r[0]["error"] != nil || r[0]["result"].(map[string]any)["isError"] != false {
		t.Fatal(r[0])
	}
	if len(f.calls) != 1 || !strings.HasPrefix(f.calls[0], "POST /v1/requests ") || strings.Contains(f.calls[0], "value") {
		t.Fatalf("%v", f.calls)
	}
	// garde : un secret dans la raison n'atteint jamais le démon
	f.calls = nil
	r = rpc(t, s, call("secrets_request_access", `{"secret":"A","reason":"ma clé est sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAA"}`))
	if r[0]["result"].(map[string]any)["isError"] != true || len(f.calls) != 0 {
		t.Fatal("la demande contenant une clé doit être refusée côté serveur MCP")
	}
	// garde : une fuite simulée du démon est masquée dans la réponse MCP
	r = rpc(t, s, call("secrets_audit_tail", `{"n":5}`))
	txt := r[0]["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if strings.Contains(txt, "sk-ant-api03-AAAA") || !strings.Contains(txt, "[REDACTED]") {
		t.Fatalf("garde de sortie : %s", txt)
	}
	// profils : 8 fournisseurs, aucune valeur
	r = rpc(t, s, call("secrets_profiles", `{}`))
	txt = r[0]["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if strings.Count(txt, `"name"`) != 8 {
		t.Fatalf("profils : %s", txt)
	}
}

func TestGuardNoFalsePositive(t *testing.T) {
	for _, ok := range []string{"task-manager-service-name-long", "ANTHROPIC", "https://api.anthropic.com/v1/messages", "GET,HEAD", "pending"} {
		if Guard(ok) != ok {
			t.Errorf("faux positif : %s", ok)
		}
	}
	for _, bad := range []string{"sk_live_" + strings.Repeat("a", 20), "Authorization: Bearer abcdefghijklmnopqrstuvwx", "-----BEGIN PRIVATE KEY-----", "AKIA" + strings.Repeat("A", 16)} {
		if Guard(bad) == bad {
			t.Errorf("non masqué : %s", bad)
		}
	}
}
