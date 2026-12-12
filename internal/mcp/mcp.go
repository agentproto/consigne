// Package mcp : serveur MCP (Model Context Protocol) du courtier, JSON-RPC 2.0 sur stdio, bibliothèque standard seule.
// Il n'expose que des outils de lecture et de demande ; il n'a ni la phrase de passe, ni accès aux valeurs, et ne parle
// qu'au socket restreint des agents. Chaque réponse passe par une garde anti-fuite.
package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/agentproto/consigne/internal/profiles"
	"io"
	"regexp"
	"strings"
	"sync"
)

const ProtocolLatest = "2025-06-18"

var supportedProtocols = []string{"2025-06-18", "2025-03-26", "2024-11-05"}

// Backend : l'API restreinte des agents du démon.
type Backend interface {
	Do(method, path string, body []byte) (status int, resp []byte, err error)
}

type Server struct {
	Backend Backend
	Version string
	Log     io.Writer // diagnostics (jamais de valeur) ; peut être nil
	// StateDir : dossier d'état, pour fusionner les profils utilisateur (profiles.d) au catalogue ; vide = intégrés seuls.
	StateDir string
	mu       sync.Mutex
	client   string
	inited   bool
}

type rpcReq struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcErr struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (s *Server) logf(f string, a ...any) {
	if s.Log != nil {
		fmt.Fprintf(s.Log, "consigne mcp : "+f+"\n", a...)
	}
}

// Serve lit des messages JSON-RPC (un par ligne, UTF-8) sur in et écrit les réponses sur out jusqu'à la fin de l'entrée.
func (s *Server) Serve(in io.Reader, out io.Writer) error {
	rd := bufio.NewReaderSize(in, 1<<16)
	var wmu sync.Mutex
	write := func(v any) {
		b, _ := json.Marshal(v)
		wmu.Lock()
		out.Write(append(b, '\n'))
		wmu.Unlock()
	}
	for {
		line, err := readLine(rd, 1<<20)
		if len(bytes.TrimSpace(line)) > 0 {
			if resp := s.handle(line); resp != nil {
				write(resp)
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

func readLine(r *bufio.Reader, max int) ([]byte, error) {
	var buf []byte
	for {
		chunk, isPrefix, err := r.ReadLine()
		if err != nil {
			return buf, err
		}
		if len(buf)+len(chunk) > max {
			buf = nil
			for isPrefix { // message trop long : on le jette
				_, isPrefix, err = r.ReadLine()
				if err != nil {
					return nil, err
				}
			}
			return []byte(`{"jsonrpc":"2.0","method":"__too_long__"}`), nil
		}
		buf = append(buf, chunk...)
		if !isPrefix {
			return buf, nil
		}
	}
}

func errResp(id json.RawMessage, code int, msg string) map[string]any {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	return map[string]any{"jsonrpc": "2.0", "id": id, "error": rpcErr{code, msg}}
}

func okResp(id json.RawMessage, result any) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": id, "result": result}
}

func (s *Server) handle(line []byte) any {
	trim := bytes.TrimSpace(line)
	if len(trim) > 0 && trim[0] == '[' {
		return errResp(nil, -32600, "les lots JSON-RPC ne sont pas pris en charge")
	}
	var r rpcReq
	if err := json.Unmarshal(trim, &r); err != nil {
		return errResp(nil, -32700, "JSON invalide")
	}
	if r.Method == "__too_long__" {
		return errResp(nil, -32600, "message trop long")
	}
	if r.JSONRPC != "2.0" || r.Method == "" {
		return errResp(r.ID, -32600, "requête JSON-RPC 2.0 invalide")
	}
	isNotification := len(r.ID) == 0
	switch r.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
			ClientInfo      struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"clientInfo"`
		}
		json.Unmarshal(r.Params, &p)
		proto := ProtocolLatest
		for _, v := range supportedProtocols {
			if v == p.ProtocolVersion {
				proto = v
			}
		}
		s.mu.Lock()
		s.client, s.inited = strings.TrimSpace(p.ClientInfo.Name+" "+p.ClientInfo.Version), true
		s.mu.Unlock()
		return okResp(r.ID, map[string]any{
			"protocolVersion": proto,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": "consigne", "title": "Courtier de secrets (lecture et demandes seulement)", "version": s.Version},
			"instructions":    "Aucun outil ne renvoie ni n'accepte de valeur de secret. Pour obtenir plus de droits, utilisez secrets_request_access : un humain approuve en CLI.",
		})
	case "ping":
		return okResp(r.ID, map[string]any{})
	case "tools/list":
		if isNotification {
			return nil
		}
		return okResp(r.ID, map[string]any{"tools": toolDefs()})
	case "tools/call":
		if isNotification {
			return nil
		}
		return s.call(r)
	}
	if strings.HasPrefix(r.Method, "notifications/") || isNotification {
		return nil // notifications : jamais de réponse
	}
	return errResp(r.ID, -32601, "méthode inconnue : "+clip(r.Method, 40))
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// ---------- outils ----------

type tool struct {
	Name        string         `json:"name"`
	Title       string         `json:"title"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations"`
}

func obj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}

func toolDefs() []tool {
	ro := map[string]any{"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false}
	return []tool{
		{"secrets_list", "Lister les secrets", "Noms, profils, origines autorisées, méthodes et chemins de chaque secret. Jamais de valeur ni de faux jeton.", obj(map[string]any{}), ro},
		{"secrets_profiles", "Catalogue des profils", "Les profils fournisseurs prêts à l'emploi (origines, méthodes, emplacement du jeton ou signature).", obj(map[string]any{}), ro},
		{"secrets_status", "État du courtier", "Verrouillé ou non, nombre de secrets et de sessions, demandes en attente, intégrité du journal.", obj(map[string]any{}), ro},
		{"secrets_audit_tail", "Dernières entrées du journal", "Dernières décisions du journal chaîné (sans valeur).", obj(map[string]any{"n": map[string]any{"type": "integer", "minimum": 1, "maximum": 100, "description": "nombre d'entrées (20 par défaut)"}}), ro},
		{"secrets_request_access", "Demander plus d'accès", "Demande à l'humain d'ajouter des méthodes et/ou des préfixes de chemin à un secret existant. La demande reste en attente jusqu'à `consigne approve` ou `deny`. Ne transmet aucune valeur.",
			obj(map[string]any{
				"secret":        map[string]any{"type": "string", "description": "nom du secret (voir secrets_list)"},
				"methods":       map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": []string{"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}}, "description": "méthodes HTTP supplémentaires"},
				"path_prefixes": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "préfixes de chemin supplémentaires (commencent par /)"},
				"reason":        map[string]any{"type": "string", "maxLength": 500, "description": "pourquoi, pour l'humain qui décide"},
			}, "secret", "reason"),
			map[string]any{"readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false}},
		{"secrets_request_status", "Suivre une demande", "État (pending, approved, denied) d'une demande faite avec secrets_request_access.", obj(map[string]any{"id": map[string]any{"type": "string"}}, "id"), ro},
	}
}

func toolResult(v any, isErr bool) map[string]any {
	b, _ := json.MarshalIndent(v, "", "  ")
	txt := Guard(string(b))
	res := map[string]any{"content": []any{map[string]any{"type": "text", "text": txt}}, "isError": isErr}
	if !isErr {
		var sc any
		if json.Unmarshal([]byte(txt), &sc) == nil {
			if _, isArr := sc.([]any); !isArr {
				res["structuredContent"] = sc
			}
		}
	}
	return res
}

func (s *Server) call(r rpcReq) any {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(r.Params, &p); err != nil || p.Name == "" {
		return errResp(r.ID, -32602, "paramètres invalides : name requis")
	}
	var def *tool
	for _, t := range toolDefs() {
		if t.Name == p.Name {
			t := t
			def = &t
		}
	}
	if def == nil {
		return errResp(r.ID, -32602, "outil inconnu : "+clip(p.Name, 40)+" (ce serveur n'écrit, ne déverrouille et n'approuve rien)")
	}
	args := map[string]json.RawMessage{}
	if len(bytes.TrimSpace(p.Arguments)) > 0 && string(bytes.TrimSpace(p.Arguments)) != "null" {
		if err := json.Unmarshal(p.Arguments, &args); err != nil {
			return errResp(r.ID, -32602, "arguments : objet JSON attendu")
		}
	}
	props, _ := def.InputSchema["properties"].(map[string]any)
	for k := range args { // champs inconnus refusés, en particulier tout champ « value », « passphrase », « secret_value »…
		if _, ok := props[k]; !ok {
			return errResp(r.ID, -32602, "argument refusé : « "+clip(k, 30)+" » (aucun outil n'accepte de valeur, de phrase de passe ni de champ inconnu)")
		}
	}
	text := func(k string) string { var v string; json.Unmarshal(args[k], &v); return v }
	switch p.Name {
	case "secrets_profiles":
		type pv struct {
			Name      string   `json:"name"`
			Title     string   `json:"title"`
			Origins   []string `json:"origins"`
			Methods   []string `json:"methods"`
			Paths     []string `json:"path_prefixes,omitempty"`
			Signature string   `json:"signature,omitempty"`
			Env       []string `json:"env_vars"`
			Note      string   `json:"note"`
			Source    string   `json:"source"`
		}
		var out []pv
		for _, x := range profiles.AllIn(s.StateDir) {
			v := pv{x.Name, x.Title, x.Origins, x.Methods, x.PathPrefixes, x.Sign, nil, x.Note, x.Source}
			if x.Env != "" {
				v.Env = []string{x.Env}
			}
			for _, d := range x.Parts {
				v.Env = append(v.Env, d.Env)
			}
			out = append(out, v)
		}
		return okResp(r.ID, toolResult(map[string]any{"profiles": out}, false))
	case "secrets_list":
		return s.fwd(r.ID, "GET", "/v1/secrets", nil, "secrets")
	case "secrets_status":
		return s.fwd(r.ID, "GET", "/v1/status", nil, "")
	case "secrets_audit_tail":
		n := 20
		if raw, ok := args["n"]; ok {
			if json.Unmarshal(raw, &n) != nil || n < 1 || n > 100 {
				return errResp(r.ID, -32602, "n : entier de 1 à 100")
			}
		}
		return s.fwd(r.ID, "GET", fmt.Sprintf("/v1/log?n=%d", n), nil, "entries")
	case "secrets_request_status":
		id := text("id")
		if !regexp.MustCompile(`^req_[0-9a-f]{10}$`).MatchString(id) {
			return errResp(r.ID, -32602, "id : forme req_xxxxxxxxxx attendue")
		}
		return s.fwd(r.ID, "GET", "/v1/requests/"+id, nil, "")
	case "secrets_request_access":
		in := map[string]any{"secret": text("secret"), "reason": text("reason")}
		for _, k := range []string{"methods", "path_prefixes"} {
			if raw, ok := args[k]; ok {
				var l []string
				if json.Unmarshal(raw, &l) != nil || len(l) > 10 {
					return errResp(r.ID, -32602, k+" : liste de 10 chaînes au plus")
				}
				in[k] = l
			}
		}
		s.mu.Lock()
		in["client"] = s.client
		s.mu.Unlock()
		if g := Guard(text("reason") + " " + text("secret")); strings.Contains(g, "[REDACTED]") {
			return okResp(r.ID, toolResult(map[string]any{"error": "refusé : la demande contient ce qui ressemble à une valeur de secret ; ne transmettez jamais de valeur"}, true))
		}
		b, _ := json.Marshal(in)
		return s.fwd(r.ID, "POST", "/v1/requests", b, "")
	}
	return errResp(r.ID, -32602, "outil non implémenté")
}

// fwd appelle l'API restreinte du démon et emballe la réponse (enveloppe un tableau dans {wrap: [...]}).
func (s *Server) fwd(id json.RawMessage, method, path string, body []byte, wrap string) any {
	st, resp, err := s.Backend.Do(method, path, body)
	if err != nil {
		return okResp(id, toolResult(map[string]any{"error": "courtier injoignable (consigne serve est-il lancé ?)"}, true))
	}
	var v any
	if json.Unmarshal(resp, &v) != nil {
		return okResp(id, toolResult(map[string]any{"error": "réponse illisible du courtier"}, true))
	}
	if st != 200 {
		if m, ok := v.(map[string]any); ok && m["error"] != nil {
			return okResp(id, toolResult(map[string]any{"error": m["error"]}, true))
		}
		return okResp(id, toolResult(map[string]any{"error": fmt.Sprintf("refus du courtier (HTTP %d)", st)}, true))
	}
	if wrap != "" {
		v = map[string]any{wrap: v}
	}
	return okResp(id, toolResult(v, false))
}

// ---------- garde anti-fuite ----------

// Le serveur MCP ne détient aucune valeur : cette garde est une seconde ligne de défense qui masque tout ce qui a la forme d'une
// clé de fournisseur, d'un en-tête d'autorisation ou d'une clé privée, quoi qu'un outil renvoie. (La garde exacte, contre les vraies
// valeurs du coffre, est dans le démon : API des agents.)
var leakRe = regexp.MustCompile(`\b(?:sk-ant-|sk-proj-|sk-svcacct-|sk-or-v1-|sk_live_|sk_test_|rk_live_|rk_test_|github_pat_|ghp_|gho_|ghu_|ghs_|ghr_|xox[bp]-|glpat-|hf_|gsk_|fw_|AKIA|ASIA|sk-)[A-Za-z0-9_\-]{12,}|(?i:bearer)\s+[A-Za-z0-9._~+/\-]{16,}=*|-----BEGIN [A-Z ]*PRIVATE KEY-----|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}`)

// Guard masque les formes de secrets dans un texte de sortie.
func Guard(s string) string { return leakRe.ReplaceAllString(s, "[REDACTED]") }
