// Package mcp: the broker's MCP (Model Context Protocol) server, JSON-RPC 2.0 over stdio, standard library only.
// It only exposes read and request tools; it has neither the passphrase nor access to values, and only talks
// to the agents' restricted socket. Every response goes through a leak guard.
package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/agentproto/consigne/internal/profiles"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
)

const ProtocolLatest = "2025-06-18"

var supportedProtocols = []string{"2025-06-18", "2025-03-26", "2024-11-05"}

// Backend: the daemon's restricted agent API.
type Backend interface {
	Do(method, path string, body []byte) (status int, resp []byte, err error)
}

// Lanes: the daemon socket a server talks to.
//   - LaneAgent: the private agent.sock (0600, next to the state): full read and request API.
//   - LanePublic: the public agent.sock (0666, alone in a neighbouring directory): strict allowlist of routes,
//     no log, no rule details, and the state directory (profiles) is out of reach.
const (
	LaneAgent  = "agent"
	LanePublic = "public"
)

// CodeLaneUnavailable: stable error code of a tool that has no right on the lane in use.
// Bounds of the free-text fields: short enough that a field cannot carry a credential-sized payload unnoticed.
const (
	MaxReason = 200
	MaxLabel  = 32
)

const CodeLaneUnavailable = "lane_unavailable"

// spaceRe: a space as accepted by secrets_list: "legacy" or "project/env".
var spaceRe = regexp.MustCompile(`^(legacy|[a-z0-9][a-z0-9_-]{0,31}/[a-z0-9][a-z0-9_-]{0,31})$`)

// ErrSocketUntrusted: a backend error meaning an agent socket exists but failed the trust check (details on stderr).
var ErrSocketUntrusted = errors.New("agent socket failed the trust check")

// LaneBackend: optional Backend extension telling which lane the backend reaches.
type LaneBackend interface {
	Lane() string
}

// toolLanes: lanes on which each tool works. A tool absent from a lane answers lane_unavailable there.
var toolLanes = map[string][]string{
	"secrets_list":           {LaneAgent, LanePublic}, // public lane: names and environment variables only
	"secrets_status":         {LaneAgent, LanePublic}, // public lane: locked or not only
	"secrets_request_access": {LaneAgent, LanePublic},
	"secrets_request_status": {LaneAgent, LanePublic},
	"spaces_list":            {LaneAgent}, // policies of every space: private agent lane only
	"space_names":            {LaneAgent},
	"space_request_access":   {LaneAgent, LanePublic},
	"secrets_profiles":       {LaneAgent}, // reads <state>/profiles.d: not reachable from the public lane
	"secrets_audit_tail":     {LaneAgent}, // the public lane has no log route
}

func (s *Server) lane() string {
	if s.Lane != "" {
		return s.Lane
	}
	if lb, ok := s.Backend.(LaneBackend); ok {
		if l := lb.Lane(); l != "" {
			return l
		}
	}
	return LaneAgent
}

func laneAllows(tool, lane string) bool {
	for _, l := range toolLanes[tool] {
		if l == lane {
			return true
		}
	}
	return false
}

type Server struct {
	Backend Backend
	// Lane: LaneAgent or LanePublic; empty = ask the Backend (LaneBackend), otherwise LaneAgent.
	Lane    string
	Version string
	Log     io.Writer // diagnostics (never a value); may be nil
	// StateDir: state directory, to merge user profiles (profiles.d) into the catalog; empty = built-ins only.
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

// Serve reads JSON-RPC messages (one per line, UTF-8) on in and writes responses on out until the input ends.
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
			for isPrefix { // message too long: discard it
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
		return errResp(nil, -32600, "JSON-RPC batches are not supported")
	}
	var r rpcReq
	if err := json.Unmarshal(trim, &r); err != nil {
		return errResp(nil, -32700, "invalid JSON")
	}
	if r.Method == "__too_long__" {
		return errResp(nil, -32600, "message too long")
	}
	if r.JSONRPC != "2.0" || r.Method == "" {
		return errResp(r.ID, -32600, "invalid JSON-RPC 2.0 request")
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
			"serverInfo":      map[string]any{"name": "consigne", "title": "Secrets broker (read and requests only)", "version": s.Version},
			"instructions":    "Lane: " + s.lane() + ". Tools with no right on this lane answer code lane_unavailable. No tool returns or accepts a secret value. To obtain more rights, use secrets_request_access: a human approves in the CLI.",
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
		return nil // notifications: never a response
	}
	return errResp(r.ID, -32601, "unknown method: "+clip(r.Method, 40))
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
		{"secrets_list", "List secrets", "Names, profiles, allowed origins, methods and paths of each secret. Never a value or a fake token. Optional spaces (project/env) restrict the list; required when the daemon runs with --agent-require-scope.", obj(map[string]any{"spaces": map[string]any{"type": "array", "items": map[string]any{"type": "string", "maxLength": 65}, "maxItems": 16, "description": "spaces (project/env or legacy) to list"}}), ro},
		{"spaces_list", "List spaces", "The spaces (project/env or legacy) you may know about, with their policy (open or approval), your access (open, granted or request_required) and, where you may see them, the number of names. Spaces denied by policy are not listed. Never a value or a fake token.", obj(map[string]any{}), ro},
		{"space_names", "Names in a space", "Names, profiles, allowed origins, methods and paths of the secrets of one space you may see (open, or approval with an active grant for you). Any other space, including an unknown one, answers unknown space. Never a value or a fake token.", obj(map[string]any{"space": map[string]any{"type": "string", "maxLength": 65, "description": "project/env or legacy"}}, "space"), ro},
		{"space_request_access", "Request access to a space", "Asks the human for time-limited access to one approval space. The request stays pending until the human decides (console or `consigne approve`). Returns the request id and status only; follow it with secrets_request_status.",
			obj(map[string]any{
				"space":    map[string]any{"type": "string", "maxLength": 65, "description": "project/env or legacy"},
				"reason":   map[string]any{"type": "string", "maxLength": MaxReason, "description": "why, for the human who decides"},
				"duration": map[string]any{"type": "string", "enum": []string{"15m", "30m", "1h", "2h", "4h", "8h"}, "description": "requested duration (1h by default)"},
				"label":    map[string]any{"type": "string", "maxLength": MaxLabel, "description": "label of your session (default mcp)"},
			}, "space", "reason"),
			map[string]any{"readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false}},
		{"secrets_profiles", "Profile catalog", "Ready-to-use provider profiles (origins, methods, token location or signature).", obj(map[string]any{}), ro},
		{"secrets_status", "Broker status", "Locked or not, number of secrets and sessions, pending requests, log integrity.", obj(map[string]any{}), ro},
		{"secrets_audit_tail", "Latest log entries", "Latest decisions of the chained log (without values).", obj(map[string]any{"n": map[string]any{"type": "integer", "minimum": 1, "maximum": 100, "description": "number of entries (20 by default)"}}), ro},
		{"secrets_request_access", "Request more access", "Asks the human to add methods and/or path prefixes to an existing secret. The request stays pending until `consigne approve` or `deny`. Transmits no value.",
			obj(map[string]any{
				"secret":        map[string]any{"type": "string", "maxLength": 128, "description": "secret name (see secrets_list)"},
				"methods":       map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": []string{"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}}, "maxItems": 10, "description": "additional HTTP methods"},
				"path_prefixes": map[string]any{"type": "array", "maxItems": 10, "items": map[string]any{"type": "string", "maxLength": 200}, "description": "additional path prefixes (start with /)"},
				"reason":        map[string]any{"type": "string", "maxLength": MaxReason, "description": "why, for the human who decides"},
				"space":         map[string]any{"type": "string", "maxLength": 65, "description": "instead of secret: ask for a time-limited grant of a whole approval space (project/env); requires label"},
				"label":         map[string]any{"type": "string", "maxLength": MaxLabel, "description": "with space: the label your session will use (the grant is bound to it)"},
				"ttl":           map[string]any{"type": "string", "maxLength": 8, "description": "with space: requested duration, e.g. 30m or 1h (8h at most)"},
			}, "reason"),
			map[string]any{"readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false}},
		{"secrets_request_status", "Track a request", "Status (pending, approved, denied) of a request made with secrets_request_access.", obj(map[string]any{"id": map[string]any{"type": "string", "maxLength": 16}}, "id"), ro},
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
		return errResp(r.ID, -32602, "invalid parameters: name required")
	}
	var def *tool
	for _, t := range toolDefs() {
		if t.Name == p.Name {
			t := t
			def = &t
		}
	}
	if def == nil {
		return errResp(r.ID, -32602, "unknown tool: "+clip(p.Name, 40)+" (this server writes, unlocks and approves nothing)")
	}
	args := map[string]json.RawMessage{}
	if len(bytes.TrimSpace(p.Arguments)) > 0 && string(bytes.TrimSpace(p.Arguments)) != "null" {
		if err := json.Unmarshal(p.Arguments, &args); err != nil {
			return errResp(r.ID, -32602, "arguments: JSON object expected")
		}
	}
	if lane := s.lane(); !laneAllows(p.Name, lane) {
		return okResp(r.ID, toolResult(map[string]any{
			"error": "unavailable on this lane: " + p.Name + " needs the private agent socket; this server reaches the " + lane + " lane",
			"code":  CodeLaneUnavailable, "lane": lane, "tool": p.Name,
		}, true))
	}
	props, _ := def.InputSchema["properties"].(map[string]any)
	for k := range args { // unknown fields refused, in particular any "value", "passphrase", "secret_value" field…
		if _, ok := props[k]; !ok {
			return errResp(r.ID, -32602, "argument refused: \""+clip(k, 30)+"\" (no tool accepts a value, a passphrase or an unknown field)")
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
		path := "/v1/secrets"
		if raw, ok := args["spaces"]; ok {
			var sp []string
			if json.Unmarshal(raw, &sp) != nil || len(sp) > 16 {
				return errResp(r.ID, -32602, "spaces: list of 16 strings at most")
			}
			for i, x := range sp {
				if !spaceRe.MatchString(x) {
					return errResp(r.ID, -32602, "spaces: project/env or legacy expected")
				}
				if i == 0 {
					path += "?"
				} else {
					path += "&"
				}
				path += "space=" + url.QueryEscape(x)
			}
		}
		return s.fwd(r.ID, "GET", path, nil, "secrets")
	case "spaces_list":
		return s.fwd(r.ID, "GET", "/v1/spaces", nil, "spaces")
	case "space_names":
		sp := text("space")
		if !spaceRe.MatchString(sp) {
			return errResp(r.ID, -32602, "space: project/env or legacy expected")
		}
		return s.fwd(r.ID, "GET", "/v1/space-names?space="+url.QueryEscape(sp), nil, "names")
	case "space_request_access":
		sp, reason, dur, label := text("space"), text("reason"), text("duration"), text("label")
		if !spaceRe.MatchString(sp) {
			return errResp(r.ID, -32602, "space: project/env or legacy expected")
		}
		if n := len([]rune(strings.TrimSpace(reason))); n < 1 || n > MaxReason {
			return errResp(r.ID, -32602, "reason: 1 to 200 characters")
		}
		if dur == "" {
			dur = "1h"
		}
		if !slices.Contains([]string{"15m", "30m", "1h", "2h", "4h", "8h"}, dur) {
			return errResp(r.ID, -32602, "duration: 15m, 30m, 1h, 2h, 4h or 8h")
		}
		if label == "" {
			label = "mcp"
		}
		if len([]rune(label)) > MaxLabel {
			return errResp(r.ID, -32602, "label: 32 characters at most")
		}
		if g := Guard(reason + " " + sp + " " + label); strings.Contains(g, "[REDACTED]") {
			return okResp(r.ID, toolResult(map[string]any{"error": "refused: the request contains what looks like a secret value; never transmit a value"}, true))
		}
		s.mu.Lock()
		client := s.client
		s.mu.Unlock()
		b, _ := json.Marshal(map[string]any{"space": sp, "label": label, "ttl": dur, "reason": reason, "client": client})
		return s.fwdWith(r.ID, "POST", "/v1/requests", b, "", func(v any) any {
			m, _ := v.(map[string]any) // only the id and the status go back to the agent
			out := map[string]any{"id": m["id"], "status": m["status"]}
			if d, _ := m["deduped"].(bool); d {
				out["deduped"] = true // an identical request was already pending; its reason, label and duration were refreshed
			}
			return out
		})
	case "secrets_status":
		return s.fwd(r.ID, "GET", "/v1/status", nil, "")
	case "secrets_audit_tail":
		n := 20
		if raw, ok := args["n"]; ok {
			if json.Unmarshal(raw, &n) != nil || n < 1 || n > 100 {
				return errResp(r.ID, -32602, "n: integer from 1 to 100")
			}
		}
		return s.fwd(r.ID, "GET", fmt.Sprintf("/v1/log?n=%d", n), nil, "entries")
	case "secrets_request_status":
		id := text("id")
		if !regexp.MustCompile(`^req_[0-9a-f]{10}$`).MatchString(id) {
			return errResp(r.ID, -32602, "id: form req_xxxxxxxxxx expected")
		}
		return s.fwd(r.ID, "GET", "/v1/requests/"+id, nil, "")
	case "secrets_request_access":
		in := map[string]any{"secret": text("secret"), "reason": text("reason")}
		if sp := text("space"); sp != "" {
			if text("secret") != "" {
				return errResp(r.ID, -32602, "space and secret exclude each other")
			}
			in = map[string]any{"space": sp, "label": text("label"), "ttl": text("ttl"), "reason": text("reason")}
		} else if text("secret") == "" {
			return errResp(r.ID, -32602, "secret or space required")
		}
		for _, k := range []string{"methods", "path_prefixes"} {
			if raw, ok := args[k]; ok {
				var l []string
				if json.Unmarshal(raw, &l) != nil || len(l) > 10 {
					return errResp(r.ID, -32602, k+": list of 10 strings at most")
				}
				in[k] = l
			}
		}
		s.mu.Lock()
		in["client"] = s.client
		s.mu.Unlock()
		if g := Guard(text("reason") + " " + text("secret") + " " + text("space") + " " + text("label")); strings.Contains(g, "[REDACTED]") {
			return okResp(r.ID, toolResult(map[string]any{"error": "refused: the request contains what looks like a secret value; never transmit a value"}, true))
		}
		b, _ := json.Marshal(in)
		return s.fwd(r.ID, "POST", "/v1/requests", b, "")
	}
	return errResp(r.ID, -32602, "tool not implemented")
}

// fwd calls the daemon's restricted API and wraps the response (wraps an array in {wrap: [...]}).
func (s *Server) fwd(id json.RawMessage, method, path string, body []byte, wrap string) any {
	return s.fwdWith(id, method, path, body, wrap, nil)
}

// fwdWith is fwd with an optional projection of the successful response.
func (s *Server) fwdWith(id json.RawMessage, method, path string, body []byte, wrap string, pick func(any) any) any {
	st, resp, err := s.Backend.Do(method, path, body)
	if errors.Is(err, ErrSocketUntrusted) {
		return okResp(id, toolResult(map[string]any{"error": "broker unreachable: an agent socket exists but failed the trust check (owner or directory permissions); see the consigne mcp log on stderr"}, true))
	}
	if err != nil {
		return okResp(id, toolResult(map[string]any{"error": "broker unreachable (is consigne serve running?)"}, true))
	}
	var v any
	if json.Unmarshal(resp, &v) != nil {
		return okResp(id, toolResult(map[string]any{"error": "broker response unreadable"}, true))
	}
	if st != 200 {
		if m, ok := v.(map[string]any); ok && m["error"] != nil {
			return okResp(id, toolResult(map[string]any{"error": m["error"]}, true))
		}
		return okResp(id, toolResult(map[string]any{"error": fmt.Sprintf("broker refusal (HTTP %d)", st)}, true))
	}
	if pick != nil {
		v = pick(v)
	}
	if wrap != "" {
		v = map[string]any{wrap: v}
	}
	return okResp(id, toolResult(v, false))
}

// ---------- leak guard ----------

// The MCP server holds no value: this guard is a second line of defense that masks anything shaped like a
// provider key, an authorization header or a private key, whatever a tool returns. (The exact guard, against the vault's real
// values, is in the daemon: agent API.)
var leakRe = regexp.MustCompile(`\b(?:sk-ant-|sk-proj-|sk-svcacct-|sk-or-v1-|sk_live_|sk_test_|rk_live_|rk_test_|github_pat_|ghp_|gho_|ghu_|ghs_|ghr_|xox[bp]-|glpat-|hf_|gsk_|fw_|AKIA|ASIA|sk-)[A-Za-z0-9_\-]{12,}|(?i:bearer)\s+[A-Za-z0-9._~+/\-]{16,}=*|-----BEGIN [A-Z ]*PRIVATE KEY-----|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}`)

// Guard masks secret shapes in an output text.
func Guard(s string) string { return leakRe.ReplaceAllString(s, "[REDACTED]") }
