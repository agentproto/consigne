package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/agentproto/consigne/internal/execx"
	"github.com/agentproto/consigne/internal/model"
	"github.com/agentproto/consigne/internal/profiles"
)

// ---------- consigne profile …: user provider profiles (<state>/profiles.d/NAME.json) ----------

const profileUsage = `profile create NAME --origin https://host [--origin …] [--method M…] [--path-prefix /p/…]
                   [--location header:NAME:SCHEME[:USER]] [--env VAR] [--fake-prefix P…] [--title T] [--note T]
profile list [--json]            profile show NOM [--json]
profile update NAME [same options]   replaces the supplied fields (--clear-path-prefix, --clear-env empty them)
profile rm NAME [--force]         refuses a purely built-in profile; refuses if a secret uses it (unless --force)
`

func profileCmd(args []string) {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, profileUsage)
		os.Exit(2)
	}
	sub, rest := args[0], args[1:]
	fields := spec{strs: []string{"env", "title", "note"}, multis: []string{"origin", "method", "path-prefix", "location", "fake-prefix"}, bools: []string{"json"}}
	switch sub {
	case "list", "ls":
		p := parse("profile list", rest, spec{bools: []string{"json"}})
		listProfiles(p.dir(), p.wantJSON())
	case "show":
		p := parse("profile show", rest, spec{bools: []string{"json"}})
		if len(p.pos) != 1 {
			die(errors.New("profile show NOM"))
		}
		pr, ok := profiles.GetIn(p.dir(), p.pos[0])
		if !ok {
			die(fmt.Errorf("unknown profile %q (consigne profiles)", p.pos[0]))
		}
		_, builtin := profiles.Get(pr.Name)
		if p.wantJSON() {
			out := struct {
				profiles.Profile
				OverridesBuiltin bool `json:"overrides_builtin,omitempty"`
			}{pr, builtin && pr.Source == profiles.SourceUser}
			b, _ := json.MarshalIndent(out, "", "  ")
			fmt.Println(string(b))
			return
		}
		showProfile(pr, builtin)
	case "create":
		fields.bools = append(fields.bools, "override-builtin")
		p := parse("profile create", rest, fields)
		if len(p.pos) != 1 {
			die(errors.New("profile create NAME --origin https://host [options]"))
		}
		dir, name := p.dir(), p.pos[0]
		if _, err := profiles.LoadUser(dir, name); err == nil {
			die(fmt.Errorf("profile %q already exists (consigne profile update %s …)", name, name))
		}
		pr := profiles.Profile{Name: name, Methods: []string{"GET", "HEAD", "OPTIONS"}}
		applyProfileFlags(&pr, p, false)
		if len(pr.Locations) == 0 {
			pr.Locations = []model.Location{{Type: "header", Name: "authorization", Scheme: "bearer"}}
		}
		if _, builtin := profiles.Get(name); builtin {
			if !p.b["override-builtin"] {
				die(fmt.Errorf("%q is a built-in profile: --override-builtin to override it (logged; profile rm removes the override)", name))
			}
			auditNote(dir, "built-in profile "+name+" overridden by a user profile (origins: "+strings.Join(pr.Origins, ",")+")")
		}
		saveProfile(dir, pr)
		fmt.Printf("profile %s created (%s)\n  consigne add NAME --profile %s\n", name, profiles.Dir(dir), name)
	case "update":
		p := parse("profile update", rest, withBools(fields, "clear-path-prefix", "clear-env", "override-builtin"))
		if len(p.pos) != 1 {
			die(errors.New("profile update NOM [options]"))
		}
		dir, name := p.dir(), p.pos[0]
		pr, err := profiles.LoadUser(dir, name)
		if errors.Is(err, profiles.ErrNotFound) {
			b, ok := profiles.Get(name) // overriding a built-in profile: start from its copy
			if !ok {
				die(fmt.Errorf("unknown profile %q (consigne profiles)", name))
			}
			if !p.b["override-builtin"] {
				die(fmt.Errorf("%q is a built-in profile: --override-builtin to create a user override (logged)", name))
			}
			pr = b
			defer auditNote(dir, "built-in profile "+name+" overridden by a user profile")
		} else if err != nil {
			die(err)
		}
		if !changesAnything(p) {
			die(errors.New("profile update: no option to apply"))
		}
		if pr.Sign != "" && (len(p.m["location"]) > 0 || p.s["env"] != "" || len(p.m["fake-prefix"]) > 0 || p.b["clear-env"]) {
			die(errors.New("signing profile: --location, --env and --fake-prefix do not apply (only origins, methods, paths, title and note change)"))
		}
		applyProfileFlags(&pr, p, true)
		saveProfile(dir, pr)
		fmt.Printf("profile %s updated (secrets already created keep their rule: consigne update NAME …)\n", name)
	case "rm", "remove", "delete":
		p := parse("profile rm", rest, spec{bools: []string{"force", "json"}})
		if len(p.pos) != 1 {
			die(errors.New("profile rm NOM [--force]"))
		}
		dir, name := p.dir(), p.pos[0]
		if _, err := profiles.LoadUser(dir, name); errors.Is(err, profiles.ErrNotFound) {
			if _, ok := profiles.Get(name); ok {
				die(fmt.Errorf("%q is a built-in profile: it cannot be deleted", name))
			}
			die(fmt.Errorf("unknown profile %q", name))
		}
		if users, err := secretsUsing(dir, name); err != nil && !p.b["force"] {
			die(fmt.Errorf("cannot check the secrets that use it (%v); --force to delete anyway", err))
		} else if len(users) > 0 && !p.b["force"] {
			die(fmt.Errorf("profile used by: %s; --force to delete anyway (secrets keep their rule)", strings.Join(users, ", ")))
		}
		if err := profiles.RemoveUser(dir, name); err != nil {
			die(err)
		}
		if _, ok := profiles.Get(name); ok {
			fmt.Printf("override of profile %s removed: the built-in profile is active again\n", name)
		} else {
			fmt.Printf("profile %s deleted\n", name)
		}
	default:
		fmt.Fprintf(os.Stderr, "profile: unknown subcommand %q\n\n%s", sub, profileUsage)
		os.Exit(2)
	}
}

// auditNote records in the chained log (through the daemon, if it is running) an action on profiles; without a daemon: warning.
func auditNote(dir, note string) {
	if c, _ := callRaw(dir, "POST", "/v1/audit-note", nil, []byte("profile: "+note), false); c != 200 {
		fmt.Fprintln(os.Stderr, "consigne: daemon unreachable or locked, action not logged:", note)
	}
}

func withBools(s spec, b ...string) spec {
	s.bools = append(append([]string(nil), s.bools...), b...)
	return s
}

func changesAnything(p *parsed) bool {
	for _, k := range []string{"origin", "method", "path-prefix", "location", "fake-prefix"} {
		if len(p.m[k]) > 0 {
			return true
		}
	}
	for _, k := range []string{"env", "title", "note"} {
		if _, ok := p.s[k]; ok {
			return true
		}
	}
	return p.b["clear-path-prefix"] || p.b["clear-env"]
}

// applyProfileFlags replaces the supplied fields. The profile name never changes.
func applyProfileFlags(pr *profiles.Profile, p *parsed, update bool) {
	if v := p.m["origin"]; len(v) > 0 {
		pr.Origins = v
	}
	if v := p.m["method"]; len(v) > 0 {
		pr.Methods = nil
		for _, m := range v {
			pr.Methods = append(pr.Methods, strings.ToUpper(m))
		}
	}
	if v := p.m["path-prefix"]; len(v) > 0 {
		pr.PathPrefixes = v
	}
	if p.b["clear-path-prefix"] {
		pr.PathPrefixes = nil
	}
	if v := p.m["location"]; len(v) > 0 {
		pr.Locations = parseLocations(v)
	}
	if v, ok := p.s["env"]; ok {
		pr.Env = v
	}
	if p.b["clear-env"] {
		pr.Env = ""
	}
	if v := p.m["fake-prefix"]; len(v) > 0 {
		pr.FakePrefixes = v
	}
	if v, ok := p.s["title"]; ok {
		pr.Title = v
	}
	if v, ok := p.s["note"]; ok {
		pr.Note = v
	}
	if pr.Title == "" {
		pr.Title = pr.Name
	}
	pr.Source = ""
}

func saveProfile(dir string, pr profiles.Profile) {
	if err := profiles.SaveUser(dir, pr); err != nil {
		die(err)
	}
}

func showProfile(p profiles.Profile, builtin bool) {
	src := p.Source
	if builtin && p.Source == profiles.SourceUser {
		src += " (overrides the built-in profile)"
	}
	fmt.Printf("profile   : %s  [%s]\ntitle     : %s\norigins   : %s\nmethods   : %s\n", p.Name, src, p.Title, strings.Join(p.Origins, ", "), orDash(strings.Join(p.Methods, ", ")))
	fmt.Printf("paths     : %s\n", orDash(strings.Join(p.PathPrefixes, ", ")))
	var locs []string
	for _, l := range p.Locations {
		s := "header:" + l.Name + ":" + l.Scheme
		if l.User != "" {
			s += ":" + l.User
		}
		locs = append(locs, s)
	}
	if p.Sign != "" {
		locs = append(locs, "re-signature "+p.Sign)
	}
	fmt.Printf("emplacement : %s\n", orDash(strings.Join(locs, ", ")))
	env := p.Env
	for _, d := range p.Parts {
		env += " $" + d.Env
	}
	fmt.Printf("variable  : %s\nfake-token prefixes : %s\nnote      : %s\n", orDash(strings.TrimSpace(env)), orDash(strings.Join(p.FakePrefixes, ", ")), orDash(p.Note))
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// secretsUsing: names of the secrets created with this profile (unlocked daemon required).
func secretsUsing(dir, profile string) ([]string, error) {
	c, b := callQuiet(dir, "GET", "/v1/status")
	if c != 200 {
		return nil, errors.New("daemon unreachable")
	}
	var st struct{ Locked bool }
	json.Unmarshal(b, &st)
	if st.Locked {
		return nil, errors.New("vault locked")
	}
	ms, err := fetchSecrets(dir, "")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, m := range ms {
		if m.Profile == profile {
			out = append(out, m.Name)
		}
	}
	return out, nil
}

func fetchSecrets(dir, prefix string) ([]model.SecretMeta, error) {
	c, b := callQuiet(dir, "GET", "/v1/secrets?prefix="+url.QueryEscape(prefix))
	if c != 200 {
		return nil, fmt.Errorf("HTTP %d", c)
	}
	var ms []model.SecretMeta
	if err := json.Unmarshal(b, &ms); err != nil {
		return nil, err
	}
	return ms, nil
}

func findSecret(dir, name string) model.SecretMeta {
	c, b := call(dir, "GET", "/v1/secrets?prefix="+url.QueryEscape(name), nil, nil)
	if c != 200 {
		apiErr(c, b)
	}
	var ms []model.SecretMeta
	json.Unmarshal(b, &ms)
	for _, m := range ms {
		if m.Name == name {
			return m
		}
	}
	die(fmt.Errorf("unknown secret: %s (consigne list)", name))
	return model.SecretMeta{}
}

// ---------- consigne update NAME: changes a secret's rule, never its value ----------

func updateSecret(p *parsed) {
	if len(p.pos) != 1 {
		die(errors.New("update NAME [--origin URL…] [--method M…] [--path-prefix P…] [--location header:NAME:SCHEME] [--user LOGIN] [--allow-write | --read-only] [--allow-private | --deny-private]"))
	}
	if p.b["allow-write"] && (p.b["read-only"] || len(p.m["method"]) > 0) || p.b["read-only"] && len(p.m["method"]) > 0 {
		die(errors.New("update: --allow-write, --read-only and --method are mutually exclusive"))
	}
	if p.b["allow-private"] && p.b["deny-private"] {
		die(errors.New("update: --allow-private and --deny-private are mutually exclusive"))
	}
	dir, name := p.dir(), p.pos[0]
	m := findSecret(dir, name)
	rule, changed := m.Rule, false
	if v := p.m["origin"]; len(v) > 0 {
		rule.AllowedOrigins, changed = v, true
	}
	if v := p.m["path-prefix"]; len(v) > 0 {
		rule.PathPrefixes, changed = v, true
	}
	if v := p.m["location"]; len(v) > 0 {
		if m.Sign != "" {
			die(errors.New("--location: does not apply to a signing secret"))
		}
		rule.Locations, changed = parseLocations(v), true
	}
	if u := p.s["user"]; u != "" {
		rule.Locations = append([]model.Location(nil), rule.Locations...)
		for i := range rule.Locations {
			if s := rule.Locations[i].Scheme; s == "userraw" || s == "basic" {
				rule.Locations[i].User = u
			}
		}
		changed = true
	}
	switch {
	case len(p.m["method"]) > 0:
		rule.Methods, changed = nil, true
		for _, x := range p.m["method"] {
			rule.Methods = append(rule.Methods, strings.ToUpper(x))
		}
	case p.b["allow-write"]:
		rule.Methods, changed = nil, true // all methods
	case p.b["read-only"]:
		rule.Methods, changed = []string{"GET", "HEAD"}, true
	}
	if p.b["allow-short"] && p.b["deny-short"] {
		die(errors.New("update: --allow-short and --deny-short are mutually exclusive"))
	}
	if p.b["allow-short"] {
		rule.AllowShort, changed = true, true
	}
	if p.b["deny-short"] {
		rule.AllowShort, changed = false, true
	}
	if v := p.m["exec-allow"]; len(v) > 0 {
		rule.ExecAllow, changed = normalizeExecAllow(v, p.b["exec-pin"]), true
	}
	if p.b["exec-argv"] && p.b["no-exec-argv"] || p.b["fill-cdp-any"] && p.b["no-fill-cdp-any"] {
		die(errors.New("update: conflicting options"))
	}
	if p.b["exec-argv"] || p.b["no-exec-argv"] {
		rule.ExecArgv, changed = p.b["exec-argv"], true
	}
	if p.b["fill-cdp-any"] || p.b["no-fill-cdp-any"] {
		rule.FillCDPAny, changed = p.b["fill-cdp-any"], true
	}
	if v := p.m["fill-cdp"]; len(v) > 0 {
		rule.FillCDP, changed = v, true
	}
	if p.b["clear-exec-allow"] {
		rule.ExecAllow, changed = nil, true
	}
	if v := p.m["fill-allow-host"]; len(v) > 0 {
		rule.FillAllowHosts, changed = v, true
	}
	if v := p.m["fill-field-types"]; len(v) > 0 {
		rule.FillFieldTypes, changed = v, true
	}
	if p.b["clear-fill"] {
		rule.FillAllowHosts, rule.FillFieldTypes, changed = nil, nil, true
	}
	if p.b["allow-private"] {
		rule.AllowPrivate, changed = true, true
	}
	if p.b["deny-private"] {
		rule.AllowPrivate, changed = false, true
	}
	noteChanged := false
	if _, ok := p.s["note"]; ok || p.b["clear-note"] {
		noteChanged = true
	}
	if !changed && !noteChanged {
		die(errors.New("update: no option to apply"))
	}
	if changed {
		rj, _ := json.Marshal(rule)
		path := "/v1/secrets/" + url.PathEscape(name) + "/rule"
		if p.b["widen"] {
			path += "?widen=1"
		}
		c, b := call(dir, "PUT", path, map[string]string{"X-Rule": base64.StdEncoding.EncodeToString(rj)}, nil)
		if c != 200 {
			apiErr(c, b)
		}
		if p.wantJSON() && !noteChanged {
			fmt.Print(string(b))
			return
		}
		fmt.Printf("rule of %s updated (the value did not change)\n  origins : %s\n  rights  : %s%s\n", name, strings.Join(rule.AllowedOrigins, ", "), rightsOf(rule.Methods), extrasOf(rule))
		if len(rule.PathPrefixes) > 0 {
			fmt.Printf("  paths   : %s\n", strings.Join(rule.PathPrefixes, ", "))
		}
	}
	if noteChanged {
		path := "/v1/secrets/" + url.PathEscape(name) + "/note"
		if p.b["clear-note"] {
			path += "?clear=1"
		}
		c, b := call(dir, "PUT", path, map[string]string{"X-Note": base64.StdEncoding.EncodeToString([]byte(p.s["note"]))}, nil)
		if c != 200 {
			apiErr(c, b)
		}
		if p.wantJSON() {
			fmt.Print(string(b))
			return
		}
		if p.b["clear-note"] {
			fmt.Printf("note of %s cleared\n", name)
		} else {
			fmt.Printf("note of %s updated\n", name)
		}
	}
}

// ---------- consigne rotate NAME: new value on standard input, same rule ----------

func rotateSecret(p *parsed) {
	if len(p.pos) != 1 {
		die(errors.New("rotate NAME   (new value on standard input, never as an argument)"))
	}
	dir, name := p.dir(), p.pos[0]
	m := findSecret(dir, name)
	var prof *profiles.Profile
	if m.Sign != "" { // composite secret: one line per part
		pr, ok := profiles.GetIn(dir, m.Profile)
		if !ok || pr.Sign != m.Sign || len(pr.Parts) < len(m.Parts) {
			pr = profiles.Profile{Name: m.Profile, Sign: m.Sign}
			for _, pt := range m.Parts {
				pr.Parts = append(pr.Parts, profiles.PartDef{Name: pt.Name, Env: pt.EnvVar, Desc: "value of this part"})
			}
		}
		prof = &pr
	}
	val := readValue(prof)
	c, b := call(dir, "POST", "/v1/secrets/"+url.PathEscape(name)+"/rotate", nil, val)
	for i := range val {
		val[i] = 0
	}
	if c != 200 {
		apiErr(c, b)
	}
	if p.wantJSON() {
		fmt.Print(string(b))
		return
	}
	var r struct {
		Fake  string
		Parts []model.Part
	}
	json.Unmarshal(b, &r)
	fmt.Printf("value of %s replaced (rule unchanged)\n", name)
	if len(r.Parts) == 0 {
		fmt.Printf("  new fake token: %s\n", r.Fake)
	}
}

// extrasOf: notes shown in "list" and "update" (short value, exec, fill).
func extrasOf(r model.Rule) string {
	var out string
	if r.AllowShort {
		out += " · short value allowed"
	}
	if len(r.ExecAllow) > 0 {
		out += " · exec"
	}
	if len(r.FillAllowHosts) > 0 {
		out += " · fill"
	}
	return out
}

// normalizeExecAllow resolves the command of each CMD[:ARGS] entry to an absolute path (links resolved): the allowlist
// designates a specific file, not a name from PATH.
func normalizeExecAllow(entries []string, pin bool) []string {
	var out []string
	for _, e := range entries {
		cmd, pre, _ := strings.Cut(e, ":")
		if !filepath.IsAbs(cmd) {
			p, err := exec.LookPath(cmd)
			if err != nil {
				die(fmt.Errorf("--exec-allow: command not found: %s", cmd))
			}
			cmd, _ = filepath.Abs(p)
		}
		if _, _, err := execx.ParseAllow(cmd + ":" + pre); err != nil { // name BEFORE resolution (python3 -> python3.14)
			die(err)
		}
		if r, err := filepath.EvalSymlinks(cmd); err == nil {
			cmd = r
		}
		ne := cmd
		if pin {
			h, err := execx.FileSHA256(cmd)
			if err != nil {
				die(fmt.Errorf("--exec-pin : %v", err))
			}
			ne += "@sha256=" + h
		}
		if pre != "" {
			ne += ":" + pre
		}
		if _, _, err := execx.ParseAllow(ne); err != nil {
			die(err)
		}
		out = append(out, ne)
	}
	return out
}

// ---------- consigne exec: the value is substituted by the broker, never seen by the caller ----------

func execSecret(p *parsed) {
	if !p.hasSep || len(p.rem) == 0 || len(p.pos) > 0 {
		die(errors.New("exec --secret NAME [--secret …] [--stdin-secret NAME [--stdin-newline]] [--timeout 60s] -- COMMAND ARGS… ({NAME} in the arguments)"))
	}
	req := map[string]any{"secrets": p.m["secret"], "argv": p.rem, "stdin_secret": p.s["stdin-secret"], "stdin_newline": p.b["stdin-newline"], "timeout": p.s["timeout"]}
	body, _ := json.Marshal(req)
	c, b := call(p.dir(), "POST", "/v1/exec", laneHeaders(), body)
	if c != 200 {
		apiErr(c, b)
	}
	var r struct {
		ExitCode  int    `json:"exit_code"`
		Stdout    string `json:"stdout"`
		Stderr    string `json:"stderr"`
		Truncated bool   `json:"truncated"`
	}
	json.Unmarshal(b, &r)
	if p.b["json"] {
		fmt.Print(string(b))
	} else {
		os.Stdout.WriteString(r.Stdout)
		os.Stderr.WriteString(r.Stderr)
		if r.Truncated {
			fmt.Fprintln(os.Stderr, "consigne: output truncated (8 MiB)")
		}
	}
	code := r.ExitCode
	if code < 0 { // cannot start (-1) or timeout exceeded (-2)
		code = 124
	}
	os.Exit(code)
}

// ---------- consigne fill: writes a secret into a page field (CDP), never returning it ----------

func fillSecret(p *parsed) {
	if p.s["secret"] == "" || p.s["cdp"] == "" || p.s["selector"] == "" || len(p.pos) > 0 {
		die(errors.New("fill --secret NOM --cdp http://127.0.0.1:PORT --selector 'input[type=password]' [--page-url-prefix URL]"))
	}
	body, _ := json.Marshal(map[string]string{"secret": p.s["secret"], "cdp": p.s["cdp"], "selector": p.s["selector"], "page_url_prefix": p.s["page-url-prefix"]})
	c, b := call(p.dir(), "POST", "/v1/fill", laneHeaders(), body)
	if c != 200 {
		apiErr(c, b)
	}
	if p.wantJSON() {
		fmt.Print(string(b))
		return
	}
	var r struct {
		Origin string `json:"origin"`
		Type   string `json:"field_type"`
	}
	json.Unmarshal(b, &r)
	fmt.Printf("field %s filled on %s (value not displayed, not read back)\n", r.Type, r.Origin)
}

// laneHeaders: JSON content type, plus the session identifier when run exported one (CONSIGNE_SESSION), so the
// daemon can attribute the call to that session in its audit log. The daemon validates it; it is never a label.
func laneHeaders() map[string]string {
	h := map[string]string{"Content-Type": "application/json"}
	if id := os.Getenv("CONSIGNE_SESSION"); id != "" {
		h["X-Consigne-Session"] = id
	}
	return h
}
