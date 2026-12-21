package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/agentproto/consigne/internal/faketoken"
	"github.com/agentproto/consigne/internal/profiles"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
)

func listProfiles(dir string, asJSON bool) {
	all := profiles.AllIn(dir)
	if asJSON {
		b, _ := json.MarshalIndent(all, "", "  ")
		fmt.Println(string(b))
		return
	}
	rows := [][]string{{"PROFILE", "SOURCE", "ORIGINS", "METHODS", "LOCATION / SIGNATURE", "VARIABLE(S)"}}
	for _, p := range all {
		meth := strings.Join(p.Methods, "+")
		where := ""
		for _, l := range p.Locations {
			where += l.Name + ":" + l.Scheme + " "
		}
		vars := p.Env
		if p.Sign != "" {
			where = "re-signature " + p.Sign
			vars = ""
			for _, d := range p.Parts {
				vars += d.Env + " "
			}
		}
		if len(p.PathPrefixes) > 0 {
			meth += " " + strings.Join(p.PathPrefixes, ",")
		}
		rows = append(rows, []string{p.Name, p.Source, strings.Join(p.Origins, ","), meth, strings.TrimSpace(where), strings.TrimSpace(vars)})
	}
	table(rows)
	fmt.Println("\nconsigne add NAME --profile PROFILE      (--allow-write lifts the method limit; --read-only = GET/HEAD)")
	for _, p := range all {
		fmt.Printf("  %-9s %s\n", p.Name, p.Note)
	}
}

// ---------- migrate-env ----------

type envEntry struct {
	line    int
	raw     string // original line (never displayed in the plan)
	key     string
	val     string
	hasVar  bool
	quote   string
	export  bool
	comment string
}

type planItem struct {
	Variable string `json:"variable"`
	Action   string `json:"action"` // "coffre" (store in the vault) | "garder" (keep as is); machine-readable values, kept stable
	Profile  string `json:"profile,omitempty"`
	Name     string `json:"name,omitempty"`
	Part     string `json:"part,omitempty"`
	Length   int    `json:"length,omitempty"`
	Prefix   string `json:"known_prefix,omitempty"`
	Note     string `json:"note,omitempty"`
}

var credURL = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:[^/\s@]+@`)
var secretName = regexp.MustCompile(`(?i)(KEY|TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE|CREDENTIAL|PRIVATE)`)

func parseEnv(data []byte) []envEntry {
	var out []envEntry
	for i, l := range strings.Split(string(data), "\n") {
		e := envEntry{line: i + 1, raw: strings.TrimRight(l, "\r")}
		t := strings.TrimSpace(e.raw)
		if t == "" || strings.HasPrefix(t, "#") {
			out = append(out, e)
			continue
		}
		if rest, ok := strings.CutPrefix(t, "export "); ok {
			t, e.export = strings.TrimSpace(rest), true
		}
		k, v, ok := strings.Cut(t, "=")
		if !ok || strings.TrimSpace(k) == "" || strings.ContainsAny(strings.TrimSpace(k), " \t") {
			out = append(out, e)
			continue
		}
		e.key, e.hasVar = strings.TrimSpace(k), true
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') {
			if j := strings.IndexByte(v[1:], v[0]); j >= 0 {
				e.quote, e.comment, v = string(v[0]), v[j+2:], v[1:j+1]
			}
		} else if j := strings.Index(v, " #"); j >= 0 {
			e.comment, v = v[j:], strings.TrimSpace(v[:j])
		}
		e.val = v
		out = append(out, e)
	}
	return out
}

// classify: recognized profile for a simple variable (name or public prefix of the value); "generic"; "" = to keep.
func classify(key, val string) string {
	u := strings.ToUpper(key)
	hasPfx := func(ps ...string) bool {
		for _, p := range ps {
			if strings.HasPrefix(val, p) {
				return true
			}
		}
		return false
	}
	switch {
	case val == "":
		return ""
	case hasPfx("sk-ant-") || strings.Contains(u, "ANTHROPIC") && secretName.MatchString(u):
		return "anthropic"
	case hasPfx("sk-proj-", "sk-svcacct-") || strings.Contains(u, "OPENAI") && secretName.MatchString(u):
		return "openai"
	case hasPfx("ghp_", "github_pat_", "gho_", "ghs_", "ghu_") || u == "GITHUB_TOKEN" || u == "GH_TOKEN" || u == "GITHUB_PAT" || u == "GH_PAT":
		return "github"
	case hasPfx("sk_live_", "sk_test_", "rk_live_", "rk_test_") || strings.Contains(u, "STRIPE") && secretName.MatchString(u):
		return "stripe"
	case hasPfx("fw_") || strings.Contains(u, "FIREWORKS") && secretName.MatchString(u):
		return "fireworks"
	case strings.Contains(u, "QONTO") && secretName.MatchString(u):
		return "qonto"
	case credURL.MatchString(val) || (secretName.MatchString(u) && len(val) >= 8 && !strings.HasPrefix(val, "/") && val != "true" && val != "false"):
		return "generic"
	}
	return ""
}

func migrateEnv(p *parsed) {
	if len(p.pos) != 1 {
		die(errors.New("migrate-env FILE.env [--apply] [--out TEMPLATE|-] [--json]"))
	}
	data, err := os.ReadFile(p.pos[0])
	if err != nil {
		die(err)
	}
	ents := parseEnv(data)
	byKey := map[string]*envEntry{}
	for i := range ents {
		if ents[i].hasVar {
			byKey[ents[i].key] = &ents[i]
		}
	}
	type group struct {
		prof, name string
		keys       []string // variables in the order of the parts
		single     bool
	}
	var groups []group
	used := map[string]bool{}
	names := map[string]int{}
	uniq := func(n string) string {
		names[n]++
		if names[n] > 1 {
			return fmt.Sprintf("%s_%d", n, names[n])
		}
		return n
	}
	has := func(k string) bool { e := byKey[k]; return e != nil && e.val != "" }
	if has("AWS_ACCESS_KEY_ID") && has("AWS_SECRET_ACCESS_KEY") {
		g := group{prof: "aws", name: uniq("AWS"), keys: []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"}}
		if has("AWS_SESSION_TOKEN") {
			g.keys = append(g.keys, "AWS_SESSION_TOKEN")
		}
		groups = append(groups, g)
	}
	if has("OVH_APPLICATION_KEY") && has("OVH_APPLICATION_SECRET") && has("OVH_CONSUMER_KEY") {
		groups = append(groups, group{prof: "ovh", name: uniq("OVH"), keys: []string{"OVH_APPLICATION_KEY", "OVH_APPLICATION_SECRET", "OVH_CONSUMER_KEY"}})
	}
	for _, g := range groups {
		for _, k := range g.keys {
			used[k] = true
		}
	}
	for i := range ents {
		e := &ents[i]
		if !e.hasVar || used[e.key] {
			continue
		}
		if c := classify(e.key, e.val); c != "" {
			n := strings.ToUpper(c)
			if c == "generic" {
				n = strings.ToUpper(strings.Map(func(r rune) rune {
					if r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' {
						return r
					}
					return '_'
				}, e.key))
			}
			groups = append(groups, group{prof: c, name: uniq(n), keys: []string{e.key}, single: true})
			used[e.key] = true
		}
	}
	// plan (without values)
	var plan []planItem
	tmpl := map[string]string{} // variable -> replacement value of the template
	for _, g := range groups {
		pr, _ := profiles.Get(g.prof)
		for i, k := range g.keys {
			e := byKey[k]
			it := planItem{Variable: k, Action: "coffre", Profile: g.prof, Name: g.name, Length: len(e.val), Prefix: faketoken.KnownPrefix([]byte(e.val))}
			ref := "$$SECRET[" + g.name + "]$$"
			if !g.single {
				it.Part = pr.Parts[i].Name
				ref = "$$SECRET[" + g.name + "." + it.Part + "]$$"
			}
			switch {
			case g.prof == "generic":
				it.Profile = ""
				it.Note = "secret without a known profile: declare it with add --origin …"
				if credURL.MatchString(e.val) {
					it.Note = "URL with embedded credentials: declare it with add --origin …"
				}
			case g.prof == "qonto" && strings.Contains(e.val, ":"):
				it.Note = "\"login:key\" value: only the key is stored, the (public) login remains to be provided to the agent"
				ref = "<login>:" + ref
			}
			plan = append(plan, it)
			tmpl[k] = ref
		}
	}
	for _, e := range ents {
		if e.hasVar && !used[e.key] {
			plan = append(plan, planItem{Variable: e.key, Action: "garder", Note: "non-secret configuration"})
		}
	}
	sort.SliceStable(plan, func(i, j int) bool { return plan[i].Action == "coffre" && plan[j].Action != "coffre" })
	// application
	applied := map[string]string{}
	if p.b["apply"] {
		dir := p.dir()
		for _, g := range groups {
			if g.prof == "generic" {
				applied[g.name] = "ignored (no profile: use add NAME --origin …)"
				continue
			}
			pr, _ := profiles.Get(g.prof)
			var val []byte
			if g.single {
				v := byKey[g.keys[0]].val
				if g.prof == "qonto" {
					if _, after, ok := strings.Cut(v, ":"); ok {
						v = after
					}
				}
				val = []byte(v)
			} else {
				var ps []string
				for _, k := range g.keys {
					ps = append(ps, byKey[k].val)
				}
				val = []byte(strings.Join(ps, ":"))
			}
			rj, _ := json.Marshal(pr.Rule())
			c, b := call(dir, "POST", "/v1/secrets/"+url.PathEscape(g.name), map[string]string{"X-Rule": base64.StdEncoding.EncodeToString(rj), "X-Profile": g.prof}, val)
			for i := range val {
				val[i] = 0
			}
			if c != 200 {
				var er struct{ Error string }
				json.Unmarshal(b, &er)
				applied[g.name] = "FAILED: " + er.Error
			} else {
				applied[g.name] = "stored in the vault"
			}
		}
	}
	// template
	if out := p.s["out"]; out != "" {
		var buf bytes.Buffer
		for _, e := range ents {
			if r, ok := tmpl[e.key]; ok && e.hasVar {
				if e.export {
					buf.WriteString("export ")
				}
				buf.WriteString(e.key + "=" + r + "\n")
			} else {
				buf.WriteString(e.raw + "\n")
			}
		}
		if out == "-" {
			defer fmt.Print(buf.String())
		} else if err := os.WriteFile(out, buf.Bytes(), 0o600); err != nil {
			die(err)
		}
	}
	if p.wantJSON() {
		b, _ := json.MarshalIndent(map[string]any{"file": p.pos[0], "plan": plan, "applied": applied}, "", "  ")
		fmt.Println(string(b))
		return
	}
	fmt.Printf("Migration plan for %s (values are never displayed)\n\n", p.pos[0])
	rows := [][]string{{"VARIABLE", "ACTION", "PROFIL", "NOM[.PARTIE]", "LONGUEUR", "NOTE"}}
	for _, it := range plan {
		nm, ln, note := it.Name, "", it.Note
		if it.Part != "" {
			nm += "." + it.Part
		}
		if it.Length > 0 {
			ln = fmt.Sprintf("%d chars", it.Length)
			if it.Prefix != "" {
				ln += " " + it.Prefix + "…"
			}
		}
		if r, ok := applied[it.Name]; ok && it.Action == "coffre" {
			note = strings.TrimSpace(note + " " + r)
		}
		rows = append(rows, []string{it.Variable, it.Action, it.Profile, nm, ln, note})
	}
	table(rows)
	n := 0
	for _, it := range plan {
		if it.Action == "coffre" {
			n++
		}
	}
	switch {
	case p.b["apply"]:
		fmt.Printf("\n%d variable(s) processed. Now delete the values from the .env (the template replaces them with $$SECRET[NAME]$$).\n", n)
	case n > 0:
		fmt.Printf("\nTo store them: consigne migrate-env %s --apply   (or add NAME --profile P, value on standard input)\n", p.pos[0])
	}
	if p.s["out"] == "" && n > 0 {
		fmt.Println("Template without values: add --out FILE (or --out -).")
	}
}
