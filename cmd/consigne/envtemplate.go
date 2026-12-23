package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/agentproto/consigne/internal/model"
)

// Env templates: dotenv files whose values may contain $$SECRET[NAME]$$ or $$SECRET[NAME.part]$$ references.
// A template holds no value; at launch each reference becomes the session's FAKE token. Nothing is written to disk.

const refOpen, refClose = "$$SECRET[", "]$$"

// maxTemplateBytes bounds a template; maxTemplateRefs bounds its distinct references (same ceiling as the daemon).
const (
	maxTemplateBytes = 256 << 10
	maxTemplateRefs  = 256
)

// reservedTemplateKey: a template line must not change how the child loads code or reaches the network. These are
// refused before anything starts (the template is often a versioned file written by someone else).
func reservedTemplateKey(k string) bool {
	switch k {
	case "PATH", "HOME", "ENV", "IFS", "TMPDIR", "USER", "SHELL", "PWD", "OLDPWD", "CDPATH", "PS4", "PROMPT_COMMAND",
		"EDITOR", "VISUAL", "PAGER", "BASH_ENV", "ZDOTDIR", "CLASSPATH", "LD_PRELOAD", "NODE_OPTIONS", "NODE_PATH",
		"PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME", "PYTHONUSERBASE", "PERL5OPT", "PERL5LIB", "PERLLIB", "RUBYOPT",
		"RUBYLIB", "GOFLAGS", "GOROOT", "GOPROXY", "RUSTC_WRAPPER", "LESSOPEN", "KUBECONFIG", "DOCKER_HOST",
		"SSH_AUTH_SOCK", "SSH_ASKPASS", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_CA_BUNDLE",
		"REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "DENO_CERT", "NO_PROXY", "no_proxy", "ALL_PROXY", "all_proxy":
		return true
	}
	for _, pre := range []string{"LD_", "DYLD_", "BASH_FUNC_", "GIT_", "SSL_", "NODE_EXTRA_", "NODE_TLS_", "JAVA_TOOL_", "_JAVA_", "CONSIGNE_", "NPM_CONFIG_", "XDG_"} {
		if strings.HasPrefix(k, pre) {
			return true
		}
	}
	return strings.HasSuffix(strings.ToUpper(k), "_PROXY")
}

// validToken: a fake token received from the daemon is used as an environment value: non-empty, printable ASCII
// without spaces, bounded.
func validToken(t string) bool {
	if t == "" || len(t) > 512 {
		return false
	}
	for i := 0; i < len(t); i++ {
		if t[i] <= 0x20 || t[i] >= 0x7f {
			return false
		}
	}
	return true
}

// refLoc returns the line and key of the first line using ref.
func refLoc(es []tmplEntry, ref string) (int, string) {
	for _, e := range es {
		for _, s := range e.Segs {
			if s.IsRef && s.Text == ref {
				return e.Line, e.Key
			}
		}
	}
	return 0, ""
}

// tmplEntry is one KEY=VALUE line, split into literal text and references.
type tmplEntry struct {
	Key   string
	Segs  []tmplSeg
	Line  int
	Plain bool // no reference
}

type tmplSeg struct {
	Text  string // literal text, or the reference when IsRef
	IsRef bool
}

func validEnvKey(k string) bool {
	if k == "" {
		return false
	}
	for i, c := range k {
		if !(c == '_' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || i > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// parseEnvTemplate parses dotenv syntax: comments, blank lines, "export " prefix, bare, 'single' and "double" quoted values.
// Errors name the line (and the reference when malformed), never a value.
func parseEnvTemplate(src []byte) ([]tmplEntry, error) {
	if len(src) > maxTemplateBytes {
		return nil, fmt.Errorf("template larger than %d bytes", maxTemplateBytes)
	}
	var out []tmplEntry
	seenKey := map[string]int{}
	for i, raw := range strings.Split(string(src), "\n") {
		n := i + 1
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		key, val, ok := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if !ok || !validEnvKey(key) {
			return nil, fmt.Errorf("line %d: expected KEY=VALUE", n)
		}
		if first, dup := seenKey[key]; dup {
			return nil, fmt.Errorf("line %d: %s already defined on line %d", n, key, first)
		}
		seenKey[key] = n
		if reservedTemplateKey(key) {
			return nil, fmt.Errorf("line %d: variable %s is reserved (loader, interpreter, path, proxy or certificate setting): set it in the calling shell instead", n, key)
		}
		val, err := dotenvValue(strings.TrimSpace(val))
		if err != nil {
			return nil, fmt.Errorf("line %d (%s): %v", n, key, err)
		}
		segs, err := splitRefs(val)
		if err != nil {
			return nil, fmt.Errorf("line %d (%s): %v", n, key, err)
		}
		e := tmplEntry{Key: key, Segs: segs, Line: n, Plain: true}
		for _, s := range segs {
			if s.IsRef {
				e.Plain = false
			}
		}
		out = append(out, e)
	}
	return out, nil
}

// onlyComment accepts what follows a closing quote only if it is blank or a " #" comment.
func onlyComment(rest string) error {
	r := strings.TrimSpace(rest)
	if r == "" || strings.HasPrefix(r, "#") && (rest[0] == ' ' || rest[0] == '\t') {
		return nil
	}
	return errors.New("unexpected text after the closing quote")
}

// dotenvValue unquotes a value. Unquoted values end at " #". Double quotes understand \n \t \r \" \\ and \$; single
// quotes are literal. There is no way to write a literal reference marker: every "$$SECRET[" is a reference.
func dotenvValue(v string) (string, error) {
	if v == "" {
		return "", nil
	}
	switch q := v[0]; q {
	case '\'':
		end := strings.IndexByte(v[1:], '\'')
		if end < 0 {
			return "", errors.New("unterminated quote")
		}
		if err := onlyComment(v[2+end:]); err != nil {
			return "", err
		}
		return v[1 : 1+end], nil
	case '"':
		var b strings.Builder
		for i := 1; i < len(v); i++ {
			switch c := v[i]; {
			case c == '"':
				if err := onlyComment(v[i+1:]); err != nil {
					return "", err
				}
				return b.String(), nil
			case c == '\\' && i+1 < len(v):
				i++
				switch v[i] {
				case 'n':
					b.WriteByte('\n')
				case 't':
					b.WriteByte('\t')
				case 'r':
					b.WriteByte('\r')
				case '"', '\\', '$':
					b.WriteByte(v[i])
				default:
					b.WriteByte('\\')
					b.WriteByte(v[i])
				}
			default:
				b.WriteByte(c)
			}
		}
		return "", errors.New("unterminated quote")
	}
	if i := strings.Index(v, " #"); i >= 0 {
		v = v[:i]
	}
	return strings.TrimSpace(v), nil
}

// splitRefs cuts a value into literal and reference segments. Every "$$SECRET[" must be a well-formed reference.
func splitRefs(v string) ([]tmplSeg, error) {
	var segs []tmplSeg
	for {
		i := strings.Index(v, refOpen)
		if i < 0 {
			if v != "" {
				segs = append(segs, tmplSeg{Text: v})
			}
			return segs, nil
		}
		if i > 0 {
			segs = append(segs, tmplSeg{Text: v[:i]})
		}
		rest := v[i+len(refOpen):]
		j := strings.Index(rest, refClose)
		if j < 0 {
			return nil, errors.New("malformed secret reference (missing ]$$)")
		}
		ref := rest[:j]
		if !model.ValidRef(ref) {
			return nil, errors.New("malformed secret reference (never echoed: it may be a pasted value)")
		}
		segs = append(segs, tmplSeg{Text: ref, IsRef: true})
		v = rest[j+len(refClose):]
	}
}

func clipRef(s string) string {
	if len(s) > 60 {
		return s[:60] + "…"
	}
	return s
}

// templateRefs returns the distinct references, sorted.
func templateRefs(es []tmplEntry) []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range es {
		for _, s := range e.Segs {
			if s.IsRef && !seen[s.Text] {
				seen[s.Text] = true
				out = append(out, s.Text)
			}
		}
	}
	sort.Strings(out)
	return out
}

// renderTemplate returns KEY=VALUE pairs, references replaced by tokens[ref] (fake tokens). A missing token is an error naming the reference.
func renderTemplate(es []tmplEntry, tokens map[string]string) ([][2]string, error) {
	var out [][2]string
	for _, e := range es {
		var b strings.Builder
		for _, s := range e.Segs {
			if !s.IsRef {
				b.WriteString(s.Text)
				continue
			}
			t, ok := tokens[s.Text]
			if !ok {
				return nil, fmt.Errorf("line %d (%s): %v", e.Line, e.Key, model.ErrRefUnavailable)
			}
			b.WriteString(t)
		}
		out = append(out, [2]string{e.Key, b.String()})
	}
	return out, nil
}

func loadTemplate(path string) []tmplEntry {
	b, err := os.ReadFile(path)
	if err != nil {
		die(fmt.Errorf("env-template: %v", err))
	}
	es, err := parseEnvTemplate(b)
	if err != nil {
		die(fmt.Errorf("env-template %s: %v", path, err))
	}
	if len(templateRefs(es)) > maxTemplateRefs {
		die(fmt.Errorf("env-template %s: more than %d distinct references", path, maxTemplateRefs))
	}
	return es
}

// envTemplateCheck: consigne env-template check FILE — lint only: names and existence, never values nor tokens.
func envTemplateCheck(p *parsed) {
	if len(p.pos) != 2 || p.pos[0] != "check" {
		die(errors.New("env-template: consigne env-template check FILE"))
	}
	es := loadTemplate(p.pos[1])
	refs := templateRefs(es)
	pickTransport(p, "env-template") // administration only: the agent socket deliberately hides the secret list
	if len(refs) > maxTemplateRefs {
		die(fmt.Errorf("env-template: more than %d distinct references", maxTemplateRefs))
	}
	var metas []model.SecretMeta
	code, lb := call(p.dir(), "GET", "/v1/secrets", nil, nil)
	if code != 200 {
		apiErr(code, lb)
	}
	if err := json.Unmarshal(lb, &metas); err != nil {
		die(err)
	}
	bad := 0
	for _, r := range refs {
		if _, _, err := model.ResolveRef(metas, r); err != nil {
			ln, key := refLoc(es, r)
			fmt.Printf("line %-4d %-30s MISSING (%v)\n", ln, key, err)
			bad++
		} else {
			ln, key := refLoc(es, r)
			fmt.Printf("line %-4d %-30s ok  %s\n", ln, key, r)
		}
	}
	fmt.Printf("%d reference(s), %d problem(s)\n", len(refs), bad)
	if bad > 0 {
		os.Exit(1)
	}
}

var refPosRe = regexp.MustCompile(`reference #(\d+)`)

// locateRefError turns the daemon's "reference #N" (position in the sorted list we sent) into "line L (KEY)".
func locateRefError(msg string, es []tmplEntry, refs []string) string {
	m := refPosRe.FindStringSubmatchIndex(msg)
	if m == nil {
		return msg
	}
	n, _ := strconv.Atoi(msg[m[2]:m[3]])
	if n < 1 || n > len(refs) {
		return msg
	}
	ln, key := refLoc(es, refs[n-1])
	return msg[:m[0]] + fmt.Sprintf("line %d (%s)", ln, key) + msg[m[1]:]
}
