package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/agentproto/consigne/internal/model"
)

// Env templates: dotenv files whose values may contain $$SECRET[NAME]$$ or $$SECRET[NAME.part]$$ references.
// A template holds no value; at launch each reference becomes the session's FAKE token. Nothing is written to disk.

const refOpen, refClose = "$$SECRET[", "]$$"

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
	var out []tmplEntry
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

// dotenvValue unquotes a value. Unquoted values end at " #".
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
		return v[1 : 1+end], nil
	case '"':
		var b strings.Builder
		for i := 1; i < len(v); i++ {
			switch c := v[i]; {
			case c == '"':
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
			return nil, fmt.Errorf("malformed secret reference %q", clipRef(ref))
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
				return nil, fmt.Errorf("reference %s: %v", clipRef(s.Text), model.ErrRefUnavailable)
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
	return es
}

// envTemplateCheck: consigne env-template check FILE — lint only: names and existence, never values nor tokens.
func envTemplateCheck(p *parsed) {
	if len(p.pos) != 2 || p.pos[0] != "check" {
		die(errors.New("env-template: consigne env-template check FILE"))
	}
	refs := templateRefs(loadTemplate(p.pos[1]))
	pickTransport(p, "env-template")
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
			fmt.Printf("%-50s MISSING (%v)\n", r, err)
			bad++
		} else {
			fmt.Printf("%-50s ok\n", r)
		}
	}
	fmt.Printf("%d reference(s), %d problem(s)\n", len(refs), bad)
	if bad > 0 {
		os.Exit(1)
	}
}
