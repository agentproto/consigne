package profiles

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/agentproto/consigne/internal/model"
)

// User profiles live in <state>/profiles.d/<name>.json (0600, 0700 directory). Nothing secret: origins,
// methods, token location, environment variable, fake-token prefixes.

const subdir = "profiles.d"

// ErrNotFound: no user profile of this name.
var ErrNotFound = errors.New("user profile not found")

// Dir: user profiles directory for a state directory.
func Dir(stateDir string) string { return filepath.Join(stateDir, subdir) }

// ValidName: safe name (file name, command argument): [a-z0-9][a-z0-9_-]*, 40 characters at most.
func ValidName(s string) bool {
	if s == "" || len(s) > 40 {
		return false
	}
	for i, c := range s {
		ok := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || (i > 0 && (c == '_' || c == '-'))
		if !ok {
			return false
		}
	}
	return true
}

// ValidOrigin: https://host[:port], without path; wildcard allowed only at the head of a domain (https://*.example.com).
func ValidOrigin(o string) error {
	if !strings.HasPrefix(o, "https://") {
		return errors.New("origin: https://host[:port] expected")
	}
	host := strings.TrimPrefix(o, "https://")
	if host == "" || strings.ContainsAny(host, "/?# @\\\x00") || strings.ContainsFunc(host, func(r rune) bool { return r < 0x21 || r > 0x7e }) {
		return errors.New("origin: scheme + host only (no path, space or identifier)")
	}
	if strings.Contains(host, "*") {
		h, _, _ := strings.Cut(host, ":")
		if !strings.HasPrefix(h, "*.") || strings.Count(h, "*") != 1 || strings.Count(h, ".") < 2 {
			return errors.New("origin: the wildcard is only allowed at the head of a domain (https://*.example.com)")
		}
	}
	return nil
}

var validMethods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}

func isToken(s string, extra string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune(extra, c)) {
			return false
		}
	}
	return true
}

func plainText(s string, max int) bool {
	if len([]rune(s)) > max {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool {
		return r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x202e || r == 0x200b
	})
}

// ValidLocation checks an injection location.
func ValidLocation(l model.Location) error {
	if l.Type != "header" {
		return errors.New("location: only the header type exists")
	}
	if !isToken(l.Name, "-_") {
		return errors.New("location: invalid header name")
	}
	switch l.Scheme {
	case "bearer", "basic", "raw", "userraw":
	default:
		return errors.New("location: scheme bearer|basic|raw|userraw")
	}
	if strings.ContainsAny(l.User, ":\r\n\x00") || len(l.User) > 128 {
		return errors.New("location: invalid user")
	}
	return nil
}

// Validate checks a user profile (simple, without signing). Built-in profiles do not go through here.
func (p Profile) Validate() error {
	if !ValidName(p.Name) {
		return errors.New("invalid profile name ([a-z0-9][a-z0-9_-]*, 40 characters at most)")
	}
	if len(p.Origins) == 0 {
		return errors.New("at least one origin (--origin https://host)")
	}
	for _, o := range p.Origins {
		if err := ValidOrigin(o); err != nil {
			return err
		}
	}
	for _, m := range p.Methods {
		if !has(validMethods, m) {
			return fmt.Errorf("invalid method %q (%s)", m, strings.Join(validMethods, " "))
		}
	}
	for _, pre := range p.PathPrefixes {
		if !strings.HasPrefix(pre, "/") || strings.ContainsAny(pre, " ?#\r\n\x00") || len(pre) > 256 {
			return fmt.Errorf("invalid path prefix %q (must start with /)", pre)
		}
	}
	for _, l := range p.Locations {
		if err := ValidLocation(l); err != nil {
			return err
		}
	}
	if p.Sign == "" && len(p.Locations) == 0 {
		return errors.New("at least one location (--location header:NAME:SCHEME)")
	}
	if p.Env != "" {
		c := p.Env[0]
		if !(c == '_' || c >= 'A' && c <= 'Z') || !isToken(p.Env, "_") || p.Env != strings.ToUpper(p.Env) || len(p.Env) > 64 {
			return errors.New("environment variable: UPPERCASE letters, digits and _ (e.g. NAME_API_KEY)")
		}
	}
	for _, f := range p.FakePrefixes {
		if f == "" || len(f) > 32 || !isToken(f, "_-.") {
			return fmt.Errorf("invalid fake-token prefix %q", f)
		}
	}
	if !plainText(p.Title, 120) || !plainText(p.Note, 500) {
		return errors.New("title (120) and note (500): plain text, no control characters")
	}
	return nil
}

func has(l []string, x string) bool {
	for _, v := range l {
		if v == x {
			return true
		}
	}
	return false
}

func path(dir, name string) string { return filepath.Join(Dir(dir), name+".json") }

// LoadUser reads a user profile.
func LoadUser(dir, name string) (Profile, error) {
	if !ValidName(name) {
		return Profile{}, errors.New("invalid profile name")
	}
	b, err := os.ReadFile(path(dir, name))
	if errors.Is(err, os.ErrNotExist) {
		return Profile{}, ErrNotFound
	}
	if err != nil {
		return Profile{}, err
	}
	var p Profile
	if err := json.Unmarshal(b, &p); err != nil {
		return Profile{}, fmt.Errorf("profile %s unreadable: %w", name, err)
	}
	if p.Name != name {
		return Profile{}, fmt.Errorf("profile %s: the file name and the content differ", name)
	}
	p.Source = SourceUser
	return p, nil
}

// ListUser: valid user profiles, sorted by name (invalid files are ignored).
func ListUser(dir string) ([]Profile, error) {
	ents, err := os.ReadDir(Dir(dir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Profile
	for _, e := range ents {
		n, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || e.IsDir() {
			continue
		}
		p, err := LoadUser(dir, n)
		if err != nil || p.Validate() != nil {
			continue
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// SaveUser writes (atomically, 0600) a user profile. The profile must be valid, except an override of a signing
// built-in profile (Sign/Parts fields kept as is).
func SaveUser(dir string, p Profile) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if p.Sign != "" && p.Sign != model.SignAWS && p.Sign != model.SignOVH {
		return errors.New("unknown signature")
	}
	p.Source = ""
	d := Dir(dir)
	if err := os.MkdirAll(d, 0o700); err != nil {
		return err
	}
	os.Chmod(d, 0o700)
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(d, ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path(dir, p.Name))
}

// RemoveUser deletes a user profile (an overridden built-in profile becomes visible again).
func RemoveUser(dir, name string) error {
	if !ValidName(name) {
		return errors.New("invalid profile name")
	}
	err := os.Remove(path(dir, name))
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	}
	return err
}
