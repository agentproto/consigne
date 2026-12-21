// Package profiles: declarative catalog of providers (origins, methods, paths, token location or
// re-signing) so that "add NAME --profile anthropic" is enough. Nothing here is secret.
package profiles

import (
	"github.com/agentproto/consigne/internal/model"
	"sort"
)

// Sources of a profile.
const (
	SourceBuiltin = "builtin"
	SourceUser    = "user"
)

// PartDef describes a part of a composite secret (signing profiles).
type PartDef struct {
	Name       string `json:"name"`
	Env        string `json:"env"`
	Optional   bool   `json:"optional,omitempty"`
	FakePrefix string `json:"fake_prefix,omitempty"`
	Desc       string `json:"desc"`
}

// Profile : un fournisseur.
type Profile struct {
	Name         string           `json:"name"`
	Title        string           `json:"title"`
	Origins      []string         `json:"origins"`
	Methods      []string         `json:"methods"`                 // default; --allow-write lifts the limit
	PathPrefixes []string         `json:"path_prefixes,omitempty"` // empty = all
	Locations    []model.Location `json:"locations,omitempty"`     // injection (non-signing profiles)
	Env          string           `json:"env,omitempty"`           // environment variable of the fake token (simple profiles)
	FakePrefixes []string         `json:"fake_prefixes,omitempty"` // key prefixes to keep in the fake token
	Sign         string           `json:"sign,omitempty"`          // model.SignAWS | model.SignOVH
	Parts        []PartDef        `json:"parts,omitempty"`
	Note         string           `json:"note"`
	Source       string           `json:"source,omitempty"` // builtin | user (filled by All/Get, never stored)
}

var ro = []string{"GET", "HEAD"}

var catalog = []Profile{
	{Name: "anthropic", Title: "Anthropic API", Origins: []string{"https://api.anthropic.com"}, Methods: []string{"GET", "HEAD", "POST"}, PathPrefixes: []string{"/v1/"},
		Locations: []model.Location{{Type: "header", Name: "x-api-key", Scheme: "raw"}}, Env: "ANTHROPIC_API_KEY", FakePrefixes: []string{"sk-ant-api03-", "sk-ant-"},
		Note: "inference: POST /v1/… allowed (otherwise nothing works); PUT/PATCH/DELETE refused without --allow-write; --read-only = GET/HEAD only"},
	{Name: "openai", Title: "OpenAI API", Origins: []string{"https://api.openai.com"}, Methods: []string{"GET", "HEAD", "POST"}, PathPrefixes: []string{"/v1/"},
		Locations: []model.Location{{Type: "header", Name: "authorization", Scheme: "bearer"}}, Env: "OPENAI_API_KEY", FakePrefixes: []string{"sk-proj-", "sk-svcacct-", "sk-"},
		Note: "inference: POST /v1/… allowed; PUT/PATCH/DELETE refused without --allow-write; --read-only = GET/HEAD only"},
	{Name: "github", Title: "GitHub REST API", Origins: []string{"https://api.github.com"}, Methods: ro,
		Locations: []model.Location{{Type: "header", Name: "authorization", Scheme: "bearer"}}, Env: "GITHUB_TOKEN", FakePrefixes: []string{"github_pat_", "ghp_", "gho_", "ghs_"},
		Note: "read-only (GET/HEAD); --allow-write to create issues, PRs, etc."},
	{Name: "qonto", Title: "Qonto API (third party)", Origins: []string{"https://thirdparty.qonto.com"}, Methods: []string{"GET"}, PathPrefixes: []string{"/v2/"},
		Locations: []model.Location{{Type: "header", Name: "authorization", Scheme: "userraw"}}, Env: "QONTO_API_KEY",
		Note: "GET only on /v2/; header \"Authorization: <login>:<key>\": the agent sends <login>:$QONTO_API_KEY (public login, --user LOGIN to impose it); stdin = the secret key alone"},
	{Name: "stripe", Title: "Stripe API", Origins: []string{"https://api.stripe.com"}, Methods: ro,
		Locations: []model.Location{{Type: "header", Name: "authorization", Scheme: "bearer"}}, Env: "STRIPE_API_KEY", FakePrefixes: []string{"sk_live_", "sk_test_", "rk_live_", "rk_test_"},
		Note: "read-only (GET/HEAD); --allow-write to create/modify objects (payments!)"},
	{Name: "fireworks", Title: "Fireworks AI", Origins: []string{"https://api.fireworks.ai"}, Methods: []string{"GET", "HEAD", "POST"}, PathPrefixes: []string{"/inference/v1/", "/v1/"},
		Locations: []model.Location{{Type: "header", Name: "authorization", Scheme: "bearer"}}, Env: "FIREWORKS_API_KEY", FakePrefixes: []string{"fw_"},
		Note: "inference: POST /inference/v1/… allowed; --read-only = GET/HEAD only"},
	{Name: "ovh", Title: "OVH API (signature $1$)", Origins: []string{"https://eu.api.ovh.com"}, Methods: []string{"GET"}, PathPrefixes: []string{"/1.0/", "/v1/", "/v2/"}, Sign: model.SignOVH,
		Parts: []PartDef{
			{Name: "application_key", Env: "OVH_APPLICATION_KEY", Desc: "application key (AK)"},
			{Name: "application_secret", Env: "OVH_APPLICATION_SECRET", Desc: "application secret (AS) — never leaves the vault"},
			{Name: "consumer_key", Env: "OVH_CONSUMER_KEY", Desc: "consumer key (CK) — never leaves the vault"}},
		Note: "the broker recomputes X-Ovh-Signature ($1$ + SHA-1) with the real keys; the agent only sees fake AK/AS/CK; GET only by default; stdin: 3 lines AK, AS, CK"},
	{Name: "aws", Title: "AWS Signature V4", Origins: []string{"https://*.amazonaws.com"}, Methods: ro, Sign: model.SignAWS,
		Parts: []PartDef{
			{Name: "access_key_id", Env: "AWS_ACCESS_KEY_ID", FakePrefix: "AKIA", Desc: "access key identifier"},
			{Name: "secret_access_key", Env: "AWS_SECRET_ACCESS_KEY", Desc: "secret key — never leaves the vault"},
			{Name: "session_token", Env: "AWS_SESSION_TOKEN", Optional: true, Desc: "session token (temporary keys), optional"}},
		Note: "the broker recomputes the SigV4 signature (HMAC-SHA256) with the real key; the agent signs with fake keys; GET/HEAD by default (--allow-write or --method POST for POST APIs); aws-chunked bodies not supported; stdin: 2 or 3 lines"},
}

// Builtin: the built-in catalog, in catalog order.
func Builtin() []Profile {
	out := make([]Profile, len(catalog))
	for i, p := range catalog {
		p.Source = SourceBuiltin
		out[i] = p
	}
	return out
}

// All: the built-in catalog (without user profiles; see AllIn).
func All() []Profile { return Builtin() }

// Names: sorted names of the built-in catalog.
func Names() []string { return NamesIn("") }

// Get: a profile of the built-in catalog (see GetIn for the merge with user profiles).
func Get(name string) (Profile, bool) {
	for _, p := range Builtin() {
		if p.Name == name {
			return p, true
		}
	}
	return Profile{}, false
}

// AllIn: built-in catalog merged with the user profiles of the state directory dir; a user profile of the same
// name replaces the built-in one (in its place). Unreadable or invalid files are ignored (never an add failure).
func AllIn(dir string) []Profile {
	out := Builtin()
	if dir == "" {
		return out
	}
	us, _ := ListUser(dir)
	idx := map[string]int{}
	for i, p := range out {
		idx[p.Name] = i
	}
	for _, u := range us {
		if i, ok := idx[u.Name]; ok {
			out[i] = u
		} else {
			out = append(out, u)
		}
	}
	return out
}

// NamesIn: sorted names of the merged catalog.
func NamesIn(dir string) []string {
	var n []string
	for _, p := range AllIn(dir) {
		n = append(n, p.Name)
	}
	sort.Strings(n)
	return n
}

// GetIn: a profile of the merged catalog.
func GetIn(dir, name string) (Profile, bool) {
	for _, p := range AllIn(dir) {
		if p.Name == name {
			return p, true
		}
	}
	return Profile{}, false
}

// Rule: default rule of the profile (copy).
func (p Profile) Rule() model.Rule {
	return model.Rule{
		AllowedOrigins: append([]string(nil), p.Origins...),
		Methods:        append([]string(nil), p.Methods...),
		PathPrefixes:   append([]string(nil), p.PathPrefixes...),
		Locations:      append([]model.Location(nil), p.Locations...),
		MaxOccurrences: 1,
	}
}

// Required: number of mandatory parts (signing profiles).
func (p Profile) Required() int {
	n := 0
	for _, d := range p.Parts {
		if !d.Optional {
			n++
		}
	}
	return n
}
