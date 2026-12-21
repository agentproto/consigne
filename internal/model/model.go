// Package model: shared types (rules, secret metadata).
package model

import "github.com/agentproto/consigne/internal/secmem"

// Location: declared location where the fake token may appear (and where the real value is placed).
type Location struct {
	Type   string `json:"type"`           // "header"
	Name   string `json:"name"`           // ex. "authorization", "x-api-key"
	Scheme string `json:"scheme"`         // "bearer" | "basic" | "raw"
	User   string `json:"user,omitempty"` // for basic: imposed identifier (otherwise free, without ':')
}

// Rule : droits d'un secret.
type Rule struct {
	AllowedOrigins []string   `json:"allowed_origins"`
	Methods        []string   `json:"methods,omitempty"`       // empty = all (the CLI tool sets GET/HEAD/OPTIONS by default)
	PathPrefixes   []string   `json:"path_prefixes,omitempty"` // empty = all
	Locations      []Location `json:"locations"`
	MaxOccurrences int        `json:"max_occurrences"`
	AllowPrivate   bool       `json:"allow_private,omitempty"` // allows a private/local address destination
	AllowShort     bool       `json:"allow_short,omitempty"`   // allows a value shorter than 8 bytes (explicit, logged)
	// ExecAllow: allowlist of "consigne exec": "/absolute/path[:argument prefix separated by spaces]".
	// Empty = exec refused for this secret.
	ExecAllow []string `json:"exec_allow,omitempty"`
	// FillAllowHosts: hosts (host, host:port or *.domain) of the pages where "consigne fill" may write this secret.
	// Empty = fill refused.
	FillAllowHosts []string `json:"fill_allow_hosts,omitempty"`
	// FillFieldTypes: allowed <input> field types (default: password).
	FillFieldTypes []string `json:"fill_field_types,omitempty"`
	// FillCDP: DevTools endpoints fixed by the human (http://127.0.0.1:PORT); empty = the caller chooses, after
	// authenticating the listening process (known browser) unless FillCDPAny.
	FillCDP []string `json:"fill_cdp,omitempty"`
	// FillCDPAny: accepts any loopback CDP endpoint without identifying the process (explicit, logged).
	FillCDPAny bool `json:"fill_cdp_any,omitempty"`
	// ExecArgv: allows {NAME} substitution in the arguments (visible in ps); otherwise exec only accepts --stdin-secret.
	ExecArgv bool `json:"exec_argv,omitempty"`
}

// Part: an element of a composite secret (e.g. AWS identifier + secret key). The stored value is "part1:part2[:part3]".
type Part struct {
	Name   string `json:"name"`
	Fake   string `json:"fake"`
	EnvVar string `json:"env_var,omitempty"`
}

// Sign: cryptographic re-signing types. The fake token only designates the secret; the real signature is recomputed.
const (
	SignAWS = "aws-sigv4" // AWS Signature V4 (HMAC-SHA256), Authorization header
	SignOVH = "ovh"       // OVH "$1$" (SHA-1): X-Ovh-Application/Consumer/Timestamp/Signature
)

// SecretMeta: everything that is not the value.
type SecretMeta struct {
	ID       string `json:"id,omitempty"` // stable internal identifier (survives a rename); used for session scope
	Name     string `json:"name"`
	Fake     string `json:"fake"` // simple secret: the fake token; composite secret: that of the first part
	EnvVar   string `json:"env_var,omitempty"`
	Rule     Rule   `json:"rule"`
	Profile  string `json:"profile,omitempty"`  // provider profile used at creation (informational)
	Sign     string `json:"sign,omitempty"`     // "" (injection) | SignAWS | SignOVH
	Parts    []Part `json:"parts,omitempty"`    // composite secret
	Note     string `json:"note,omitempty"`     // non-secret text, chosen by the human
	Created  string `json:"created,omitempty"`  // creation date (RFC3339)
	Replaced string `json:"replaced,omitempty"` // date of the last value replacement (RFC3339)
}

// PartBytes returns part i of the composite value, WITHOUT a copy (slice of the original value).
func PartBytes(val []byte, i int) []byte {
	start := 0
	for ; i > 0; i-- {
		j := bytesIndexByte(val[start:], ':')
		if j < 0 {
			return nil
		}
		start += j + 1
	}
	end := bytesIndexByte(val[start:], ':')
	if end < 0 {
		return val[start:]
	}
	return val[start : start+end]
}

func bytesIndexByte(b []byte, c byte) int {
	for i, x := range b {
		if x == c {
			return i
		}
	}
	return -1
}

// Secret: metadata + value in protected memory.
type Secret struct {
	SecretMeta
	Value    *secmem.Buf   // real value
	Patterns []*secmem.Buf // forms to mask in responses (raw, base64, base64url, hex)
}

func (s *Secret) Wipe() {
	s.Value.Wipe()
	for _, p := range s.Patterns {
		p.Wipe()
	}
	s.Value, s.Patterns = nil, nil
}
