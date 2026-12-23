package model

import (
	"errors"
	"sort"
	"strings"
)

// LegacySpace is the space of every secret whose name does not follow the
// "project/env/[service/]NAME" convention (names created before spaces existed).
const LegacySpace = "legacy"

func slugOK(s string) bool {
	if s == "" || len(s) > 32 || s == LegacySpace {
		return false
	}
	for i, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case (c == '-' || c == '_') && i > 0:
		default:
			return false
		}
	}
	return true
}

func leafOK(s string) bool {
	if s == "" || len(s) > 64 || s == "." || s == ".." {
		return false
	}
	for _, c := range s {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("_-.@+", c)) {
			return false
		}
	}
	return true
}

// spaced reports whether name is a strict "project/env/NAME" or "project/env/service/NAME".
func spaced(name string) bool {
	seg := strings.Split(name, "/")
	if len(seg) != 3 && len(seg) != 4 {
		return false
	}
	for _, s := range seg[:len(seg)-1] {
		if !slugOK(s) {
			return false
		}
	}
	return leafOK(seg[len(seg)-1])
}

// SpaceOf returns the space ("project/env") of a secret name, or LegacySpace.
func SpaceOf(name string) string {
	if !spaced(name) {
		return LegacySpace
	}
	seg := strings.Split(name, "/")
	return seg[0] + "/" + seg[1]
}

// ValidSpace: "legacy" or "project/env".
func ValidSpace(s string) bool {
	if s == LegacySpace {
		return true
	}
	seg := strings.Split(s, "/")
	return len(seg) == 2 && slugOK(seg[0]) && slugOK(seg[1])
}

// CheckNewName validates a name for creation or rename. Accepted: the strict spaced forms, or the old flat forms
// (one or two segments), which belong to the legacy space. Anything that looks like a spaced name but is
// malformed (3 or 4 segments with a bad project/env/service, 5+ segments) is refused.
func CheckNewName(name string) error {
	seg := strings.Split(name, "/")
	switch len(seg) {
	case 1, 2:
		return nil // legacy flat form (charset checked by the caller)
	case 3, 4:
		for i, s := range seg[:len(seg)-1] {
			if !slugOK(s) {
				what := [...]string{"project", "environment", "service"}[i]
				return errors.New("invalid name: " + what + " \"" + clip(s) + "\" must be 1-32 characters [a-z0-9_-], starting with a letter or digit, and not \"legacy\" (expected project/env/[service/]NAME, e.g. acme/prod/api/STRIPE_KEY)")
			}
		}
		if !leafOK(seg[len(seg)-1]) {
			return errors.New("invalid name: the last segment must be 1-64 characters [A-Za-z0-9_.@+-] (expected project/env/[service/]NAME)")
		}
		return nil
	}
	return errors.New("invalid name: at most 4 segments (project/env/[service/]NAME, e.g. acme/prod/api/STRIPE_KEY)")
}

func clip(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}

// SpacesOfList returns the sorted distinct spaces of a comma-separated list of secret names.
func SpacesOfList(csv string) string {
	set := map[string]bool{}
	for _, n := range strings.Split(csv, ",") {
		if n = strings.TrimSpace(n); n != "" {
			set[SpaceOf(n)] = true
		}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

// Space policies: how an agent-lane session may use the secrets of a space.
const (
	PolicyOpen     = "open"     // default: no extra condition
	PolicyApproval = "approval" // a valid, time-limited grant (space + session label) is required
	PolicyDeny     = "deny"     // never available to the agent lane
)

// SpaceSettings is the per-space configuration stored in the vault metadata (Meta.Spaces). The zero value is an
// open space without host restriction, which is also what a space absent from the map means.
type SpaceSettings struct {
	Policy       string   `json:"policy,omitempty"`        // "" or open | approval | deny
	AllowedHosts []string `json:"allowed_hosts,omitempty"` // empty = no restriction; host, host:port or *.domain
}

// EffectivePolicy returns the policy, "open" when unset.
func (s SpaceSettings) EffectivePolicy() string {
	if s.Policy == "" {
		return PolicyOpen
	}
	return s.Policy
}

// ValidPolicy: open, approval or deny.
func ValidPolicy(p string) bool { return p == PolicyOpen || p == PolicyApproval || p == PolicyDeny }
