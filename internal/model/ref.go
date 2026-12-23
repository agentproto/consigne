package model

import (
	"errors"
	"strings"
)

// ErrRefUnavailable is the single refusal for a reference that names a secret which does not exist or lies outside
// the requested scope: the two cases are not distinguishable by the caller.
var ErrRefUnavailable = errors.New("unknown or outside the session scope")

// ValidRef reports whether ref is a well-formed secret reference: a secret name, optionally followed by ".part".
// It only checks the syntax, never the existence.
func ValidRef(ref string) bool {
	if ref == "" || len(ref) > 160 || strings.HasPrefix(ref, "/") || strings.HasSuffix(ref, "/") || strings.Contains(ref, "//") {
		return false
	}
	for _, c := range ref {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("_-.@+/", c)) {
			return false
		}
	}
	return true
}

// ResolveRef finds the secret designated by ref among metas ("NAME" or "NAME.part") and returns the secret name and
// its fake token. A composite secret requires ".part"; a simple one refuses it. Names are tried first as a whole, then
// with the last dot-separated segment taken as the part name.
func ResolveRef(metas []SecretMeta, ref string) (name, fake string, err error) {
	if !ValidRef(ref) {
		return "", "", errors.New("malformed reference")
	}
	for _, m := range metas {
		if m.Name == ref {
			if len(m.Parts) > 0 {
				return "", "", errors.New("composite secret: name a part (NAME.part)")
			}
			return m.Name, m.Fake, nil
		}
	}
	if i := strings.LastIndex(ref, "."); i > 0 {
		base, part := ref[:i], ref[i+1:]
		for _, m := range metas {
			if m.Name != base {
				continue
			}
			for _, pt := range m.Parts {
				if pt.Name == part {
					return m.Name, pt.Fake, nil
				}
			}
		}
	}
	return "", "", ErrRefUnavailable
}

// InScope reports whether a secret is allowed by the requested scope: no scope means everything; otherwise the
// secret must be named in secrets or belong to one of spaces.
func InScope(name string, secrets, spaces []string) bool {
	if len(secrets) == 0 && len(spaces) == 0 {
		return true
	}
	for _, s := range secrets {
		if s == name {
			return true
		}
	}
	sp := SpaceOf(name)
	for _, s := range spaces {
		if s == sp {
			return true
		}
	}
	return false
}
