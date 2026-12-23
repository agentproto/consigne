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

// ErrNeedsPart: the reference names a composite secret without ".part". It is returned together with the secret name;
// callers must apply the scope (ResolveRefIn) before showing it, otherwise it would reveal that the secret exists.
var ErrNeedsPart = errors.New("composite secret: name a part (NAME.part)")

// ResolveRefIn resolves ref and applies the requested scope FIRST: whatever lies outside the scope (or does not exist)
// yields the single ErrRefUnavailable, so the caller cannot probe names outside its scope. The composite hint is
// only given for in-scope names.
func ResolveRefIn(metas []SecretMeta, ref string, secrets, spaces []string) (name, fake string, err error) {
	name, fake, err = ResolveRef(metas, ref)
	if err != nil && err != ErrNeedsPart {
		return "", "", err
	}
	if !InScope(name, secrets, spaces) {
		return "", "", ErrRefUnavailable
	}
	return name, fake, err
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
				return m.Name, "", ErrNeedsPart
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
