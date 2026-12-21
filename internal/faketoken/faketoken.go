// Package faketoken builds fake tokens that keep the format of a real key
// (provider prefix, alphabet, length) in strict ASCII [A-Za-z0-9_-].
package faketoken

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"strings"
)

var knownPrefixes = []string{
	"sk-ant-api03-", "sk-ant-admin01-", "sk-ant-", "sk-proj-", "sk-svcacct-", "sk-or-v1-", "sk_live_", "sk_test_", "rk_live_", "rk_test_",
	"github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "xoxb-", "xoxp-", "glpat-", "hf_", "gsk_", "AKIA", "ASIA", "sk-",
}

const (
	alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b64u  = alnum + "-_"
	hexa  = "0123456789abcdef"
	upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
)

// Prefix returns the recognized prefix of real, or the generic start "letters + separator".
func Prefix(real []byte, hints ...string) string {
	s := string(real)
	for _, p := range append(append([]string(nil), hints...), knownPrefixes...) {
		if strings.HasPrefix(s, p) && len(s) > len(p)+8 {
			return p
		}
	}
	for i := 0; i < len(s) && i < 12; i++ {
		if (s[i] == '_' || s[i] == '-') && i >= 2 && i <= 10 {
			ok := true
			for _, c := range []byte(s[:i]) {
				if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
					ok = false
				}
			}
			if ok {
				return s[:i+1]
			}
		}
	}
	return ""
}

func alphabetOf(rest []byte, prefix string) string {
	if prefix == "AKIA" || prefix == "ASIA" {
		return upper
	}
	hex, up := true, true
	for _, c := range rest {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			hex = false
		}
		if !(c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			up = false
		}
	}
	switch {
	case hex && len(rest) >= 16:
		return hexa
	case up && len(rest) >= 16:
		return upper
	}
	for _, c := range rest {
		if c == '-' || c == '_' {
			return b64u
		}
	}
	return alnum
}

// New derives a stable fake token (HMAC of the installation key and the name), of the same length as real
// (minimum 16 characters) and distinct from real. real is only read to take its shape; nothing of it is kept.
func New(hmacKey []byte, name string, real []byte, hints ...string) string {
	pfx := Prefix(real, hints...)
	n := len(real)
	if n < 16 {
		n = 16
	}
	body := n - len(pfx)
	alpha := alphabetOf(real[min(len(pfx), len(real)):], pfx)
	out := make([]byte, 0, n)
	out = append(out, pfx...)
	var ctr uint32
	for len(out) < n {
		m := hmac.New(sha256.New, hmacKey)
		m.Write([]byte("fake-token|" + name + "|"))
		var c [4]byte
		binary.BigEndian.PutUint32(c[:], ctr)
		m.Write(c[:])
		for _, b := range m.Sum(nil) {
			if len(out) >= n {
				break
			}
			out = append(out, alpha[int(b)%len(alpha)])
		}
		ctr++
	}
	_ = body
	return string(out)
}

// KnownPrefix: the public prefix of a recognized provider at the start of real (never a fragment of the value beyond this list).
func KnownPrefix(real []byte, hints ...string) string {
	s := string(real)
	best := ""
	for _, p := range append(append([]string(nil), hints...), knownPrefixes...) {
		if strings.HasPrefix(s, p) && len(s) > len(p)+8 && len(p) > len(best) {
			best = p
		}
	}
	return best
}
