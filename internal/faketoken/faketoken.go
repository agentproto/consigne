// Package faketoken fabrique des faux jetons qui gardent le format d'une vraie clé
// (préfixe du fournisseur, alphabet, longueur) en ASCII strict [A-Za-z0-9_-].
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

// Prefix retourne le préfixe reconnu de real, ou le début générique « lettres + séparateur ».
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

// New dérive un faux jeton stable (HMAC de la clé de l'installation et du nom), de même longueur que real
// (minimum 16 caractères) et distinct de real. real n'est lu que pour en tirer la forme ; rien n'en est conservé.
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

// KnownPrefix : le préfixe public d'un fournisseur reconnu au début de real (jamais un fragment de la valeur au-delà de cette liste).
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
