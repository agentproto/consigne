package main

import (
	"encoding/pem"
	"errors"
	"net"
	"regexp"
	"strings"
)

var envNameRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

// checkEnvName : une variable de faux jeton reçue du démon (voie agent) ne doit pas pouvoir changer le comportement du
// processus lancé (chargement de code, chemin, proxy, certificats).
func checkEnvName(n string) error {
	if !envNameRe.MatchString(n) || len(n) > 64 {
		return errors.New("nom de variable invalide : " + clipName(n))
	}
	// Liste blanche : un faux jeton porte un nom de secret (…_KEY, …_TOKEN…). Tout autre nom est refusé ; la liste noire
	// qui suit reste en défense de surface.
	okSuffix := false
	for _, suf := range []string{"_KEY", "_TOKEN", "_SECRET", "_PASSWORD", "_PASS", "_PAT", "_ID", "_APIKEY", "_CREDENTIALS"} {
		if strings.HasSuffix(n, suf) {
			okSuffix = true
		}
	}
	if !okSuffix {
		return errors.New("nom de variable hors liste blanche (…_KEY, …_TOKEN, …_SECRET, …_PASSWORD, …_PASS, …_PAT, …_ID) : " + clipName(n))
	}
	for _, p := range []string{"LD_", "DYLD_", "PYTHON", "PERL", "GIT_", "SSL_", "CONSIGNE_", "NODE_OPTIONS", "NODE_PATH", "NODE_EXTRA", "NODE_TLS", "RUBY", "JAVA_", "_JAVA", "BASH_", "SHELL", "CURL_", "REQUESTS_", "XDG_", "SSH_", "AWS_CONFIG", "AWS_SHARED", "AWS_WEB", "DOCKER_", "KUBE", "NPM_CONFIG", "RUSTC", "CARGO_", "ZDOTDIR", "LESS", "ELECTRON", "MAVEN", "GRADLE", "GEM_", "BUNDLE_", "PIP_", "GOFLAGS", "GOPROXY", "GOROOT", "LC_"} {
		if strings.HasPrefix(n, p) {
			return errors.New("variable réservée refusée : " + n)
		}
	}
	switch n {
	case "PATH", "HOME", "ENV", "IFS", "TMPDIR", "USER", "SHELL", "LANG", "TERM", "PWD", "OLDPWD", "EDITOR", "VISUAL", "PAGER", "CDPATH", "PS4", "PROMPT_COMMAND", "ALL_PROXY", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "REQUESTS_CA_BUNDLE":
		return errors.New("variable réservée refusée : " + n)
	}
	if strings.HasSuffix(n, "_PROXY") {
		return errors.New("variable de proxy refusée : " + n)
	}
	return nil
}

func clipName(s string) string {
	if len(s) > 32 {
		s = s[:32] + "…"
	}
	return strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return '?'
		}
		return r
	}, s)
}

// checkRunReply : l'adresse du proxy doit être une boucle locale, l'autorité de certification un PEM de certificats.
func checkRunReply(listen, caPEM string) error {
	h, _, err := net.SplitHostPort(listen)
	if err != nil {
		return errors.New("adresse du proxy illisible")
	}
	if h != "localhost" {
		ip := net.ParseIP(h)
		if ip == nil || !ip.IsLoopback() {
			return errors.New("le proxy annoncé n'est pas en boucle locale")
		}
	}
	rest := []byte(caPEM)
	n := 0
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return errors.New("l'autorité annoncée n'est pas un certificat")
		}
		n++
	}
	if n == 0 || len(strings.TrimSpace(string(rest))) != 0 {
		return errors.New("autorité de certification illisible")
	}
	return nil
}
