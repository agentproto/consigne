package main

import (
	"encoding/pem"
	"errors"
	"net"
	"regexp"
	"strings"
)

var envNameRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

// checkEnvName: a fake-token variable received from the daemon (agent path) must not be able to change the behavior of the
// launched process (code loading, path, proxy, certificates).
func checkEnvName(n string) error {
	if !envNameRe.MatchString(n) || len(n) > 64 {
		return errors.New("invalid variable name: " + clipName(n))
	}
	// Allowlist: a fake token carries a secret name (…_KEY, …_TOKEN…). Any other name is refused; the denylist
	// that follows remains as surface defense.
	okSuffix := false
	for _, suf := range []string{"_KEY", "_TOKEN", "_SECRET", "_PASSWORD", "_PASS", "_PAT", "_ID", "_APIKEY", "_CREDENTIALS"} {
		if strings.HasSuffix(n, suf) {
			okSuffix = true
		}
	}
	if !okSuffix {
		return errors.New("variable name outside the allowlist (…_KEY, …_TOKEN, …_SECRET, …_PASSWORD, …_PASS, …_PAT, …_ID): " + clipName(n))
	}
	for _, p := range []string{"LD_", "DYLD_", "PYTHON", "PERL", "GIT_", "SSL_", "CONSIGNE_", "NODE_OPTIONS", "NODE_PATH", "NODE_EXTRA", "NODE_TLS", "RUBY", "JAVA_", "_JAVA", "BASH_", "SHELL", "CURL_", "REQUESTS_", "XDG_", "SSH_", "AWS_CONFIG", "AWS_SHARED", "AWS_WEB", "DOCKER_", "KUBE", "NPM_CONFIG", "RUSTC", "CARGO_", "ZDOTDIR", "LESS", "ELECTRON", "MAVEN", "GRADLE", "GEM_", "BUNDLE_", "PIP_", "GOFLAGS", "GOPROXY", "GOROOT", "LC_"} {
		if strings.HasPrefix(n, p) {
			return errors.New("reserved variable refused: " + n)
		}
	}
	switch n {
	case "PATH", "HOME", "ENV", "IFS", "TMPDIR", "USER", "SHELL", "LANG", "TERM", "PWD", "OLDPWD", "EDITOR", "VISUAL", "PAGER", "CDPATH", "PS4", "PROMPT_COMMAND", "ALL_PROXY", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "REQUESTS_CA_BUNDLE":
		return errors.New("reserved variable refused: " + n)
	}
	if strings.HasSuffix(n, "_PROXY") {
		return errors.New("proxy variable refused: " + n)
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

// checkRunReply: the proxy address must be loopback, the certificate authority a PEM of certificates.
func checkRunReply(listen, caPEM string) error {
	h, _, err := net.SplitHostPort(listen)
	if err != nil {
		return errors.New("proxy address unreadable")
	}
	if h != "localhost" {
		ip := net.ParseIP(h)
		if ip == nil || !ip.IsLoopback() {
			return errors.New("the announced proxy is not on loopback")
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
			return errors.New("the announced authority is not a certificate")
		}
		n++
	}
	if n == 0 || len(strings.TrimSpace(string(rest))) != 0 {
		return errors.New("certificate authority unreadable")
	}
	return nil
}
