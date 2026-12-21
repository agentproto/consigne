// Package execx: guardrails of "consigne exec" (command allowlist, substitution of {NAME} in the arguments,
// output filtering). Nothing here launches a process: this is pure, testable logic.
package execx

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
)

// Mask: replacement of the values found in the output.
const Mask = "***"

// risky: commands that, without a precise argument prefix, would allow sending or transforming the value at will
// (interpreters, launchers, network clients, editors, tools able to run a command). Compared to the base name BEFORE
// and AFTER link resolution, without version suffix (python3.14 -> python, node22 -> node).
var risky = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "fish": true, "ksh": true, "csh": true, "tcsh": true, "ash": true,
	"env": true, "xargs": true, "sudo": true, "doas": true, "su": true, "nohup": true, "time": true, "nice": true, "timeout": true, "watch": true, "stdbuf": true,
	"python": true, "pypy": true, "perl": true, "ruby": true, "node": true, "nodejs": true, "deno": true, "bun": true, "php": true, "lua": true, "luajit": true,
	"tclsh": true, "wish": true, "rscript": true, "r": true, "java": true, "jshell": true, "swift": true, "go": true, "cargo": true, "npm": true, "npx": true,
	"pip": true, "osascript": true, "open": true, "awk": true, "gawk": true, "mawk": true, "sed": true, "find": true, "ssh": true, "scp": true, "sftp": true,
	"rsync": true, "cmd": true, "powershell": true, "pwsh": true, "busybox": true, "script": true, "curl": true, "wget": true, "nc": true, "ncat": true,
	"netcat": true, "socat": true, "telnet": true, "git": true, "make": true, "tar": true, "vim": true, "vi": true, "nvim": true, "emacs": true, "nano": true,
	"less": true, "more": true, "man": true, "expect": true, "openssl": true, "gpg": true, "jq": true, "sqlite3": true, "lldb": true, "gdb": true, "zip": true,
	"unzip": true, "base64": true, "xxd": true, "tee": true, "dd": true, "rev": true, "tr": true, "cut": true, "gzip": true, "xz": true, "bzip2": true}

// family: lowercase base name, without version suffix or version extension.
func family(path string) string {
	b := strings.ToLower(filepath.Base(path))
	return strings.TrimRight(b, "0123456789.-_")
}

// Risky: does the command require a precise argument prefix?
func Risky(path string) bool {
	return risky[family(path)] || risky[strings.ToLower(filepath.Base(path))]
}

// Entry: an allowlist entry. Form: /absolute/path[@sha256=HEX][:argument prefix separated by spaces].
// A prefix whose last word is {SECRET} is EXACT: the command line is the prefix then a single argument, which is
// the single {NAME} marker. Without a final {SECRET}, free arguments may follow the prefix.
type Entry struct {
	Path   string
	Pin    string // hexadecimal SHA-256 of the binary, or ""
	Prefix []string
	Exact  bool
}

var evalFlags = map[string]bool{"-c": true, "-e": true, "-r": true, "-x": true, "-m": true, "-exec": true, "--exec": true, "-eval": true, "--eval": true,
	"-command": true, "--command": true, "-encodedcommand": true, "--to-command": true, "-i": true, "-ec": true, "-ce": true, "-lc": true, "-pe": true, "-ne": true}

// ParseEntry parses and validates an entry.
func ParseEntry(entry string) (Entry, error) {
	p, pre, _ := strings.Cut(entry, ":")
	var e Entry
	p, pin, hasPin := strings.Cut(p, "@sha256=")
	if hasPin {
		if len(pin) != 64 || strings.Trim(pin, "0123456789abcdef") != "" {
			return e, errors.New("exec-allow: @sha256= expects 64 lowercase hexadecimal characters")
		}
		e.Pin = pin
	}
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return e, errors.New("exec-allow: clean absolute path expected (/usr/bin/adb:shell input text {SECRET})")
	}
	if strings.ContainsAny(entry, "\x00\r\n") {
		return e, errors.New("exec-allow: control character forbidden")
	}
	e.Path = p
	e.Prefix = strings.Fields(pre)
	if n := len(e.Prefix); n > 0 && e.Prefix[n-1] == "{SECRET}" {
		e.Exact = true
	}
	for i, t := range e.Prefix {
		if strings.ContainsAny(t, "{}") && !(e.Exact && i == len(e.Prefix)-1) {
			return e, errors.New("exec-allow: braces forbidden in the prefix (except {SECRET} as the last word)")
		}
	}
	if Risky(p) {
		if len(e.Prefix) == 0 {
			return e, errors.New("exec-allow: " + filepath.Base(p) + " (interpreter, launcher or network tool) requires a precise argument prefix")
		}
		for _, t := range e.Prefix {
			l := strings.ToLower(t)
			if evalFlags[l] {
				return e, errors.New("exec-allow: code evaluation option forbidden in the prefix (" + t + ")")
			}
		}
	}
	return e, nil
}

// ParseAllow: simple form of ParseEntry (path and prefix).
func ParseAllow(entry string) (path string, prefix []string, err error) {
	e, err := ParseEntry(entry)
	return e.Path, e.Prefix, err
}

func bareMarker(a string) bool {
	return len(a) > 2 && a[0] == '{' && a[len(a)-1] == '}' && !strings.ContainsAny(a[1:len(a)-1], "{}")
}

// Match: the allowlist entry that matches the resolved command (cmdPath) and the TEMPLATE arguments
// (after the command, before substitution), or false. resolve normalizes an entry's path (links).
func Match(allow []string, cmdPath string, args []string, resolve func(string) string) (Entry, bool) {
	for _, raw := range allow {
		e, err := ParseEntry(raw)
		if err != nil {
			continue
		}
		if e.Path != cmdPath && (resolve == nil || resolve(e.Path) != cmdPath) {
			continue
		}
		pre := e.Prefix
		if e.Exact {
			pre = pre[:len(pre)-1]
			if len(args) != len(pre)+1 || !bareMarker(args[len(args)-1]) {
				continue
			}
		}
		if len(args) < len(pre) {
			continue
		}
		ok := true
		for i, t := range pre {
			if args[i] != t {
				ok = false
				break
			}
		}
		if ok {
			return e, true
		}
	}
	return Entry{}, false
}

// Allowed: see Match.
func Allowed(allow []string, cmdPath string, args []string, resolve func(string) string) bool {
	_, ok := Match(allow, cmdPath, args, resolve)
	return ok
}

// Substitute replaces {NAME} by the value in each argument (not in args[0]). Returns the arguments and, per
// secret, the number of replacements.
func Substitute(args []string, values map[string][]byte) ([]string, map[string]int) {
	count := map[string]int{}
	out := append([]string(nil), args...)
	names := make([]string, 0, len(values))
	for n := range values {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool { return len(names[i]) > len(names[j]) })
	for i := 1; i < len(out); i++ {
		for _, n := range names {
			ph := "{" + n + "}"
			if c := strings.Count(out[i], ph); c > 0 {
				out[i] = strings.ReplaceAll(out[i], ph, string(values[n]))
				count[n] += c
			}
		}
	}
	return out, count
}

// Placeholders: number of occurrences of {NAME} in args[1:] (templates).
func Placeholders(args []string, name string) int {
	n := 0
	for _, a := range args[1:] {
		n += strings.Count(a, "{"+name+"}")
	}
	return n
}

// pctAll: percent-encoding of every byte outside [A-Za-z0-9-._~] (RFC 3986), hexadecimal in uppercase or lowercase.
func pctAll(v string, upper bool) string {
	hexd := "0123456789abcdef"
	if upper {
		hexd = "0123456789ABCDEF"
	}
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hexd[c>>4])
			b.WriteByte(hexd[c&15])
		}
	}
	return b.String()
}

func shellSingle(v string) string { return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'" }

func shellBackslash(v string) string {
	var b strings.Builder
	for _, r := range v {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.' || r == '/' || r == ',' || r == ':' || r == '@' || r == '%' || r == '+' || r == '=') {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// b64Cores: stable base64 substrings of the value whatever its position (0, 1 or 2 bytes of offset mod 3),
// to find a value encoded INSIDE a concatenation (e.g. "Authorization: Basic base64(user:value)").
func b64Cores(value []byte) []string {
	var out []string
	for k := 0; k < 3; k++ {
		in := append(make([]byte, k), value...)
		for _, enc := range []*base64.Encoding{base64.StdEncoding.WithPadding(base64.NoPadding), base64.URLEncoding.WithPadding(base64.NoPadding)} {
			e := enc.EncodeToString(in)
			drop := [3]int{0, 2, 3}[k]
			if len(e) <= drop+2 {
				continue
			}
			core := e[drop : len(e)-2]
			if len(core) >= 6 {
				out = append(out, core)
			}
		}
	}
	return out
}

func jsonASCII(v string) string {
	var b strings.Builder
	for _, r := range v {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '/':
			b.WriteString(`\/`)
		case r < 0x20:
			fmt.Fprintf(&b, `\u%04x`, r)
		case r < 0x7f:
			b.WriteRune(r)
		case r > 0xffff:
			r -= 0x10000
			fmt.Fprintf(&b, `\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&0x3ff))
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	return b.String()
}

func ansiC(v string) string { // $'…' de bash / printf %q
	return "$'" + strings.NewReplacer(`\`, `\\`, "'", `\'`, "\n", `\n`, "\t", `\t`).Replace(v) + "'"
}

// Variants: the value and its common forms (url, percent, base64 and concatenation kernels, base32, hex in two
// cases, shell, $'…', JSON with or without ASCII escaping, HTML, adb's "%s"), without duplicates, empty ones excluded.
func Variants(value []byte) [][]byte {
	v := string(value)
	forms := []string{v, url.QueryEscape(v), url.PathEscape(v), strings.ReplaceAll(v, " ", "%s"), strings.ReplaceAll(v, " ", "+"),
		shellSingle(v), shellBackslash(v), ansiC(v), `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", `\$`, "`", "\\`").Replace(v) + `"`,
		html.EscapeString(v), pctAll(v, true), pctAll(v, false), hex.EncodeToString(value), strings.ToUpper(hex.EncodeToString(value)),
		base32.StdEncoding.EncodeToString(value), base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(value),
		jsonASCII(v), `"` + jsonASCII(v) + `"`}
	if j, err := json.Marshal(v); err == nil {
		forms = append(forms, string(j), strings.Trim(string(j), `"`))
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		forms = append(forms, enc.EncodeToString(value))
	}
	forms = append(forms, b64Cores(value)...)
	seen := map[string]bool{}
	var out [][]byte
	for _, f := range forms {
		if f != "" && !seen[f] {
			seen[f] = true
			out = append(out, []byte(f))
		}
	}
	return out
}

// MinValueLen: below this, pattern filtering is not reliable (masking oracle): exec refuses.
const MinValueLen = 8

// Redact replaces all forms of all values by Mask (longest first). Fail-closed: if a
// form only appears once line endings are removed (base64 in lines of 64 or 76, PEM), the whole output is masked.
func Redact(data []byte, values [][]byte) []byte {
	var pats [][]byte
	for _, v := range values {
		pats = append(pats, Variants(v)...)
	}
	sort.Slice(pats, func(i, j int) bool { return len(pats[i]) > len(pats[j]) })
	for _, p := range pats {
		data = bytes.ReplaceAll(data, p, []byte(Mask))
	}
	if bytes.ContainsAny(data, "\r\n") {
		flat := strings.NewReplacer("\r", "", "\n", "", " ", "").Replace(string(data))
		for _, p := range pats {
			if len(p) >= 6 && strings.Contains(flat, string(p)) {
				return []byte(Mask + " (output masked: value encoded over several lines)\n")
			}
		}
	}
	return data
}
