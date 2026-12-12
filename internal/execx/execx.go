// Package execx : garde-fous de « consigne exec » (liste blanche de commandes, substitution de {NOM} dans les arguments,
// filtrage de la sortie). Rien ici ne lance de processus : c'est la logique pure, testable.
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

// Mask : remplacement des valeurs trouvées dans la sortie.
const Mask = "***"

// risky : commandes qui, sans préfixe d'arguments précis, permettraient d'envoyer ou de transformer la valeur à volonté
// (interpréteurs, lanceurs, clients réseau, éditeurs, outils capables d'exécuter une commande). Comparé au nom de base AVANT
// et APRÈS résolution des liens, sans suffixe de version (python3.14 -> python, node22 -> node).
var risky = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "fish": true, "ksh": true, "csh": true, "tcsh": true, "ash": true,
	"env": true, "xargs": true, "sudo": true, "doas": true, "su": true, "nohup": true, "time": true, "nice": true, "timeout": true, "watch": true, "stdbuf": true,
	"python": true, "pypy": true, "perl": true, "ruby": true, "node": true, "nodejs": true, "deno": true, "bun": true, "php": true, "lua": true, "luajit": true,
	"tclsh": true, "wish": true, "rscript": true, "r": true, "java": true, "jshell": true, "swift": true, "go": true, "cargo": true, "npm": true, "npx": true,
	"pip": true, "osascript": true, "open": true, "awk": true, "gawk": true, "mawk": true, "sed": true, "find": true, "ssh": true, "scp": true, "sftp": true,
	"rsync": true, "cmd": true, "powershell": true, "pwsh": true, "busybox": true, "script": true, "curl": true, "wget": true, "nc": true, "ncat": true,
	"netcat": true, "socat": true, "telnet": true, "git": true, "make": true, "tar": true, "vim": true, "vi": true, "nvim": true, "emacs": true, "nano": true,
	"less": true, "more": true, "man": true, "expect": true, "openssl": true, "gpg": true, "jq": true, "sqlite3": true, "lldb": true, "gdb": true, "zip": true,
	"unzip": true, "base64": true, "xxd": true, "tee": true, "dd": true, "rev": true, "tr": true, "cut": true, "gzip": true, "xz": true, "bzip2": true}

// family : nom de base en minuscules, sans suffixe de version ni extension de version.
func family(path string) string {
	b := strings.ToLower(filepath.Base(path))
	return strings.TrimRight(b, "0123456789.-_")
}

// Risky : la commande exige-t-elle un préfixe d'arguments précis ?
func Risky(path string) bool {
	return risky[family(path)] || risky[strings.ToLower(filepath.Base(path))]
}

// Entry : une entrée de la liste blanche. Forme : /chemin/absolu[@sha256=HEX][:préfixe d'arguments séparés par des espaces].
// Un préfixe dont le dernier mot est {SECRET} est EXACT : la ligne de commande est le préfixe puis un seul argument, qui est
// le seul marqueur {NOM}. Sans {SECRET} final, des arguments libres peuvent suivre le préfixe.
type Entry struct {
	Path   string
	Pin    string // SHA-256 hexadécimal du binaire, ou ""
	Prefix []string
	Exact  bool
}

var evalFlags = map[string]bool{"-c": true, "-e": true, "-r": true, "-x": true, "-m": true, "-exec": true, "--exec": true, "-eval": true, "--eval": true,
	"-command": true, "--command": true, "-encodedcommand": true, "--to-command": true, "-i": true, "-ec": true, "-ce": true, "-lc": true, "-pe": true, "-ne": true}

// ParseEntry analyse et valide une entrée.
func ParseEntry(entry string) (Entry, error) {
	p, pre, _ := strings.Cut(entry, ":")
	var e Entry
	p, pin, hasPin := strings.Cut(p, "@sha256=")
	if hasPin {
		if len(pin) != 64 || strings.Trim(pin, "0123456789abcdef") != "" {
			return e, errors.New("exec-allow : @sha256= attend 64 caractères hexadécimaux minuscules")
		}
		e.Pin = pin
	}
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return e, errors.New("exec-allow : chemin absolu et nettoyé attendu (/usr/bin/adb:shell input text {SECRET})")
	}
	if strings.ContainsAny(entry, "\x00\r\n") {
		return e, errors.New("exec-allow : caractère de contrôle interdit")
	}
	e.Path = p
	e.Prefix = strings.Fields(pre)
	if n := len(e.Prefix); n > 0 && e.Prefix[n-1] == "{SECRET}" {
		e.Exact = true
	}
	for i, t := range e.Prefix {
		if strings.ContainsAny(t, "{}") && !(e.Exact && i == len(e.Prefix)-1) {
			return e, errors.New("exec-allow : accolades interdites dans le préfixe (sauf {SECRET} en dernier mot)")
		}
	}
	if Risky(p) {
		if len(e.Prefix) == 0 {
			return e, errors.New("exec-allow : " + filepath.Base(p) + " (interpréteur, lanceur ou outil réseau) exige un préfixe d'arguments précis")
		}
		for _, t := range e.Prefix {
			l := strings.ToLower(t)
			if evalFlags[l] {
				return e, errors.New("exec-allow : option d'évaluation de code interdite dans le préfixe (" + t + ")")
			}
		}
	}
	return e, nil
}

// ParseAllow : forme simple de ParseEntry (chemin et préfixe).
func ParseAllow(entry string) (path string, prefix []string, err error) {
	e, err := ParseEntry(entry)
	return e.Path, e.Prefix, err
}

func bareMarker(a string) bool {
	return len(a) > 2 && a[0] == '{' && a[len(a)-1] == '}' && !strings.ContainsAny(a[1:len(a)-1], "{}")
}

// Match : l'entrée de la liste blanche qui correspond à la commande résolue (cmdPath) et aux arguments MODÈLES
// (après la commande, avant substitution), ou false. resolve normalise le chemin d'une entrée (liens).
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

// Allowed : voir Match.
func Allowed(allow []string, cmdPath string, args []string, resolve func(string) string) bool {
	_, ok := Match(allow, cmdPath, args, resolve)
	return ok
}

// Substitute remplace {NOM} par la valeur dans chaque argument (pas dans args[0]). Renvoie les arguments et, par
// secret, le nombre de remplacements.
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

// Placeholders : nombre d'occurrences de {NOM} dans args[1:] (modèles).
func Placeholders(args []string, name string) int {
	n := 0
	for _, a := range args[1:] {
		n += strings.Count(a, "{"+name+"}")
	}
	return n
}

// pctAll : encodage pour cent de tout octet hors [A-Za-z0-9-._~] (RFC 3986), hexadécimal en majuscules ou minuscules.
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

// b64Cores : sous-chaînes base64 stables de la valeur quelle que soit sa position (0, 1 ou 2 octets de décalage mod 3),
// pour retrouver une valeur encodée DANS une concaténation (ex. « Authorization: Basic base64(utilisateur:valeur) »).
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

// Variants : la valeur et ses formes courantes (url, pour cent, base64 et noyaux de concaténation, base32, hex en deux
// casses, shell, $'…', JSON avec ou sans échappement ASCII, HTML, « %s » d'adb), sans doublon, vides exclues.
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

// MinValueLen : en dessous, le filtrage par motifs n'est pas fiable (oracle de masquage) : exec refuse.
const MinValueLen = 8

// Redact remplace toutes les formes de toutes les valeurs par Mask (les plus longues d'abord). Fail-closed : si une
// forme n'apparaît qu'une fois les fins de ligne retirées (base64 en lignes de 64 ou 76, PEM), toute la sortie est masquée.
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
				return []byte(Mask + " (sortie masquée : valeur encodée sur plusieurs lignes)\n")
			}
		}
	}
	return data
}
