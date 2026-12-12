// Package execx : garde-fous de « consigne exec » (liste blanche de commandes, substitution de {NOM} dans les arguments,
// filtrage de la sortie). Rien ici ne lance de processus : c'est la logique pure, testable.
package execx

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
)

// Mask : remplacement des valeurs trouvées dans la sortie.
const Mask = "***"

// interpreters : sans préfixe d'arguments, ces commandes permettraient d'exécuter n'importe quoi avec la valeur.
var interpreters = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "fish": true, "ksh": true, "csh": true, "tcsh": true,
	"env": true, "xargs": true, "sudo": true, "doas": true, "su": true, "nohup": true, "time": true, "nice": true, "timeout": true, "watch": true,
	"python": true, "python3": true, "perl": true, "ruby": true, "node": true, "deno": true, "bun": true, "php": true, "lua": true, "osascript": true,
	"awk": true, "gawk": true, "sed": true, "find": true, "ssh": true, "cmd": true, "powershell": true, "pwsh": true, "busybox": true, "script": true}

// ParseAllow analyse « /chemin/absolu[:préfixe d'arguments] » (arguments séparés par des espaces).
func ParseAllow(entry string) (path string, prefix []string, err error) {
	p, pre, _ := strings.Cut(entry, ":")
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return "", nil, errors.New("exec-allow : chemin absolu et nettoyé attendu (/usr/bin/adb:shell input text)")
	}
	if strings.ContainsAny(entry, "\x00\r\n") || strings.ContainsAny(pre, "{}") {
		return "", nil, errors.New("exec-allow : caractère interdit (contrôle ou accolades dans le préfixe)")
	}
	prefix = strings.Fields(pre)
	if len(prefix) == 0 && interpreters[filepath.Base(p)] {
		return "", nil, errors.New("exec-allow : un interpréteur ou lanceur (" + filepath.Base(p) + ") exige un préfixe d'arguments précis")
	}
	return p, prefix, nil
}

// Allowed : la commande résolue (chemin absolu, liens résolus par l'appelant) et les arguments (modèles, avant
// substitution) correspondent-ils à une entrée de la liste blanche ? resolve normalise le chemin d'une entrée.
func Allowed(allow []string, cmdPath string, args []string, resolve func(string) string) bool {
	for _, e := range allow {
		p, pre, err := ParseAllow(e)
		if err != nil {
			continue
		}
		if p != cmdPath && (resolve == nil || resolve(p) != cmdPath) {
			continue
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
			return true
		}
	}
	return false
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

// Variants : la valeur et ses formes courantes (url, base64, hex, shell, JSON, « %s » d'adb), sans doublon, vides exclues.
func Variants(value []byte) [][]byte {
	v := string(value)
	forms := []string{v, url.QueryEscape(v), url.PathEscape(v), strings.ReplaceAll(v, " ", "%s"), strings.ReplaceAll(v, " ", "+"),
		shellSingle(v), shellBackslash(v), `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", `\$`, "`", "\\`").Replace(v) + `"`,
		pctAll(v, true), pctAll(v, false), hex.EncodeToString(value)}
	if j, err := json.Marshal(v); err == nil {
		forms = append(forms, string(j), strings.Trim(string(j), `"`))
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		forms = append(forms, enc.EncodeToString(value))
	}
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

// Redact remplace toutes les formes de toutes les valeurs par Mask (les plus longues d'abord).
func Redact(data []byte, values [][]byte) []byte {
	var pats [][]byte
	for _, v := range values {
		pats = append(pats, Variants(v)...)
	}
	sort.Slice(pats, func(i, j int) bool { return len(pats[i]) > len(pats[j]) })
	for _, p := range pats {
		data = bytes.ReplaceAll(data, p, []byte(Mask))
	}
	return data
}
