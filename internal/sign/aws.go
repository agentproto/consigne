package sign

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"github.com/agentproto/consigne/internal/secmem"
	"net/http"
	"sort"
	"strings"
)

// AWSAuth : champs de l'en-tête Authorization « AWS4-HMAC-SHA256 Credential=AKID/date/region/service/aws4_request, SignedHeaders=…, Signature=… ».
type AWSAuth struct {
	AccessKeyID, Date, Region, Service string
	SignedHeaders                      []string // minuscules
}

// ParseAWSAuth lit l'en-tête Authorization d'une requête signée en SigV4.
func ParseAWSAuth(v string) (AWSAuth, bool) {
	var a AWSAuth
	rest, ok := strings.CutPrefix(v, "AWS4-HMAC-SHA256 ")
	if !ok {
		return a, false
	}
	var cred, signed string
	for _, f := range strings.Split(rest, ",") {
		f = strings.TrimSpace(f)
		switch {
		case strings.HasPrefix(f, "Credential="):
			cred = strings.TrimPrefix(f, "Credential=")
		case strings.HasPrefix(f, "SignedHeaders="):
			signed = strings.TrimPrefix(f, "SignedHeaders=")
		}
	}
	p := strings.Split(cred, "/")
	if len(p) != 5 || p[4] != "aws4_request" || p[0] == "" || len(p[1]) != 8 || p[2] == "" || p[3] == "" || signed == "" {
		return a, false
	}
	a.AccessKeyID, a.Date, a.Region, a.Service = p[0], p[1], p[2], p[3]
	for _, h := range strings.Split(signed, ";") {
		if h == "" {
			return a, false
		}
		a.SignedHeaders = append(a.SignedHeaders, strings.ToLower(h))
	}
	return a, true
}

// AWSIn : la requête telle qu'elle partira sur le fil.
type AWSIn struct {
	Method, Path, RawQuery string      // chemin déjà encodé tel que sur le fil ; requête brute (sans « ? »)
	Host                   string      // valeur exacte de l'en-tête Host envoyé
	Header                 http.Header // en-têtes envoyés (sans Host)
	ContentLength          int         // longueur du corps (pour un éventuel content-length signé)
	AmzDate                string      // 20150830T123600Z
	Auth                   AWSAuth     // portée et en-têtes signés choisis par le client
	PayloadHash            string      // hex SHA-256 du corps, ou UNSIGNED-PAYLOAD
	Secret                 []byte      // clé secrète d'accès réelle (tampon secmem)
	Token                  []byte      // jeton de session réel (secmem) ou nil : valeur de x-amz-security-token
}

// AWSSign calcule la signature SigV4 (hex) et la liste des en-têtes signés (x-amz-security-token ajouté si Token est fourni).
func AWSSign(in AWSIn) (signature, signedHeaders string, err error) {
	if len(in.AmzDate) != 16 || in.AmzDate[8] != 'T' || in.AmzDate[:8] != in.Auth.Date {
		return "", "", errors.New("X-Amz-Date incohérent avec la portée")
	}
	names := append([]string(nil), in.Auth.SignedHeaders...)
	if in.Token != nil && !hasStr(names, "x-amz-security-token") {
		names = append(names, "x-amz-security-token")
	}
	sort.Strings(names)
	if !hasStr(names, "host") {
		return "", "", errors.New("host doit être signé")
	}
	size := 1024 + len(in.Path)*3 + len(in.RawQuery)*3 + len(in.Token)
	for _, n := range names {
		for _, v := range in.Header.Values(n) {
			size += len(n) + len(v) + 4
		}
	}
	cr := secmem.New(size + len(in.Host))
	defer cr.Wipe()
	b := cr.Bytes()[:0]
	b = append(b, in.Method...)
	b = append(b, '\n')
	b = append(b, canonicalURI(in.Path, in.Auth.Service)...)
	b = append(b, '\n')
	b = append(b, canonicalQuery(in.RawQuery)...)
	b = append(b, '\n')
	for _, n := range names {
		b = append(b, n...)
		b = append(b, ':')
		switch n {
		case "host":
			b = append(b, trimSpaces(in.Host)...)
		case "x-amz-security-token":
			if in.Token != nil {
				b = append(b, in.Token...)
			} else {
				b = append(b, joinValues(in.Header.Values(n))...)
			}
		case "content-length":
			if v := in.Header.Values(n); len(v) > 0 {
				b = append(b, joinValues(v)...)
			} else {
				b = append(b, itoa(in.ContentLength)...)
			}
		default:
			b = append(b, joinValues(in.Header.Values(n))...)
		}
		b = append(b, '\n')
	}
	signedHeaders = strings.Join(names, ";")
	b = append(b, '\n')
	b = append(b, signedHeaders...)
	b = append(b, '\n')
	b = append(b, in.PayloadHash...)
	if len(b) == 0 || &b[0] != &cr.Bytes()[0] { // dépassement : append a copié hors secmem
		return "", "", errors.New("requête canonique trop grande")
	}
	crHash := sha256.Sum256(b)
	scope := in.Auth.Date + "/" + in.Auth.Region + "/" + in.Auth.Service + "/aws4_request"
	sts := "AWS4-HMAC-SHA256\n" + in.AmzDate + "\n" + scope + "\n" + hex.EncodeToString(crHash[:])
	k0 := secmem.New(4 + len(in.Secret))
	defer k0.Wipe()
	copy(k0.Bytes(), "AWS4")
	copy(k0.Bytes()[4:], in.Secret)
	kd := hmacSHA256(k0.Bytes(), []byte(in.Auth.Date))
	defer kd.Wipe()
	kr := hmacSHA256(kd.Bytes(), []byte(in.Auth.Region))
	defer kr.Wipe()
	ks := hmacSHA256(kr.Bytes(), []byte(in.Auth.Service))
	defer ks.Wipe()
	kk := hmacSHA256(ks.Bytes(), []byte("aws4_request"))
	defer kk.Wipe()
	sig := hmacSHA256(kk.Bytes(), []byte(sts))
	defer sig.Wipe()
	return hex.EncodeToString(sig.Bytes()), signedHeaders, nil
}

func hasStr(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var d []byte
	for ; n > 0; n /= 10 {
		d = append([]byte{byte('0' + n%10)}, d...)
	}
	return string(d)
}

// trimSpaces : supprime les espaces de bord et réduit les suites d'espaces à un seul.
func trimSpaces(s string) string { return strings.Join(strings.Fields(s), " ") }

func joinValues(v []string) string {
	out := make([]string, len(v))
	for i, x := range v {
		out[i] = trimSpaces(x)
	}
	return strings.Join(out, ",")
}

const unreserved = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~"

func uriEncode(s string, keepSlash bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if strings.IndexByte(unreserved, c) >= 0 || (keepSlash && c == '/') {
			b.WriteByte(c)
		} else {
			b.WriteString("%" + strings.ToUpper(hex.EncodeToString([]byte{c})))
		}
	}
	return b.String()
}

func pctDecode(s string) string {
	var b []byte
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if v, err := hex.DecodeString(s[i+1 : i+3]); err == nil {
				b = append(b, v[0])
				i += 2
				continue
			}
		}
		b = append(b, s[i])
	}
	return string(b)
}

// canonicalURI : S3 signe le chemin tel qu'envoyé ; les autres services le normalisent puis l'encodent une seconde fois.
func canonicalURI(path, service string) string {
	if path == "" {
		path = "/"
	}
	if service == "s3" {
		return path
	}
	var out []string
	for _, s := range strings.Split(path, "/") {
		switch s {
		case "", ".":
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		default:
			out = append(out, s)
		}
	}
	res := "/" + strings.Join(out, "/")
	if res != "/" && (strings.HasSuffix(path, "/") || strings.HasSuffix(path, "/.") || strings.HasSuffix(path, "/..")) {
		res += "/"
	}
	return uriEncode(res, true)
}

func canonicalQuery(raw string) string {
	if raw == "" {
		return ""
	}
	type kv struct{ k, v string }
	var l []kv
	for _, p := range strings.Split(raw, "&") {
		if p == "" {
			continue
		}
		k, v, _ := strings.Cut(p, "=")
		l = append(l, kv{uriEncode(pctDecode(k), false), uriEncode(pctDecode(v), false)})
	}
	sort.Slice(l, func(i, j int) bool {
		if l[i].k != l[j].k {
			return l[i].k < l[j].k
		}
		return l[i].v < l[j].v
	})
	out := make([]string, len(l))
	for i, x := range l {
		out[i] = x.k + "=" + x.v
	}
	return strings.Join(out, "&")
}
