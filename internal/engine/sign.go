package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"github.com/agentproto/consigne/internal/model"
	"github.com/agentproto/consigne/internal/sign"
	"net"
	"net/http"
	"strconv"
	"strings"
)

// HostHeader : valeur de l'en-tête Host envoyée à l'amont (port par défaut omis).
func HostHeader(scheme, auth string) string {
	h, p, _ := net.SplitHostPort(auth)
	if (scheme == "https" && p == "443") || (scheme == "http" && p == "80") {
		if strings.Contains(h, ":") {
			return "[" + h + "]"
		}
		return h
	}
	return auth
}

// signHeaderMatch : cet en-tête porte un faux élément à un emplacement attendu pour la signature du secret.
func signHeaderMatch(s *model.Secret, name, val string) bool {
	switch s.Sign {
	case model.SignAWS:
		switch {
		case strings.EqualFold(name, "Authorization"):
			a, ok := sign.ParseAWSAuth(val)
			return ok && a.AccessKeyID == s.Parts[0].Fake
		case strings.EqualFold(name, "X-Amz-Security-Token"):
			return len(s.Parts) > 2 && val == s.Parts[2].Fake
		}
	case model.SignOVH:
		switch {
		case strings.EqualFold(name, "X-Ovh-Application"):
			return val == s.Parts[0].Fake
		case strings.EqualFold(name, "X-Ovh-Consumer"):
			return len(s.Parts) > 2 && val == s.Parts[2].Fake
		}
	}
	return false
}

// resign recalcule la signature avec les vraies clés (secmem) ; les identifiants réels passent par marqueurs (posés sur le fil).
func (e *Engine) resign(s *model.Secret, r *Req, h http.Header) ([]Injection, *Decision) {
	outScheme := r.Scheme
	if e.PlainUpstream {
		outScheme = "http"
	}
	val := s.Value.Bytes()
	switch s.Sign {
	case model.SignAWS:
		return resignAWS(s, r, h, val, outScheme)
	case model.SignOVH:
		return e.resignOVH(s, r, h, val, outScheme)
	}
	return nil, deny(500, "type de signature inconnu ("+s.Name+")")
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func resignAWS(s *model.Secret, r *Req, h http.Header, val []byte, outScheme string) ([]Injection, *Decision) {
	if len(h.Values("Authorization")) != 1 || len(h.Values("X-Amz-Date")) != 1 {
		return nil, deny(403, "SigV4 : Authorization et X-Amz-Date requis, une fois ("+s.Name+")")
	}
	a, ok := sign.ParseAWSAuth(h.Get("Authorization"))
	if !ok || a.AccessKeyID != s.Parts[0].Fake {
		return nil, deny(403, "SigV4 : en-tête Authorization illisible ("+s.Name+")")
	}
	payload := "UNSIGNED-PAYLOAD"
	switch xh := h.Get("X-Amz-Content-Sha256"); {
	case xh == "UNSIGNED-PAYLOAD":
	case xh == "" || isHex64(xh):
		sum := sha256.Sum256(r.Body)
		payload = hex.EncodeToString(sum[:])
		if xh != "" {
			h.Set("X-Amz-Content-Sha256", payload)
		}
	default:
		return nil, deny(403, "SigV4 : corps en flux (aws-chunked) non pris en charge ("+s.Name+")")
	}
	var token []byte
	if len(s.Parts) > 2 {
		token = model.PartBytes(val, 2)
		if len(token) == 0 {
			token = nil
		}
	}
	path, query, _ := strings.Cut(r.Target, "?")
	var inj []Injection
	phAK := newPlaceholder()
	inj = append(inj, Injection{Placeholder: phAK, Secret: s, Scheme: "part", Part: 0})
	if token != nil {
		phT := newPlaceholder()
		h.Set("X-Amz-Security-Token", phT)
		inj = append(inj, Injection{Placeholder: phT, Secret: s, Scheme: "part", Part: 2})
	}
	sig, signed, err := sign.AWSSign(sign.AWSIn{Method: r.Method, Path: path, RawQuery: query, Host: HostHeader(outScheme, r.Authority), Header: h,
		ContentLength: len(r.Body), AmzDate: h.Get("X-Amz-Date"), Auth: a, PayloadHash: payload, Secret: model.PartBytes(val, 1), Token: token})
	if err != nil {
		return nil, deny(403, "SigV4 : "+err.Error()+" ("+s.Name+")")
	}
	h.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+phAK+"/"+a.Date+"/"+a.Region+"/"+a.Service+"/aws4_request, SignedHeaders="+signed+", Signature="+sig)
	return inj, nil
}

func (e *Engine) resignOVH(s *model.Secret, r *Req, h http.Header, val []byte, outScheme string) ([]Injection, *Decision) {
	if len(h.Values("X-Ovh-Application")) != 1 || h.Get("X-Ovh-Application") != s.Parts[0].Fake {
		return nil, deny(403, "OVH : X-Ovh-Application (faux) requis ("+s.Name+")")
	}
	if len(h.Values("X-Ovh-Consumer")) != 1 || h.Get("X-Ovh-Consumer") != s.Parts[2].Fake {
		return nil, deny(403, "OVH : X-Ovh-Consumer (faux) requis ("+s.Name+")")
	}
	ts := h.Get("X-Ovh-Timestamp")
	if ts == "" {
		ts = strconv.FormatInt(timeNow().Unix(), 10)
	} else if _, err := strconv.ParseUint(ts, 10, 40); err != nil {
		return nil, deny(403, "OVH : X-Ovh-Timestamp invalide ("+s.Name+")")
	}
	phA, phC := newPlaceholder(), newPlaceholder()
	h.Set("X-Ovh-Application", phA)
	h.Set("X-Ovh-Consumer", phC)
	h.Set("X-Ovh-Timestamp", ts)
	h.Set("X-Ovh-Signature", sign.OVH(model.PartBytes(val, 1), model.PartBytes(val, 2), r.Method, outScheme+"://"+HostHeader(outScheme, r.Authority)+r.Target, r.Body, ts))
	return []Injection{{Placeholder: phA, Secret: s, Scheme: "part", Part: 0}, {Placeholder: phC, Secret: s, Scheme: "part", Part: 2}}, nil
}
