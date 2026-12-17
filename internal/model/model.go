// Package model : types partagés (règles, métadonnées de secrets).
package model

import "github.com/agentproto/consigne/internal/secmem"

// Location : emplacement déclaré où le faux jeton peut apparaître (et où la vraie valeur est posée).
type Location struct {
	Type   string `json:"type"`           // "header"
	Name   string `json:"name"`           // ex. "authorization", "x-api-key"
	Scheme string `json:"scheme"`         // "bearer" | "basic" | "raw"
	User   string `json:"user,omitempty"` // pour basic : identifiant imposé (sinon libre, sans ':')
}

// Rule : droits d'un secret.
type Rule struct {
	AllowedOrigins []string   `json:"allowed_origins"`
	Methods        []string   `json:"methods,omitempty"`       // vide = toutes (l'outil CLI met GET/HEAD/OPTIONS par défaut)
	PathPrefixes   []string   `json:"path_prefixes,omitempty"` // vide = tous
	Locations      []Location `json:"locations"`
	MaxOccurrences int        `json:"max_occurrences"`
	AllowPrivate   bool       `json:"allow_private,omitempty"` // autorise une destination en adresse privée/locale
	AllowShort     bool       `json:"allow_short,omitempty"`   // autorise une valeur de moins de 8 octets (explicite, journalisé)
	// ExecAllow : liste blanche de « consigne exec » : « /chemin/absolu[:préfixe d'arguments séparés par des espaces] ».
	// Vide = exec refusé pour ce secret.
	ExecAllow []string `json:"exec_allow,omitempty"`
	// FillAllowHosts : hôtes (hôte, hôte:port ou *.domaine) des pages où « consigne fill » peut écrire ce secret.
	// Vide = fill refusé.
	FillAllowHosts []string `json:"fill_allow_hosts,omitempty"`
	// FillFieldTypes : types de champ <input> permis (défaut : password).
	FillFieldTypes []string `json:"fill_field_types,omitempty"`
	// FillCDP : points DevTools fixés par l'humain (http://127.0.0.1:PORT) ; vide = l'appelant choisit, après
	// authentification du processus à l'écoute (navigateur connu) sauf FillCDPAny.
	FillCDP []string `json:"fill_cdp,omitempty"`
	// FillCDPAny : accepte n'importe quel point CDP en boucle locale sans identifier le processus (explicite, journalisé).
	FillCDPAny bool `json:"fill_cdp_any,omitempty"`
	// ExecArgv : autorise la substitution {NOM} dans les arguments (visible dans ps) ; sinon exec n'accepte que --stdin-secret.
	ExecArgv bool `json:"exec_argv,omitempty"`
}

// Part : un élément d'un secret composé (ex. identifiant + clé secrète AWS). La valeur stockée est « partie1:partie2[:partie3] ».
type Part struct {
	Name   string `json:"name"`
	Fake   string `json:"fake"`
	EnvVar string `json:"env_var,omitempty"`
}

// Sign : types de re-signature cryptographique. Le faux jeton ne sert qu'à désigner le secret ; la vraie signature est recalculée.
const (
	SignAWS = "aws-sigv4" // AWS Signature V4 (HMAC-SHA256), en-tête Authorization
	SignOVH = "ovh"       // OVH « $1$ » (SHA-1) : X-Ovh-Application/Consumer/Timestamp/Signature
)

// SecretMeta : tout ce qui n'est pas la valeur.
type SecretMeta struct {
	ID       string `json:"id,omitempty"` // identifiant interne stable (survit au renommage) ; sert à la portée des sessions
	Name     string `json:"name"`
	Fake     string `json:"fake"` // secret simple : le faux jeton ; secret composé : celui de la première partie
	EnvVar   string `json:"env_var,omitempty"`
	Rule     Rule   `json:"rule"`
	Profile  string `json:"profile,omitempty"`  // profil fournisseur utilisé à la création (information)
	Sign     string `json:"sign,omitempty"`     // "" (injection) | SignAWS | SignOVH
	Parts    []Part `json:"parts,omitempty"`    // secret composé
	Note     string `json:"note,omitempty"`     // texte non secret, choisi par l'humain
	Created  string `json:"created,omitempty"`  // date de création (RFC3339)
	Replaced string `json:"replaced,omitempty"` // date du dernier remplacement de la valeur (RFC3339)
}

// PartBytes retourne la partie i de la valeur composée, SANS copie (tranche de la valeur d'origine).
func PartBytes(val []byte, i int) []byte {
	start := 0
	for ; i > 0; i-- {
		j := bytesIndexByte(val[start:], ':')
		if j < 0 {
			return nil
		}
		start += j + 1
	}
	end := bytesIndexByte(val[start:], ':')
	if end < 0 {
		return val[start:]
	}
	return val[start : start+end]
}

func bytesIndexByte(b []byte, c byte) int {
	for i, x := range b {
		if x == c {
			return i
		}
	}
	return -1
}

// Secret : métadonnées + valeur en mémoire protégée.
type Secret struct {
	SecretMeta
	Value    *secmem.Buf   // valeur réelle
	Patterns []*secmem.Buf // formes à masquer dans les réponses (brute, base64, base64url, hex)
}

func (s *Secret) Wipe() {
	s.Value.Wipe()
	for _, p := range s.Patterns {
		p.Wipe()
	}
	s.Value, s.Patterns = nil, nil
}
