// Package profiles : catalogue déclaratif de fournisseurs (origines, méthodes, chemins, emplacement du jeton ou
// re-signature) pour que « add NOM --profile anthropic » suffise. Rien ici n'est secret.
package profiles

import (
	"github.com/agentproto/consigne/internal/model"
	"sort"
)

// Sources d'un profil.
const (
	SourceBuiltin = "builtin"
	SourceUser    = "user"
)

// PartDef décrit une partie d'un secret composé (profils à signature).
type PartDef struct {
	Name       string `json:"name"`
	Env        string `json:"env"`
	Optional   bool   `json:"optional,omitempty"`
	FakePrefix string `json:"fake_prefix,omitempty"`
	Desc       string `json:"desc"`
}

// Profile : un fournisseur.
type Profile struct {
	Name         string           `json:"name"`
	Title        string           `json:"title"`
	Origins      []string         `json:"origins"`
	Methods      []string         `json:"methods"`                 // par défaut ; --allow-write lève la limite
	PathPrefixes []string         `json:"path_prefixes,omitempty"` // vide = tous
	Locations    []model.Location `json:"locations,omitempty"`     // injection (profils sans signature)
	Env          string           `json:"env,omitempty"`           // variable d'environnement du faux jeton (profils simples)
	FakePrefixes []string         `json:"fake_prefixes,omitempty"` // préfixes de clés à conserver dans le faux jeton
	Sign         string           `json:"sign,omitempty"`          // model.SignAWS | model.SignOVH
	Parts        []PartDef        `json:"parts,omitempty"`
	Note         string           `json:"note"`
	Source       string           `json:"source,omitempty"` // builtin | user (renseigné par All/Get, jamais stocké)
}

var ro = []string{"GET", "HEAD"}

var catalog = []Profile{
	{Name: "anthropic", Title: "Anthropic API", Origins: []string{"https://api.anthropic.com"}, Methods: []string{"GET", "HEAD", "POST"}, PathPrefixes: []string{"/v1/"},
		Locations: []model.Location{{Type: "header", Name: "x-api-key", Scheme: "raw"}}, Env: "ANTHROPIC_API_KEY", FakePrefixes: []string{"sk-ant-api03-", "sk-ant-"},
		Note: "inférence : POST /v1/… autorisé (sinon rien ne marche) ; PUT/PATCH/DELETE refusés sans --allow-write ; --read-only = GET/HEAD seuls"},
	{Name: "openai", Title: "OpenAI API", Origins: []string{"https://api.openai.com"}, Methods: []string{"GET", "HEAD", "POST"}, PathPrefixes: []string{"/v1/"},
		Locations: []model.Location{{Type: "header", Name: "authorization", Scheme: "bearer"}}, Env: "OPENAI_API_KEY", FakePrefixes: []string{"sk-proj-", "sk-svcacct-", "sk-"},
		Note: "inférence : POST /v1/… autorisé ; PUT/PATCH/DELETE refusés sans --allow-write ; --read-only = GET/HEAD seuls"},
	{Name: "github", Title: "GitHub REST API", Origins: []string{"https://api.github.com"}, Methods: ro,
		Locations: []model.Location{{Type: "header", Name: "authorization", Scheme: "bearer"}}, Env: "GITHUB_TOKEN", FakePrefixes: []string{"github_pat_", "ghp_", "gho_", "ghs_"},
		Note: "lecture seule (GET/HEAD) ; --allow-write pour créer issues, PR, etc."},
	{Name: "qonto", Title: "Qonto API (tierce partie)", Origins: []string{"https://thirdparty.qonto.com"}, Methods: []string{"GET"}, PathPrefixes: []string{"/v2/"},
		Locations: []model.Location{{Type: "header", Name: "authorization", Scheme: "userraw"}}, Env: "QONTO_API_KEY",
		Note: "GET seul sur /v2/ ; en-tête « Authorization: <login>:<clé> » : l'agent envoie <login>:$QONTO_API_KEY (login public, --user LOGIN pour l'imposer) ; stdin = la clé secrète seule"},
	{Name: "stripe", Title: "Stripe API", Origins: []string{"https://api.stripe.com"}, Methods: ro,
		Locations: []model.Location{{Type: "header", Name: "authorization", Scheme: "bearer"}}, Env: "STRIPE_API_KEY", FakePrefixes: []string{"sk_live_", "sk_test_", "rk_live_", "rk_test_"},
		Note: "lecture seule (GET/HEAD) ; --allow-write pour créer/modifier des objets (paiements !)"},
	{Name: "fireworks", Title: "Fireworks AI", Origins: []string{"https://api.fireworks.ai"}, Methods: []string{"GET", "HEAD", "POST"}, PathPrefixes: []string{"/inference/v1/", "/v1/"},
		Locations: []model.Location{{Type: "header", Name: "authorization", Scheme: "bearer"}}, Env: "FIREWORKS_API_KEY", FakePrefixes: []string{"fw_"},
		Note: "inférence : POST /inference/v1/… autorisé ; --read-only = GET/HEAD seuls"},
	{Name: "ovh", Title: "OVH API (signature $1$)", Origins: []string{"https://eu.api.ovh.com"}, Methods: []string{"GET"}, PathPrefixes: []string{"/1.0/", "/v1/", "/v2/"}, Sign: model.SignOVH,
		Parts: []PartDef{
			{Name: "application_key", Env: "OVH_APPLICATION_KEY", Desc: "clé d'application (AK)"},
			{Name: "application_secret", Env: "OVH_APPLICATION_SECRET", Desc: "secret d'application (AS) — ne quitte jamais le coffre"},
			{Name: "consumer_key", Env: "OVH_CONSUMER_KEY", Desc: "clé de consommateur (CK) — ne quitte jamais le coffre"}},
		Note: "le courtier recalcule X-Ovh-Signature ($1$ + SHA-1) avec les vraies clés ; l'agent ne voit que de faux AK/AS/CK ; GET seul par défaut ; stdin : 3 lignes AK, AS, CK"},
	{Name: "aws", Title: "AWS Signature V4", Origins: []string{"https://*.amazonaws.com"}, Methods: ro, Sign: model.SignAWS,
		Parts: []PartDef{
			{Name: "access_key_id", Env: "AWS_ACCESS_KEY_ID", FakePrefix: "AKIA", Desc: "identifiant de clé d'accès"},
			{Name: "secret_access_key", Env: "AWS_SECRET_ACCESS_KEY", Desc: "clé secrète — ne quitte jamais le coffre"},
			{Name: "session_token", Env: "AWS_SESSION_TOKEN", Optional: true, Desc: "jeton de session (clés temporaires), facultatif"}},
		Note: "le courtier recalcule la signature SigV4 (HMAC-SHA256) avec la vraie clé ; l'agent signe avec de fausses clés ; GET/HEAD par défaut (--allow-write ou --method POST pour les API en POST) ; corps aws-chunked non pris en charge ; stdin : 2 ou 3 lignes"},
}

// Builtin : le catalogue intégré, dans l'ordre du catalogue.
func Builtin() []Profile {
	out := make([]Profile, len(catalog))
	for i, p := range catalog {
		p.Source = SourceBuiltin
		out[i] = p
	}
	return out
}

// All : le catalogue intégré (sans profils utilisateur ; voir AllIn).
func All() []Profile { return Builtin() }

// Names : noms triés du catalogue intégré.
func Names() []string { return NamesIn("") }

// Get : un profil du catalogue intégré (voir GetIn pour la fusion avec les profils utilisateur).
func Get(name string) (Profile, bool) {
	for _, p := range Builtin() {
		if p.Name == name {
			return p, true
		}
	}
	return Profile{}, false
}

// AllIn : catalogue intégré fusionné avec les profils utilisateur du dossier d'état dir ; un profil utilisateur de même
// nom remplace l'intégré (à sa place). Les fichiers illisibles ou invalides sont ignorés (jamais un échec d'ajout).
func AllIn(dir string) []Profile {
	out := Builtin()
	if dir == "" {
		return out
	}
	us, _ := ListUser(dir)
	idx := map[string]int{}
	for i, p := range out {
		idx[p.Name] = i
	}
	for _, u := range us {
		if i, ok := idx[u.Name]; ok {
			out[i] = u
		} else {
			out = append(out, u)
		}
	}
	return out
}

// NamesIn : noms triés du catalogue fusionné.
func NamesIn(dir string) []string {
	var n []string
	for _, p := range AllIn(dir) {
		n = append(n, p.Name)
	}
	sort.Strings(n)
	return n
}

// GetIn : un profil du catalogue fusionné.
func GetIn(dir, name string) (Profile, bool) {
	for _, p := range AllIn(dir) {
		if p.Name == name {
			return p, true
		}
	}
	return Profile{}, false
}

// Rule : règle par défaut du profil (copie).
func (p Profile) Rule() model.Rule {
	return model.Rule{
		AllowedOrigins: append([]string(nil), p.Origins...),
		Methods:        append([]string(nil), p.Methods...),
		PathPrefixes:   append([]string(nil), p.PathPrefixes...),
		Locations:      append([]model.Location(nil), p.Locations...),
		MaxOccurrences: 1,
	}
}

// Required : nombre de parties obligatoires (profils à signature).
func (p Profile) Required() int {
	n := 0
	for _, d := range p.Parts {
		if !d.Optional {
			n++
		}
	}
	return n
}
