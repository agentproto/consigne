package profiles

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/agentproto/consigne/internal/model"
)

// Les profils utilisateur vivent dans <état>/profiles.d/<nom>.json (0600, dossier 0700). Rien de secret : origines,
// méthodes, emplacement du jeton, variable d'environnement, préfixes de faux jeton.

const subdir = "profiles.d"

// ErrNotFound : aucun profil utilisateur de ce nom.
var ErrNotFound = errors.New("profil utilisateur introuvable")

// Dir : dossier des profils utilisateur pour un dossier d'état.
func Dir(stateDir string) string { return filepath.Join(stateDir, subdir) }

// ValidName : nom sûr (nom de fichier, argument de commande) : [a-z0-9][a-z0-9_-]*, 40 caractères au plus.
func ValidName(s string) bool {
	if s == "" || len(s) > 40 {
		return false
	}
	for i, c := range s {
		ok := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || (i > 0 && (c == '_' || c == '-'))
		if !ok {
			return false
		}
	}
	return true
}

// ValidOrigin : https://hôte[:port], sans chemin ; joker permis seulement en tête d'un domaine (https://*.exemple.com).
func ValidOrigin(o string) error {
	if !strings.HasPrefix(o, "https://") {
		return errors.New("origine : https://hôte[:port] attendu")
	}
	host := strings.TrimPrefix(o, "https://")
	if host == "" || strings.ContainsAny(host, "/?# @\\\x00") || strings.ContainsFunc(host, func(r rune) bool { return r < 0x21 || r > 0x7e }) {
		return errors.New("origine : schéma + hôte seulement (pas de chemin, d'espace ni d'identifiant)")
	}
	if strings.Contains(host, "*") {
		h, _, _ := strings.Cut(host, ":")
		if !strings.HasPrefix(h, "*.") || strings.Count(h, "*") != 1 || strings.Count(h, ".") < 2 {
			return errors.New("origine : le joker est permis seulement en tête d'un domaine (https://*.exemple.com)")
		}
	}
	return nil
}

var validMethods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}

func isToken(s string, extra string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune(extra, c)) {
			return false
		}
	}
	return true
}

func plainText(s string, max int) bool {
	if len([]rune(s)) > max {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool {
		return r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x202e || r == 0x200b
	})
}

// ValidLocation vérifie un emplacement d'injection.
func ValidLocation(l model.Location) error {
	if l.Type != "header" {
		return errors.New("emplacement : seul le type header existe")
	}
	if !isToken(l.Name, "-_") {
		return errors.New("emplacement : nom d'en-tête invalide")
	}
	switch l.Scheme {
	case "bearer", "basic", "raw", "userraw":
	default:
		return errors.New("emplacement : schéma bearer|basic|raw|userraw")
	}
	if strings.ContainsAny(l.User, ":\r\n\x00") || len(l.User) > 128 {
		return errors.New("emplacement : utilisateur invalide")
	}
	return nil
}

// Validate vérifie un profil utilisateur (simple, sans signature). Les profils intégrés ne passent pas par ici.
func (p Profile) Validate() error {
	if !ValidName(p.Name) {
		return errors.New("nom de profil invalide ([a-z0-9][a-z0-9_-]*, 40 caractères au plus)")
	}
	if len(p.Origins) == 0 {
		return errors.New("au moins une origine (--origin https://hôte)")
	}
	for _, o := range p.Origins {
		if err := ValidOrigin(o); err != nil {
			return err
		}
	}
	for _, m := range p.Methods {
		if !has(validMethods, m) {
			return fmt.Errorf("méthode invalide %q (%s)", m, strings.Join(validMethods, " "))
		}
	}
	for _, pre := range p.PathPrefixes {
		if !strings.HasPrefix(pre, "/") || strings.ContainsAny(pre, " ?#\r\n\x00") || len(pre) > 256 {
			return fmt.Errorf("préfixe de chemin invalide %q (doit commencer par /)", pre)
		}
	}
	for _, l := range p.Locations {
		if err := ValidLocation(l); err != nil {
			return err
		}
	}
	if p.Sign == "" && len(p.Locations) == 0 {
		return errors.New("au moins un emplacement (--location header:NOM:SCHÉMA)")
	}
	if p.Env != "" {
		c := p.Env[0]
		if !(c == '_' || c >= 'A' && c <= 'Z') || !isToken(p.Env, "_") || p.Env != strings.ToUpper(p.Env) || len(p.Env) > 64 {
			return errors.New("variable d'environnement : MAJUSCULES, chiffres et _ (ex. NOM_API_KEY)")
		}
	}
	for _, f := range p.FakePrefixes {
		if f == "" || len(f) > 32 || !isToken(f, "_-.") {
			return fmt.Errorf("préfixe de faux jeton invalide %q", f)
		}
	}
	if !plainText(p.Title, 120) || !plainText(p.Note, 500) {
		return errors.New("titre (120) et note (500) : texte simple, sans caractères de contrôle")
	}
	return nil
}

func has(l []string, x string) bool {
	for _, v := range l {
		if v == x {
			return true
		}
	}
	return false
}

func path(dir, name string) string { return filepath.Join(Dir(dir), name+".json") }

// LoadUser lit un profil utilisateur.
func LoadUser(dir, name string) (Profile, error) {
	if !ValidName(name) {
		return Profile{}, errors.New("nom de profil invalide")
	}
	b, err := os.ReadFile(path(dir, name))
	if errors.Is(err, os.ErrNotExist) {
		return Profile{}, ErrNotFound
	}
	if err != nil {
		return Profile{}, err
	}
	var p Profile
	if err := json.Unmarshal(b, &p); err != nil {
		return Profile{}, fmt.Errorf("profil %s illisible : %w", name, err)
	}
	if p.Name != name {
		return Profile{}, fmt.Errorf("profil %s : le nom du fichier et le contenu diffèrent", name)
	}
	p.Source = SourceUser
	return p, nil
}

// ListUser : profils utilisateur valides, triés par nom (les fichiers invalides sont ignorés).
func ListUser(dir string) ([]Profile, error) {
	ents, err := os.ReadDir(Dir(dir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Profile
	for _, e := range ents {
		n, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || e.IsDir() {
			continue
		}
		p, err := LoadUser(dir, n)
		if err != nil || p.Validate() != nil {
			continue
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// SaveUser écrit (atomiquement, 0600) un profil utilisateur. Le profil doit être valide, sauf une surcharge d'un profil
// intégré à signature (champs Sign/Parts conservés tels quels).
func SaveUser(dir string, p Profile) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if p.Sign != "" && p.Sign != model.SignAWS && p.Sign != model.SignOVH {
		return errors.New("signature inconnue")
	}
	p.Source = ""
	d := Dir(dir)
	if err := os.MkdirAll(d, 0o700); err != nil {
		return err
	}
	os.Chmod(d, 0o700)
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(d, ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path(dir, p.Name))
}

// RemoveUser supprime un profil utilisateur (un profil intégré surchargé redevient visible).
func RemoveUser(dir, name string) error {
	if !ValidName(name) {
		return errors.New("nom de profil invalide")
	}
	err := os.Remove(path(dir, name))
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	}
	return err
}
