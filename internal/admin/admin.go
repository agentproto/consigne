// Package admin : état du cœur côté utilisateur (coffre, déverrouillage) et API locale sur socket Unix (0600).
package admin

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/agentproto/consigne/internal/audit"
	"github.com/agentproto/consigne/internal/ca"
	"github.com/agentproto/consigne/internal/cdp"
	"github.com/agentproto/consigne/internal/engine"
	"github.com/agentproto/consigne/internal/execx"
	"github.com/agentproto/consigne/internal/faketoken"
	"github.com/agentproto/consigne/internal/model"
	"github.com/agentproto/consigne/internal/profiles"
	"github.com/agentproto/consigne/internal/seal"
	"github.com/agentproto/consigne/internal/secmem"
	"github.com/agentproto/consigne/internal/vault"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Core struct {
	browserReceipts map[string]browserReceipt
	Version         string
	Revision        string
	Dir             string
	E               *engine.Engine
	Listen          string // adresse du proxy
	mu              sync.Mutex
	v               *vault.Vault
	c               *vault.Content
	timer           *time.Timer
	// AutoLock : durée après laquelle le coffre se reverrouille seul (0 = jamais).
	AutoLock time.Duration
	rs       reqStore
	as       agentState
	// AgentSockDir : si non vide, agent.sock est créé dans ce dossier (0711 par défaut sous l'état), en 0666, pour
	// qu'un autre utilisateur du système l'atteigne ; rien d'autre n'y est placé. Vide = <état>/agent.sock en 0600.
	AgentSockDir string
	// AgentAllowHosts / AgentMaxTTL : fixés par l'humain au démarrage ; la session de la voie agent ne peut qu'en dépendre.
	AgentAllowHosts []string
	AgentMaxTTL     time.Duration
	// AgentUIDs : si non vide, seuls ces UID (pair du socket public) peuvent s'en servir.
	AgentUIDs []int
}

// AgentSockPath : le socket PRIVÉ des agents (MCP) : <état>/agent.sock, 0600, dans l'état en 0700.
func (k *Core) AgentSockPath() string { return filepath.Join(k.Dir, "agent.sock") }

// PublicSockPath : le socket public (0666), seul dans AgentSockDir ; vide si aucune voie publique.
func (k *Core) PublicSockPath() string {
	if k.AgentSockDir == "" {
		return ""
	}
	return filepath.Join(k.AgentSockDir, "agent.sock")
}

func secmemFailures() int64 { return secmem.MlockFailures() }

func atoi(s string) (int, error) { return strconv.Atoi(s) }

// ServeAgentSocket écoute sur le socket privé des agents <état>/agent.sock (0600) : API de l'intégration MCP.
func (k *Core) ServeAgentSocket() (net.Listener, error) {
	os.Remove(k.AgentSockPath())
	l, err := net.Listen("unix", k.AgentSockPath())
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(k.AgentSockPath(), 0o600); err != nil {
		l.Close()
		return nil, err
	}
	k.serveHTTP(l, k.AgentHandler())
	return l, nil
}

// ServePublicAgentSocket écoute sur le socket PUBLIC (0666), seul dans AgentSockDir : liste blanche stricte de routes
// (PublicAgentHandler). Le dossier est créé ou contrôlé sans suivre de lien et sans fenêtre de droits.
func (k *Core) ServePublicAgentSocket() (net.Listener, error) {
	if k.AgentSockDir == "" {
		return nil, errors.New("pas de dossier public")
	}
	if err := prepareSockDir(k.AgentSockDir, k.Dir); err != nil {
		return nil, err
	}
	p := k.PublicSockPath()
	if st, err := os.Lstat(p); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, errors.New(p + " existe et n'est pas un socket : refus de l'écraser")
		}
		os.Remove(p)
	}
	old := syscall.Umask(0o077) // le socket naît 0600 : jamais plus ouvert que voulu pendant la création
	l, err := net.Listen("unix", p)
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(p, 0o666); err != nil {
		l.Close()
		return nil, err
	}
	k.serveHTTP(&limitListener{Listener: l, sem: make(chan struct{}, maxAgentConns)}, k.PublicAgentHandler())
	return l, nil
}

const maxAgentConns = 64

// limitListener plafonne les connexions simultanées (pas de dépendance externe : x/net/netutil est exclu).
type limitListener struct {
	net.Listener
	sem chan struct{}
}

func (l *limitListener) Accept() (net.Conn, error) {
	l.sem <- struct{}{}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &limitConn{Conn: c, rel: func() { <-l.sem }}, nil
}

type limitConn struct {
	net.Conn
	once sync.Once
	rel  func()
}

func (c *limitConn) Close() error { c.once.Do(c.rel); return c.Conn.Close() }

type peerKey struct{}

// Peer : UID et PID de l'appelant sur le socket (connus seulement sur un socket Unix).
type Peer struct {
	UID, PID int
	OK       bool
}

func peerOf(r *http.Request) Peer { p, _ := r.Context().Value(peerKey{}).(Peer); return p }

func (p Peer) String() string {
	if !p.OK {
		return ""
	}
	return fmt.Sprintf("uid=%d pid=%d", p.UID, p.PID)
}

func (k *Core) serveHTTP(l net.Listener, h http.Handler) {
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      3 * time.Minute, // un exec dure jusqu'à 60 s par la voie agent
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			inner := c
			if lc, ok := c.(*limitConn); ok {
				inner = lc.Conn
			}
			uid, pid, ok := peerCred(inner)
			return context.WithValue(ctx, peerKey{}, Peer{uid, pid, ok})
		},
	}
	go srv.Serve(l)
}

// prepareSockDir crée ou contrôle le dossier du socket public : jamais un lien symbolique, propriété du démon, parents
// non inscriptibles par d'autres (sauf sticky), contenu limité à agent.sock. Mode 0711 appliqué sur le descripteur.
func prepareSockDir(dir, state string) error {
	dir = filepath.Clean(dir)
	if !filepath.IsAbs(dir) {
		return errors.New("dossier public : chemin absolu requis")
	}
	if samePath(dir, state) {
		return errors.New("dossier public : ne peut pas être le dossier d'état")
	}
	parent := filepath.Dir(dir)
	pst, err := os.Stat(parent)
	if err != nil {
		return fmt.Errorf("dossier public : parent illisible : %w", err)
	}
	if !pst.IsDir() {
		return errors.New("dossier public : le parent n'est pas un dossier")
	}
	if pst.Mode().Perm()&0o022 != 0 && pst.Mode()&os.ModeSticky == 0 {
		return errors.New("dossier public : le parent " + parent + " est inscriptible par le groupe ou les autres (sans sticky) : refus")
	}
	if ps, ok := pst.Sys().(*syscall.Stat_t); ok && pst.Mode().Perm()&0o022 != 0 && int(ps.Uid) != os.Getuid() && ps.Uid != 0 {
		return errors.New("dossier public : parent sticky d'un autre utilisateur")
	}
	if os.Getenv("CONSIGNE_TRUST_SOCK") != "1" { // toute la chaîne de parents, comme le fait la CLI (dev : CONSIGNE_TRUST_SOCK=1)
		rp, err := filepath.EvalSymlinks(parent)
		if err != nil {
			return err
		}
		for d := rp; ; d = filepath.Dir(d) {
			ds, err := os.Stat(d)
			if err != nil {
				return err
			}
			if sys, ok := ds.Sys().(*syscall.Stat_t); ok && ds.Mode().Perm()&0o022 != 0 && !(ds.Mode()&os.ModeSticky != 0 && (sys.Uid == 0 || int(sys.Uid) == os.Getuid())) {
				return errors.New("dossier public : l'ancêtre " + d + " est inscriptible par d'autres : refus")
			}
			if filepath.Dir(d) == d {
				break
			}
		}
	}
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		if err := os.Mkdir(dir, 0o700); err != nil {
			return fmt.Errorf("dossier public : %w", err)
		}
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		return errors.New("dossier public : lien symbolique ou non-dossier : refus")
	}
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return fmt.Errorf("dossier public : %w", err)
	}
	defer f.Close()
	fst, err := f.Stat()
	if err != nil {
		return err
	}
	if sys, ok := fst.Sys().(*syscall.Stat_t); !ok || int(sys.Uid) != os.Getuid() {
		return errors.New("dossier public : n'appartient pas à l'utilisateur du démon : refus")
	}
	if err := f.Chmod(0o711); err != nil { // traversable, non listable
		return fmt.Errorf("dossier public : %w", err)
	}
	ents, err := f.ReadDir(-1)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if e.Name() != "agent.sock" {
			return errors.New("dossier public : contient autre chose que agent.sock (" + cleanText(e.Name(), 40) + ") : refus")
		}
	}
	return nil
}

func samePath(a, b string) bool {
	ra, e1 := filepath.EvalSymlinks(a)
	rb, e2 := filepath.EvalSymlinks(b)
	if e1 != nil || e2 != nil {
		return filepath.Clean(a) == filepath.Clean(b)
	}
	return ra == rb
}

func (k *Core) VaultPath() string { return filepath.Join(k.Dir, "vault.sbv") }
func (k *Core) AuditPath() string { return filepath.Join(k.Dir, "audit.log") }
func (k *Core) SockPath() string  { return filepath.Join(k.Dir, "admin.sock") }

// Init crée le coffre (phrase de passe fournie) avec une AC locale neuve.
func Init(dir string, pass []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	c, err := ca.New()
	if err != nil {
		return err
	}
	kd, err := c.MarshalKey()
	if err != nil {
		return err
	}
	fk := make([]byte, 32)
	rand.Read(fk)
	sk, err := newSealKeyDER()
	if err != nil {
		return err
	}
	content := &vault.Content{Meta: vault.Meta{CACertPEM: string(c.CertPEM), FakeKey: hex.EncodeToString(fk)}, Values: map[string]*secmem.Buf{}, CAKey: secmem.FromBytes(kd), SealKey: sk}
	secmem.Zero(kd)
	v, err := vault.Create(filepath.Join(dir, "vault.sbv"), pass, vault.Meta{})
	if err != nil {
		return err
	}
	defer v.Lock()
	defer content.Wipe()
	pem := append([]byte(nil), c.CertPEM...)
	c.Wipe()
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), pem, 0o644); err != nil {
		return err
	}
	return v.Save(content)
}

func newSealKeyDER() (*secmem.Buf, error) {
	kp, err := seal.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	der, _ := base64.StdEncoding.DecodeString(kp.Private)
	b := secmem.FromBytes(der)
	secmem.Zero(der)
	return b, nil
}

func (k *Core) Unlock(pass []byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.v != nil && k.v.Unlocked() {
		return errors.New("déjà déverrouillé")
	}
	v, c, err := vault.Open(k.VaultPath(), pass)
	if err != nil {
		k.E.Audit.Record(audit.Event{Result: "unlock-failed"})
		return err
	}
	k.v, k.c = v, c
	if k.c.SealKey == nil { // coffre créé avant le scellement : on ajoute la clé
		sk, err := newSealKeyDER()
		if err == nil {
			k.c.SealKey = sk
			err = k.v.Save(k.c)
		}
		if err != nil {
			k.lockLocked()
			return err
		}
	}
	fill := false
	for i := range k.c.Meta.Secrets { // coffres antérieurs : identifiants stables ajoutés au premier déverrouillage
		if k.c.Meta.Secrets[i].ID == "" {
			k.c.Meta.Secrets[i].ID, fill = newSecretID(), true
		}
	}
	if fill {
		if err := k.v.Save(k.c); err != nil {
			k.lockLocked()
			return err
		}
	}
	if err := k.rebuildLocked(); err != nil {
		k.lockLocked()
		return err
	}
	k.E.Audit.Record(audit.Event{Result: "unlock"})
	if k.AutoLock > 0 {
		k.timer = time.AfterFunc(k.AutoLock, func() { k.Lock() })
	}
	return nil
}

// scopeIDs : noms de secrets -> identifiants stables (la portée d'une session est par identifiant). nil = tous les secrets.
func (k *Core) scopeIDs(names []string) ([]string, error) {
	if names == nil {
		return nil, nil
	}
	byName := map[string]string{}
	for _, m := range k.List() {
		byName[m.Name] = m.ID
	}
	ids := []string{}
	for _, n := range names {
		id, ok := byName[n]
		if !ok {
			return nil, errors.New("secret inconnu : " + cleanText(n, 80))
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// newSecretID : identifiant interne aléatoire d'un secret (portée des sessions de la voie agent).
func newSecretID() string {
	b := make([]byte, 12)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (k *Core) rebuildLocked() error {
	var secrets []*model.Secret
	for _, m := range k.c.Meta.Secrets {
		val, ok := k.c.Values[m.Name]
		if !ok {
			continue
		}
		var pats []*secmem.Buf
		if m.Sign != "" { // secret composé : on masque chaque partie dans les réponses
			for i := range m.Parts {
				pats = append(pats, engine.MakePatterns(model.PartBytes(val.Bytes(), i))...)
			}
		} else {
			pats = engine.MakePatterns(val.Bytes())
		}
		secrets = append(secrets, &model.Secret{SecretMeta: m, Value: secmem.FromBytes(val.Bytes()), Patterns: pats})
	}
	k.E.Install(secrets)
	routes := map[string]engine.Route{}
	for _, m := range k.c.Meta.Secrets { // relais : /relay/<nom du secret en minuscules>/… -> première origine de la règle
		if len(m.Rule.AllowedOrigins) == 0 || strings.Contains(m.Rule.AllowedOrigins[0], "*") {
			continue
		}
		o := m.Rule.AllowedOrigins[0]
		sch := "https"
		if strings.HasPrefix(o, "http://") {
			sch = "http"
		}
		routes[RouteKey(m.Name)] = engine.Route{Scheme: sch, Authority: strings.TrimPrefix(strings.TrimPrefix(o, "https://"), "http://")}
	}
	k.E.SetRoutesOnly(routes)
	if k.c.CAKey != nil && k.E.CA == nil {
		a, err := ca.Load([]byte(k.c.Meta.CACertPEM), k.c.CAKey.Bytes())
		if err != nil {
			return err
		}
		k.E.CA = a
	}
	return nil
}

func (k *Core) Lock() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.lockLocked()
}

func (k *Core) lockLocked() {
	if k.timer != nil {
		k.timer.Stop()
		k.timer = nil
	}
	k.as.mu.Lock()
	k.as.sessions = nil // verrouiller révoque aussi les sessions de la voie agent
	k.as.mu.Unlock()
	k.E.Lock() // efface valeurs, motifs et AC en mémoire (audité)
	if k.c != nil {
		k.c.Wipe()
		k.c = nil
	}
	if k.v != nil {
		k.v.Lock()
		k.v = nil
	}
}

func (k *Core) Unlocked() bool { k.mu.Lock(); defer k.mu.Unlock(); return k.v != nil && k.v.Unlocked() }

// nameRe : nom de secret. Forme libre « service/compte/environnement » : segments séparés par « / » (aucun vide, ni « . »
// ni « .. »), chacun en [A-Za-z0-9_.@+-] ; 128 caractères au plus. Le nom n'est jamais un chemin de fichier (le coffre
// est un seul fichier) ni une variable d'environnement (--env est explicite) ; dans le relais, « / » devient « ~ ».
var nameRe = func(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
		for _, c := range seg {
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("_-.@+", c)) {
				return false
			}
		}
	}
	return true
}

// RouteKey : clé de relais d'un secret (/relay/<clé>/…) : minuscules, « / » remplacé par « ~ » (absent des noms).
func RouteKey(name string) string { return strings.ToLower(strings.ReplaceAll(name, "/", "~")) }

// Add ajoute ou remplace un secret simple. value est effacée par l'appelant.
func (k *Core) Add(name string, value []byte, rule model.Rule, env string) (string, error) {
	m, err := k.AddOpts(name, value, rule, AddOpts{Env: env})
	return m.Fake, err
}

// AddOpts : options de création d'un secret (profil fournisseur éventuel).
type AddOpts struct {
	Env     string
	Profile string
	Note    string
}

func cleanMetaNote(s string) (string, error) {
	n := cleanText(s, 200)
	if len(n) > 400 {
		return "", errors.New("note : trop longue")
	}
	return n, nil
}

func validOrigin(o string) error {
	if !strings.HasPrefix(o, "https://") && !strings.HasPrefix(o, "http://") {
		return errors.New("origine : https://hôte[:port] attendu")
	}
	host := strings.TrimPrefix(strings.TrimPrefix(o, "https://"), "http://")
	if strings.ContainsAny(host, "/?# ") {
		return errors.New("origine : schéma + hôte seulement (pas de chemin)")
	}
	if strings.Contains(host, "*") {
		h, _, _ := strings.Cut(host, ":")
		if !strings.HasPrefix(h, "*.") || strings.Count(h, "*") != 1 || strings.Count(h, ".") < 2 {
			return errors.New("origine : le joker est permis seulement en tête d'un domaine (https://*.exemple.com)")
		}
	}
	return nil
}

func checkValue(value []byte, allowShort bool) error {
	if len(value) > 16<<10 || len(value) < 8 && !(allowShort && len(value) >= 1) {
		if allowShort {
			return errors.New("valeur : 1 à 16384 octets (--allow-short)")
		}
		return errors.New("valeur : 8 à 16384 octets (--allow-short pour une valeur plus courte)")
	}
	for _, b := range value {
		if b == '\r' || b == '\n' || b == 0 {
			return errors.New("valeur : CR, LF et NUL interdits")
		}
	}
	return nil
}

// AddOpts ajoute ou remplace un secret, simple ou composé (profil à signature : valeur « partie1:partie2[:partie3] »).
func (k *Core) AddOpts(name string, value []byte, rule model.Rule, o AddOpts) (model.SecretMeta, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	var none model.SecretMeta
	if k.v == nil || !k.v.Unlocked() {
		return none, errors.New("coffre verrouillé")
	}
	if !nameRe(name) {
		return none, errors.New("nom invalide (segments [A-Za-z0-9_.@+-] séparés par « / », 128 max ; ex. stripe/acme/test)")
	}
	if err := checkValue(value, rule.AllowShort); err != nil {
		return none, err
	}
	var prof *profiles.Profile
	if o.Profile != "" {
		p, ok := profiles.GetIn(k.Dir, o.Profile)
		if !ok {
			return none, errors.New("profil inconnu : " + o.Profile)
		}
		prof = &p
	}
	return k.putLocked(name, value, rule, o, prof, "secret ajouté")
}

// putLocked : crée ou remplace le secret (k.mu tenu, coffre déverrouillé, nom et valeur déjà vérifiés).
func (k *Core) putLocked(name string, value []byte, rule model.Rule, o AddOpts, prof *profiles.Profile, what string) (model.SecretMeta, error) {
	var none model.SecretMeta
	if k.c.Values[browserKeyPrefix+name] != nil {
		return none, errBrowserExists
	}
	note, err := cleanMetaNote(o.Note)
	if err != nil {
		return none, err
	}
	signed := prof != nil && prof.Sign != ""
	if err := checkRule(rule, signed); err != nil {
		return none, err
	}
	if rule.MaxOccurrences == 0 {
		rule.MaxOccurrences = 1
	}
	fk, _ := hex.DecodeString(k.c.Meta.FakeKey)
	meta := model.SecretMeta{Name: name, EnvVar: o.Env, Rule: rule, Note: note}
	if prof != nil {
		meta.Profile = prof.Name
	}
	if signed {
		if o.Env != "" {
			return none, errors.New("--env : sans objet pour un profil à signature (variables imposées par le profil)")
		}
		meta.Sign = prof.Sign
		meta.EnvVar = ""
		n := 1 + strings.Count(string(value), ":")
		if n < prof.Required() || n > len(prof.Parts) {
			return none, errors.New("valeur : " + strconv.Itoa(prof.Required()) + " à " + strconv.Itoa(len(prof.Parts)) + " parties séparées par « : » attendues (profil " + prof.Name + ")")
		}
		for i := 0; i < n; i++ {
			pv := model.PartBytes(value, i)
			if len(pv) < 8 && !rule.AllowShort {
				return none, errors.New("valeur : la partie « " + prof.Parts[i].Name + " » est vide ou trop courte (8 caractères minimum)")
			}
			var hints []string
			if prof.Parts[i].FakePrefix != "" {
				hints = []string{prof.Parts[i].FakePrefix}
			}
			meta.Parts = append(meta.Parts, model.Part{Name: prof.Parts[i].Name, EnvVar: prof.Parts[i].Env, Fake: faketoken.New(fk, name+"/"+prof.Parts[i].Name, pv, hints...)})
		}
		meta.Fake = meta.Parts[0].Fake
	} else {
		var hints []string
		if prof != nil {
			hints = prof.FakePrefixes
			if meta.EnvVar == "" {
				meta.EnvVar = prof.Env
			}
		}
		meta.Fake = faketoken.New(fk, name, value, hints...)
	}
	meta.ID = newSecretID()
	now := time.Now().UTC().Format(time.RFC3339)
	meta.Created = now
	meta.Replaced = now
	replaced := false
	for i := range k.c.Meta.Secrets {
		if k.c.Meta.Secrets[i].Name == name {
			old := k.c.Meta.Secrets[i]
			if old.ID != "" {
				meta.ID = old.ID // remplacement/rotation : même secret, même identifiant
			}
			if old.Created != "" {
				meta.Created = old.Created
			}
			if o.Note == "" {
				meta.Note = old.Note
			}
			k.c.Meta.Secrets[i] = meta
			replaced = true
		}
	}
	if !replaced {
		k.c.Meta.Secrets = append(k.c.Meta.Secrets, meta)
	}
	k.c.Values[name].Wipe()
	k.c.Values[name] = secmem.FromBytes(value)
	if err := k.v.Save(k.c); err != nil {
		return none, err
	}
	reason := what
	if rule.AllowShort && len(value) < 8 {
		reason += " (valeur courte, --allow-short)"
	}
	if meta.Profile != "" {
		reason += " (profil " + meta.Profile + ")"
	}
	k.E.Audit.Record(audit.Event{Result: "admin", Secret: name, Reason: reason})
	return meta, k.rebuildLocked()
}

// checkRule valide une règle (origines, emplacements) pour un secret ; signed : secret à re-signature (pas d'emplacement).
func checkRule(rule model.Rule, signed bool) error {
	if len(rule.AllowedOrigins) == 0 || (len(rule.Locations) == 0 && !signed) {
		return errors.New("règle : au moins une origine et un emplacement")
	}
	for _, og := range rule.AllowedOrigins {
		if err := validOrigin(og); err != nil {
			return err
		}
	}
	return checkExtras(rule)
}

// checkExtras valide les garde-fous exec et fill de la règle.
func checkExtras(rule model.Rule) error {
	for _, e := range rule.ExecAllow {
		if _, _, err := execx.ParseAllow(e); err != nil {
			return err
		}
	}
	if err := cdp.ValidHosts(rule.FillAllowHosts); err != nil {
		return err
	}
	for _, c := range rule.FillCDP {
		if _, _, err := cdp.ParseEndpoint(c); err != nil {
			return err
		}
	}
	return cdp.ValidFieldTypes(rule.FillFieldTypes)
}

func added(old, new []string) []string {
	var out []string
	for _, n := range new {
		found := false
		for _, o := range old {
			if o == n {
				found = true
			}
		}
		if !found {
			out = append(out, n)
		}
	}
	return out
}

// Widening : ce que la nouvelle règle permet en plus de l'ancienne (origines, méthodes, chemins, emplacements,
// exec-allow, fill, drapeaux). Vide = simple rétrécissement ou équivalent. Sans valeur, journalisable.
func Widening(old, nu model.Rule) []string {
	var d []string
	if a := added(old.AllowedOrigins, nu.AllowedOrigins); len(a) > 0 {
		d = append(d, "origines +"+strings.Join(a, ","))
	}
	if len(old.Methods) > 0 {
		if len(nu.Methods) == 0 {
			d = append(d, "méthodes : toutes")
		} else if a := added(old.Methods, nu.Methods); len(a) > 0 {
			d = append(d, "méthodes +"+strings.Join(a, ","))
		}
	}
	if len(old.PathPrefixes) > 0 {
		if len(nu.PathPrefixes) == 0 {
			d = append(d, "chemins : tous")
		} else {
			var wider []string
			for _, np := range nu.PathPrefixes {
				covered := false
				for _, op := range old.PathPrefixes {
					if strings.HasPrefix(np, op) {
						covered = true
					}
				}
				if !covered {
					wider = append(wider, np)
				}
			}
			if len(wider) > 0 {
				d = append(d, "chemins +"+strings.Join(wider, ","))
			}
		}
	}
	key := func(ls []model.Location) []string {
		var o []string
		for _, l := range ls {
			o = append(o, l.Type+":"+l.Name+":"+l.Scheme+":"+l.User)
		}
		return o
	}
	if a := added(key(old.Locations), key(nu.Locations)); len(a) > 0 {
		d = append(d, "emplacements +"+strings.Join(a, ","))
	}
	if a := added(old.ExecAllow, nu.ExecAllow); len(a) > 0 {
		d = append(d, "exec-allow +"+strings.Join(a, ","))
	}
	if a := added(old.FillAllowHosts, nu.FillAllowHosts); len(a) > 0 {
		d = append(d, "fill-allow-host +"+strings.Join(a, ","))
	}
	if a := added(old.FillFieldTypes, nu.FillFieldTypes); len(a) > 0 || (len(old.FillFieldTypes) > 0 && len(nu.FillFieldTypes) == 0 && len(nu.FillAllowHosts) > 0) {
		d = append(d, "fill-field-types +"+strings.Join(a, ","))
	}
	if a := added(old.FillCDP, nu.FillCDP); len(a) > 0 {
		d = append(d, "fill-cdp +"+strings.Join(a, ","))
	}
	for _, f := range []struct {
		o, n bool
		name string
	}{{old.AllowShort, nu.AllowShort, "allow-short"}, {old.AllowPrivate, nu.AllowPrivate, "allow-private"}, {old.ExecArgv, nu.ExecArgv, "exec-argv"}, {old.FillCDPAny, nu.FillCDPAny, "fill-cdp-any"}} {
		if !f.o && f.n {
			d = append(d, f.name)
		}
	}
	if nu.MaxOccurrences > old.MaxOccurrences && old.MaxOccurrences > 0 {
		d = append(d, "occurrences max")
	}
	return d
}

// UpdateNote remplace la note non secrète d'un secret.
func (k *Core) UpdateNote(name, note string, clear bool) (model.SecretMeta, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	var none model.SecretMeta
	if k.v == nil || !k.v.Unlocked() {
		return none, errors.New("coffre verrouillé")
	}
	for i := range k.c.Meta.Secrets {
		m := &k.c.Meta.Secrets[i]
		if m.Name != name {
			continue
		}
		if clear {
			m.Note = ""
		} else {
			n, err := cleanMetaNote(note)
			if err != nil {
				return none, err
			}
			m.Note = n
		}
		meta := *m
		if err := k.v.Save(k.c); err != nil {
			return none, err
		}
		k.E.Audit.Record(audit.Event{Result: "admin", Secret: name, Reason: "note modifiée"})
		return meta, k.rebuildLocked()
	}
	return none, errors.New("secret inconnu : " + name)
}

// UpdateRule remplace la règle d'un secret existant. La valeur, le faux jeton et le profil ne changent pas.
func (k *Core) UpdateRule(name string, rule model.Rule, widen bool) (model.SecretMeta, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	var none model.SecretMeta
	if k.v == nil || !k.v.Unlocked() {
		return none, errors.New("coffre verrouillé")
	}
	for i := range k.c.Meta.Secrets {
		m := &k.c.Meta.Secrets[i]
		if m.Name != name {
			continue
		}
		if err := checkRule(rule, m.Sign != ""); err != nil {
			return none, err
		}
		if rule.MaxOccurrences == 0 {
			rule.MaxOccurrences = 1
		}
		diff := Widening(m.Rule, rule)
		if len(diff) > 0 && !widen {
			return none, errors.New("la modification ÉLARGIT la règle (" + strings.Join(diff, " ; ") + ") : --widen pour la confirmer")
		}
		m.Rule = rule
		meta := *m
		if err := k.v.Save(k.c); err != nil {
			return none, err
		}
		if len(diff) > 0 {
			k.E.Audit.Record(audit.Event{Result: "rule-widen", Secret: name, Reason: cleanText("élargissement : "+strings.Join(diff, " ; "), 480)})
		} else {
			k.E.Audit.Record(audit.Event{Result: "admin", Secret: name, Reason: "règle modifiée (sans élargissement)"})
		}
		return meta, k.rebuildLocked()
	}
	return none, errors.New("secret inconnu : " + name)
}

// Rename renomme un secret : même valeur, même règle, même faux jeton (il ne dépend pas du nom stocké). Refuse si le
// nouveau nom existe. Les demandes d'accès en attente suivent le nouveau nom. Journalisé.
func (k *Core) Rename(oldName, newName string) error {
	if !nameRe(newName) {
		return errors.New("nom invalide (segments [A-Za-z0-9_.@+-] séparés par « / », 128 max ; ex. stripe/acme/test)")
	}
	if oldName == newName {
		return errors.New("ancien et nouveau noms identiques")
	}
	k.rs.mu.Lock() // pendant TOUT le renommage : aucune demande ne peut naître sur l'ancien nom entre-temps
	defer k.rs.mu.Unlock()
	k.loadReqs()
	if err := k.renameLocked(oldName, newName); err != nil {
		return err
	}
	n := 0
	for _, r := range k.rs.list {
		if r.Secret == oldName && r.Status == "pending" {
			r.Secret = newName
			n++
		}
	}
	if n > 0 {
		k.saveReqs()
	}
	return nil
}

func (k *Core) renameLocked(oldName, newName string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.v == nil || !k.v.Unlocked() {
		return errors.New("coffre verrouillé")
	}
	if k.c.Values[browserKeyPrefix+newName] != nil {
		return errBrowserExists
	}
	idx := -1
	for i, m := range k.c.Meta.Secrets {
		if m.Name == newName {
			return errors.New("le secret existe déjà : " + newName)
		}
		if m.Name == oldName {
			idx = i
		}
	}
	if idx < 0 {
		return errors.New("secret inconnu : " + oldName)
	}
	val, ok := k.c.Values[oldName]
	if !ok {
		return errors.New("secret sans valeur : " + oldName)
	}
	k.c.Meta.Secrets[idx].Name = newName
	k.c.Values[newName] = val
	delete(k.c.Values, oldName)
	if err := k.v.Save(k.c); err != nil {
		k.c.Meta.Secrets[idx].Name = oldName
		k.c.Values[oldName] = val
		delete(k.c.Values, newName)
		return err
	}
	k.E.Audit.Record(audit.Event{Result: "admin", Secret: newName, Reason: "secret renommé (ancien nom : " + oldName + ")"})
	return k.rebuildLocked()
}

// Rotate remplace la valeur d'un secret existant ; la règle, la variable et le profil restent. Le faux jeton est dérivé
// du nom et de la forme de la valeur : il reste le même si la forme (longueur, préfixe) ne change pas.
func (k *Core) Rotate(name string, value []byte) (model.SecretMeta, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	var none model.SecretMeta
	if k.v == nil || !k.v.Unlocked() {
		return none, errors.New("coffre verrouillé")
	}
	for _, m := range k.c.Meta.Secrets {
		if m.Name != name {
			continue
		}
		if err := checkValue(value, m.Rule.AllowShort); err != nil {
			return none, err
		}
		var prof *profiles.Profile
		if m.Profile != "" {
			if p, ok := profiles.GetIn(k.Dir, m.Profile); ok && p.Sign == m.Sign {
				prof = &p
			}
		}
		if m.Sign != "" && (prof == nil || len(prof.Parts) < len(m.Parts)) { // profil disparu ou modifié : on se fie aux parties stockées
			prof = &profiles.Profile{Name: m.Profile, Sign: m.Sign}
			for _, pt := range m.Parts {
				prof.Parts = append(prof.Parts, profiles.PartDef{Name: pt.Name, Env: pt.EnvVar})
			}
		}
		if m.Sign == "" && prof == nil && m.Profile != "" {
			prof = &profiles.Profile{Name: m.Profile, Env: m.EnvVar}
		}
		return k.putLocked(name, value, m.Rule, AddOpts{Env: m.EnvVar, Profile: m.Profile}, prof, "valeur remplacée (rotation)")
	}
	return none, errors.New("secret inconnu : " + name)
}

func (k *Core) Remove(name string) error {
	k.rs.mu.Lock() // ordre des verrous : demandes puis coffre
	defer k.rs.mu.Unlock()
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.v == nil {
		return errors.New("coffre verrouillé")
	}
	k.loadReqs()
	nreq := 0
	for _, r := range k.rs.list { // une demande en attente ne doit pas s'appliquer plus tard à un NOUVEAU secret de même nom
		if r.Secret == name && r.Status == "pending" {
			r.Status, r.Note, r.Decided = "denied", "secret supprimé", time.Now().UTC().Format(time.RFC3339)
			nreq++
		}
	}
	if nreq > 0 {
		k.saveReqs()
	}
	var keep []model.SecretMeta
	for _, m := range k.c.Meta.Secrets {
		if m.Name != name {
			keep = append(keep, m)
		} else if m.ID != "" {
			k.dropAgentSessions(k.E.RevokeScoped(m.ID)) // les sessions qui portaient ce secret ne survivent pas à sa suppression
		}
	}
	k.c.Meta.Secrets = keep
	k.c.Values[name].Wipe()
	delete(k.c.Values, name)
	if err := k.v.Save(k.c); err != nil {
		return err
	}
	k.E.Audit.Record(audit.Event{Result: "admin", Secret: name, Reason: "secret supprimé"})
	return k.rebuildLocked()
}

// SealPublic : clé publique de scellement (base64 SPKI) et identifiant ; publiable.
func (k *Core) SealPublic() (pub, id string, err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.c == nil || k.c.SealKey == nil {
		return "", "", errors.New("coffre verrouillé")
	}
	priv, err := seal.PrivateFromDER(k.c.SealKey.Bytes())
	if err != nil {
		return "", "", err
	}
	der := seal.PublicDER(priv)
	return base64.StdEncoding.EncodeToString(der), seal.KeyID(der), nil
}

// Import ouvre une enveloppe scellée (format @agentproto/secrets) avec la clé du coffre et l'ajoute comme secret.
func (k *Core) Import(name, sealed string, rule model.Rule, env string) (string, error) {
	return k.ImportOpts(name, sealed, rule, AddOpts{Env: env})
}

func (k *Core) ImportOpts(name, sealed string, rule model.Rule, o AddOpts) (string, error) {
	k.mu.Lock()
	if k.c == nil || k.c.SealKey == nil {
		k.mu.Unlock()
		return "", errors.New("coffre verrouillé")
	}
	priv, err := seal.PrivateFromDER(k.c.SealKey.Bytes())
	k.mu.Unlock()
	if err != nil {
		return "", err
	}
	pt, err := seal.Unseal(strings.TrimSpace(sealed), priv)
	if err != nil {
		return "", err
	}
	defer pt.Wipe()
	m, err := k.AddOpts(name, pt.Bytes(), rule, o)
	fake := m.Fake
	if err == nil {
		k.E.Audit.Record(audit.Event{Result: "admin", Secret: name, Reason: "secret importé (scellé)"})
	}
	return fake, err
}

// List : métadonnées publiques (jamais de valeur).
func (k *Core) List() []model.SecretMeta { return k.ListPrefix("") }

// ListPrefix : métadonnées publiques des secrets dont le nom commence par prefix (« stripe/ »).
func (k *Core) ListPrefix(prefix string) []model.SecretMeta {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.c == nil {
		return nil
	}
	var out []model.SecretMeta
	for _, m := range k.c.Meta.Secrets {
		if strings.HasPrefix(m.Name, prefix) {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (k *Core) CAPEM() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.c != nil {
		return k.c.Meta.CACertPEM
	}
	b, err := os.ReadFile(filepath.Join(k.Dir, "ca.pem"))
	if err != nil {
		return ""
	}
	return string(b)
}

// ---------- API HTTP sur socket Unix ----------

func readLimited(r io.Reader, max int) *secmem.Buf {
	buf := secmem.New(max)
	n, _ := io.ReadFull(io.LimitReader(r, int64(max)), buf.Bytes())
	out := secmem.FromBytes(buf.Bytes()[:n])
	buf.Wipe()
	return out
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func (k *Core) Handler() http.Handler {
	mux := http.NewServeMux()
	k.registerBrowserAdmin(mux)
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"locked": !k.Unlocked(), "secrets": k.E.SecretCount(), "sessions": k.E.SessionCount(), "listen": k.Listen, "unknown_hosts": k.E.Unknown, "mlock_failures": secmem.MlockFailures(), "version": k.Version, "revision": k.Revision})
	})
	mux.HandleFunc("POST /v1/unlock", func(w http.ResponseWriter, r *http.Request) {
		p := readLimited(r.Body, 1024)
		defer p.Wipe()
		if err := k.Unlock(p.Bytes()); err != nil {
			writeJSON(w, 403, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"locked": false})
	})
	mux.HandleFunc("POST /v1/lock", func(w http.ResponseWriter, r *http.Request) {
		k.Lock()
		writeJSON(w, 200, map[string]any{"locked": true})
	})
	mux.HandleFunc("GET /v1/secrets", func(w http.ResponseWriter, r *http.Request) {
		out := k.ListPrefix(r.URL.Query().Get("prefix"))
		if out == nil {
			out = []model.SecretMeta{}
		}
		writeJSON(w, 200, out)
	})
	mux.HandleFunc("PUT /v1/secrets/{name}/rule", func(w http.ResponseWriter, r *http.Request) {
		var rule model.Rule
		raw, _ := base64.StdEncoding.DecodeString(r.Header.Get("X-Rule"))
		if err := json.Unmarshal(raw, &rule); err != nil {
			writeJSON(w, 400, map[string]string{"error": "règle illisible"})
			return
		}
		m, err := k.UpdateRule(r.PathValue("name"), rule, r.URL.Query().Get("widen") == "1")
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"name": m.Name, "rule": m.Rule})
	})
	mux.HandleFunc("PUT /v1/secrets/{name}/note", func(w http.ResponseWriter, r *http.Request) {
		noteRaw, _ := base64.StdEncoding.DecodeString(r.Header.Get("X-Note"))
		m, err := k.UpdateNote(r.PathValue("name"), string(noteRaw), r.URL.Query().Get("clear") == "1")
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"name": m.Name, "note": m.Note})
	})
	mux.HandleFunc("POST /v1/secrets/{name}/rename", func(w http.ResponseWriter, r *http.Request) {
		to := r.URL.Query().Get("to")
		if err := k.Rename(r.PathValue("name"), to); err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]string{"name": to, "was": r.PathValue("name")})
	})
	mux.HandleFunc("POST /v1/audit-note", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 512))
		if len(b) == 0 {
			writeJSON(w, 400, map[string]string{"error": "note vide"})
			return
		}
		k.E.Audit.Record(audit.Event{Result: "admin", Reason: cleanText(string(b), 300)})
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /v1/exec", func(w http.ResponseWriter, r *http.Request) {
		var req ExecReq
		if json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&req) != nil {
			writeJSON(w, 400, map[string]string{"error": "requête illisible"})
			return
		}
		resp, err := k.Exec(req)
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, resp)
	})
	mux.HandleFunc("POST /v1/fill", func(w http.ResponseWriter, r *http.Request) {
		var req FillReq
		if json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req) != nil {
			writeJSON(w, 400, map[string]string{"error": "requête illisible"})
			return
		}
		resp, err := k.Fill(req)
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, resp)
	})
	mux.HandleFunc("POST /v1/secrets/{name}/rotate", func(w http.ResponseWriter, r *http.Request) {
		val := readLimited(r.Body, 16<<10)
		defer val.Wipe()
		m, err := k.Rotate(r.PathValue("name"), val.Bytes())
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"name": m.Name, "fake": m.Fake, "parts": m.Parts})
	})
	mux.HandleFunc("POST /v1/secrets/{name}", func(w http.ResponseWriter, r *http.Request) {
		var rule model.Rule
		raw, _ := base64.StdEncoding.DecodeString(r.Header.Get("X-Rule"))
		if err := json.Unmarshal(raw, &rule); err != nil {
			writeJSON(w, 400, map[string]string{"error": "règle illisible"})
			return
		}
		val := readLimited(r.Body, 16<<10)
		defer val.Wipe()
		note, _ := base64.StdEncoding.DecodeString(r.Header.Get("X-Note"))
		m, err := k.AddOpts(r.PathValue("name"), val.Bytes(), rule, AddOpts{Env: r.Header.Get("X-Env"), Profile: r.Header.Get("X-Profile"), Note: string(note)})
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"name": m.Name, "fake": m.Fake, "parts": m.Parts})
	})
	mux.HandleFunc("DELETE /v1/secrets/{name}", func(w http.ResponseWriter, r *http.Request) {
		if err := k.Remove(r.PathValue("name")); err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("GET /v1/requests", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, k.ListRequests(r.URL.Query().Get("status")))
	})
	mux.HandleFunc("POST /v1/requests/{id}/{verdict}", func(w http.ResponseWriter, r *http.Request) {
		v := r.PathValue("verdict")
		if v != "approve" && v != "deny" {
			writeJSON(w, 404, map[string]string{"error": "inconnu"})
			return
		}
		note := readLimited(r.Body, 512)
		defer note.Wipe()
		req, err := k.Decide(r.PathValue("id"), v == "approve", string(note.Bytes()))
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, req)
	})
	mux.HandleFunc("GET /v1/seal-key", func(w http.ResponseWriter, r *http.Request) {
		pub, id, err := k.SealPublic()
		if err != nil {
			writeJSON(w, 403, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]string{"publicKey": pub, "keyId": id, "alg": seal.Alg})
	})
	mux.HandleFunc("POST /v1/import/{name}", func(w http.ResponseWriter, r *http.Request) {
		var rule model.Rule
		raw, _ := base64.StdEncoding.DecodeString(r.Header.Get("X-Rule"))
		if err := json.Unmarshal(raw, &rule); err != nil {
			writeJSON(w, 400, map[string]string{"error": "règle illisible"})
			return
		}
		body := readLimited(r.Body, 64<<10)
		defer body.Wipe()
			note, _ := base64.StdEncoding.DecodeString(r.Header.Get("X-Note"))
		fake, err := k.ImportOpts(r.PathValue("name"), string(body.Bytes()), rule, AddOpts{Env: r.Header.Get("X-Env"), Profile: r.Header.Get("X-Profile"), Note: string(note)})
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]string{"name": r.PathValue("name"), "fake": fake})
	})
	mux.HandleFunc("POST /v1/sessions", func(w http.ResponseWriter, r *http.Request) {
		ttl, _ := time.ParseDuration(r.URL.Query().Get("ttl"))
		if ttl <= 0 {
			ttl = time.Hour
		}
		closed := r.URL.Query().Get("closed") == "1"
		var allow []string
		for _, a := range strings.Split(r.URL.Query().Get("allow"), ",") {
			if a = strings.TrimSpace(a); a != "" {
				allow = append(allow, a)
			}
		}
		var only []string
		if v := r.URL.Query().Get("secrets"); v != "" {
			for _, n := range strings.Split(v, ",") {
				if n = strings.TrimSpace(n); n != "" {
					only = append(only, n)
				}
			}
		}
		ids, err := k.scopeIDs(only)
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		s := k.E.NewSessionScoped(r.URL.Query().Get("label"), ttl, closed, allow, ids)
		mode := "ouverte"
		if closed {
			mode = "fermée"
		}
		k.E.Audit.Record(audit.Event{Session: s.ID, Result: "admin", Reason: "session " + mode + " (" + s.Label + ")"})
		writeJSON(w, 200, map[string]any{"session_id": s.ID, "expires": s.Expires.Format(time.RFC3339), "closed": closed, "allow": allow})
	})
	mux.HandleFunc("DELETE /v1/sessions/{id}", func(w http.ResponseWriter, r *http.Request) {
		k.E.Revoke(r.PathValue("id"))
		k.E.Audit.Record(audit.Event{Session: r.PathValue("id"), Result: "admin", Reason: "session révoquée"})
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("GET /v1/ca.pem", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, k.CAPEM()) })
	mux.HandleFunc("GET /v1/log", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		if n <= 0 {
			n = 20
		}
		b, _ := os.ReadFile(k.AuditPath())
		lines := strings.Split(strings.TrimSpace(string(b)), "\n")
		if len(lines) > n {
			lines = lines[len(lines)-n:]
		}
		io.WriteString(w, strings.Join(lines, "\n")+"\n")
	})
	return mux
}

// ServeSocket écoute sur le socket Unix de l'API locale (dossier 0700, socket 0600).
func (k *Core) ServeSocket() (net.Listener, error) {
	os.Remove(k.SockPath())
	l, err := net.Listen("unix", k.SockPath())
	if err != nil {
		return nil, err
	}
	os.Chmod(k.SockPath(), 0o600)
	go http.Serve(l, k.Handler())
	return l, nil
}
