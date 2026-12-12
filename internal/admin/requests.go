package admin

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/agentproto/consigne/internal/audit"
	"github.com/agentproto/consigne/internal/model"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Request : demande d'accès supplémentaire faite par un agent (méthodes et/ou chemins en plus sur un secret existant).
// Elle reste en attente jusqu'à la décision de l'humain (CLI approve / deny, ou un relais d'approbation branché dessus).
type Request struct {
	ID           string   `json:"id"`
	Secret       string   `json:"secret"`
	Methods      []string `json:"methods,omitempty"`
	PathPrefixes []string `json:"path_prefixes,omitempty"`
	Reason       string   `json:"reason"`
	Client       string   `json:"client,omitempty"` // étiquette fournie par l'agent (non fiable)
	Status       string   `json:"status"`           // pending | approved | denied
	Created      string   `json:"created"`
	Decided      string   `json:"decided,omitempty"`
	Note         string   `json:"note,omitempty"`
}

const maxPending = 50

var validMethods = []string{"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}

type reqStore struct {
	mu   sync.Mutex
	list []*Request
	load bool
}

// cleanText : texte destiné à l'humain, sans caractères de contrôle ni mise en forme de terminal (anti-injection d'affichage).
func cleanText(s string, max int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == ' ' || r == ' ' {
			r = ' '
		}
		b.WriteRune(r)
		if n++; n >= max {
			break
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func (k *Core) reqPath() string { return filepath.Join(k.Dir, "requests.json") }

func (k *Core) loadReqs() {
	if k.rs.load {
		return
	}
	k.rs.load = true
	if b, err := os.ReadFile(k.reqPath()); err == nil {
		json.Unmarshal(b, &k.rs.list)
	}
}

func (k *Core) saveReqs() error {
	b, _ := json.MarshalIndent(k.rs.list, "", "  ")
	tmp := k.reqPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, k.reqPath())
}

func (k *Core) PendingCount() int {
	k.rs.mu.Lock()
	defer k.rs.mu.Unlock()
	k.loadReqs()
	n := 0
	for _, r := range k.rs.list {
		if r.Status == "pending" {
			n++
		}
	}
	return n
}

// CreateRequest enregistre une demande en attente. Jamais de valeur : le texte est filtré contre les vraies valeurs du coffre.
func (k *Core) CreateRequest(secret string, methods, prefixes []string, reason, client string) (*Request, error) {
	secret = strings.TrimSpace(secret)
	reason, client = cleanText(reason, 500), cleanText(client, 80)
	if reason == "" {
		return nil, errors.New("raison requise (1 à 500 caractères)")
	}
	if k.E.LeaksSecret([]byte(secret + " " + reason + " " + client + " " + strings.Join(prefixes, " "))) {
		k.E.Audit.Record(audit.Event{Result: "leak-guard", Secret: secret, Reason: "demande d'accès refusée : contient une valeur de secret"})
		return nil, errors.New("refusé : la demande contient une valeur de secret")
	}
	var ms []string
	for _, m := range methods {
		m = strings.ToUpper(strings.TrimSpace(m))
		if !has(validMethods, m) {
			return nil, errors.New("méthode non reconnue : " + cleanText(m, 12))
		}
		if !has(ms, m) {
			ms = append(ms, m)
		}
	}
	var ps []string
	for _, p := range prefixes {
		if !strings.HasPrefix(p, "/") || len(p) > 200 || strings.ContainsAny(p, " \t\r\n?#") || cleanText(p, 200) != p {
			return nil, errors.New("préfixe de chemin invalide (commence par /, sans espace ni ? #)")
		}
		ps = append(ps, p)
	}
	if len(ms) == 0 && len(ps) == 0 {
		return nil, errors.New("demandez au moins une méthode ou un préfixe de chemin")
	}
	k.mu.Lock()
	if k.c == nil {
		k.mu.Unlock()
		return nil, errors.New("coffre verrouillé : l'utilisateur doit le déverrouiller")
	}
	var meta *model.SecretMeta
	for i := range k.c.Meta.Secrets {
		if k.c.Meta.Secrets[i].Name == secret {
			m := k.c.Meta.Secrets[i]
			meta = &m
		}
	}
	k.mu.Unlock()
	if meta == nil {
		return nil, errors.New("secret inconnu (secrets_list donne les noms) ; un nouveau secret doit être ajouté par l'utilisateur")
	}
	if len(extendNeeded(meta.Rule, ms, nil)) == 0 && coversPrefixes(meta.Rule, ps) {
		return nil, errors.New("déjà autorisé par la règle actuelle")
	}
	k.rs.mu.Lock()
	defer k.rs.mu.Unlock()
	k.loadReqs()
	k.mu.Lock() // le secret existe-t-il ENCORE (renommé ou supprimé entre-temps) ? ordre : demandes puis coffre
	still := false
	if k.c != nil {
		for i := range k.c.Meta.Secrets {
			if k.c.Meta.Secrets[i].Name == secret {
				still = true
			}
		}
	}
	k.mu.Unlock()
	if !still {
		return nil, errors.New("secret inconnu (renommé ou supprimé entre-temps)")
	}
	pending := 0
	for _, r := range k.rs.list {
		if r.Status != "pending" {
			continue
		}
		pending++
		if r.Secret == secret && strings.Join(r.Methods, ",") == strings.Join(ms, ",") && strings.Join(r.PathPrefixes, ",") == strings.Join(ps, ",") {
			return r, nil // même demande déjà en attente
		}
	}
	if pending >= maxPending {
		return nil, errors.New("trop de demandes en attente (50) : l'utilisateur doit en traiter")
	}
	id := make([]byte, 5)
	rand.Read(id)
	r := &Request{ID: "req_" + hex.EncodeToString(id), Secret: secret, Methods: ms, PathPrefixes: ps, Reason: reason, Client: client, Status: "pending", Created: time.Now().UTC().Format(time.RFC3339)}
	k.rs.list = append(k.rs.list, r)
	if err := k.saveReqs(); err != nil {
		return nil, err
	}
	k.E.Audit.Record(audit.Event{Result: "request", Secret: secret, Method: strings.Join(ms, ","), Reason: r.ID + " : demande d'accès en attente"})
	return r, nil
}

func has(l []string, x string) bool {
	for _, v := range l {
		if v == x {
			return true
		}
	}
	return false
}

// extendNeeded : méthodes demandées non couvertes par la règle (règle sans méthodes = toutes).
func extendNeeded(r model.Rule, ms, _ []string) []string {
	if len(r.Methods) == 0 {
		return nil
	}
	var need []string
	for _, m := range ms {
		ok := false
		for _, x := range r.Methods {
			if strings.EqualFold(x, m) {
				ok = true
			}
		}
		if !ok {
			need = append(need, m)
		}
	}
	return need
}

func coversPrefixes(r model.Rule, ps []string) bool {
	if len(r.PathPrefixes) == 0 {
		return true
	}
	for _, p := range ps {
		ok := false
		for _, x := range r.PathPrefixes {
			if strings.HasPrefix(p, x) {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func (k *Core) ListRequests(status string) []Request {
	k.rs.mu.Lock()
	defer k.rs.mu.Unlock()
	k.loadReqs()
	out := []Request{}
	for _, r := range k.rs.list {
		if status == "" || status == "all" || r.Status == status {
			out = append(out, *r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created < out[j].Created })
	return out
}

func (k *Core) GetRequest(id string) (Request, bool) {
	k.rs.mu.Lock()
	defer k.rs.mu.Unlock()
	k.loadReqs()
	for _, r := range k.rs.list {
		if r.ID == id {
			return *r, true
		}
	}
	return Request{}, false
}

// Decide approuve (la règle du secret est étendue, coffre enregistré) ou refuse. Réservé à l'API d'administration.
func (k *Core) Decide(id string, approve bool, note string) (*Request, error) {
	note = cleanText(note, 200)
	k.rs.mu.Lock()
	defer k.rs.mu.Unlock()
	k.loadReqs()
	var r *Request
	for _, x := range k.rs.list {
		if x.ID == id {
			r = x
		}
	}
	if r == nil {
		return nil, errors.New("demande inconnue")
	}
	if r.Status != "pending" {
		return nil, errors.New("demande déjà traitée (" + r.Status + ")")
	}
	if approve {
		if err := k.extendRule(r); err != nil {
			return nil, err
		}
		r.Status = "approved"
	} else {
		r.Status = "denied"
	}
	r.Decided, r.Note = time.Now().UTC().Format(time.RFC3339), note
	if err := k.saveReqs(); err != nil {
		return nil, err
	}
	res := "request-" + r.Status
	k.E.Audit.Record(audit.Event{Result: res, Secret: r.Secret, Method: strings.Join(r.Methods, ","), Reason: r.ID + " : " + r.Status})
	return r, nil
}

func (k *Core) extendRule(r *Request) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.v == nil || !k.v.Unlocked() {
		return errors.New("coffre verrouillé : déverrouillez avant d'approuver")
	}
	for i := range k.c.Meta.Secrets {
		m := &k.c.Meta.Secrets[i]
		if m.Name != r.Secret {
			continue
		}
		if len(m.Rule.Methods) > 0 {
			m.Rule.Methods = append(m.Rule.Methods, extendNeeded(m.Rule, r.Methods, nil)...)
		}
		if len(m.Rule.PathPrefixes) > 0 {
			for _, p := range r.PathPrefixes {
				if !coversPrefixes(m.Rule, []string{p}) {
					m.Rule.PathPrefixes = append(m.Rule.PathPrefixes, p)
				}
			}
		}
		if err := k.v.Save(k.c); err != nil {
			return err
		}
		return k.rebuildLocked()
	}
	return errors.New("secret supprimé depuis la demande")
}

// ---------- API restreinte pour les agents (serveur MCP) : lecture + demande ----------

// guarded : écrit une réponse JSON après vérification qu'elle ne contient aucune vraie valeur connue du coffre.
func (k *Core) guarded(w http.ResponseWriter, code int, v any) {
	b, _ := json.Marshal(v)
	if k.E.LeaksSecret(b) {
		k.E.Audit.Record(audit.Event{Result: "leak-guard", Reason: "réponse de l'API agent bloquée : contenait une valeur de secret"})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(500)
		w.Write([]byte(`{"error":"garde anti-fuite : réponse bloquée"}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	w.Write(b)
}

type agentSecret struct {
	Name         string   `json:"name"`
	Profile      string   `json:"profile,omitempty"`
	Sign         string   `json:"signature,omitempty"`
	EnvVars      []string `json:"env_vars,omitempty"`
	Parts        []string `json:"parts,omitempty"`
	Origins      []string `json:"origins"`
	Methods      []string `json:"methods"` // vide = toutes
	PathPrefixes []string `json:"path_prefixes,omitempty"`
	Headers      []string `json:"headers,omitempty"`
}

// AgentHandler : sous-ensemble volontairement minimal de l'API : état, liste sans valeurs ni faux jetons, journal, demandes.
// Ni déverrouillage, ni ajout, ni suppression, ni décision sur une demande.
func (k *Core) AgentHandler() http.Handler { return k.agentMux(false) }

// PublicAgentHandler : la voie ouverte à tout utilisateur local (agent.sock en 0666) : LISTE BLANCHE stricte. Rien d'autre
// que run (session de faux jetons), exec, fill, une liste de noms réduite et un état minimal. Ni journal (il
// contient des empreintes de sessions et des noms), ni demandes d'accès, ni détail des règles.
func (k *Core) PublicAgentHandler() http.Handler {
	mux := http.NewServeMux()
	k.registerAgentUse(mux, true)
	return limitBody(k.onlyUIDs(mux))
}

func (k *Core) agentMux(public bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) {
		chain := map[string]any{"ok": true}
		if b, err := os.ReadFile(k.AuditPath()); err == nil {
			n, err := audit.Verify(b)
			chain["lines"], chain["ok"] = n, err == nil
		}
		k.guarded(w, 200, map[string]any{"locked": !k.Unlocked(), "secrets": k.E.SecretCount(), "sessions": k.E.SessionCount(), "unknown_hosts": k.E.Unknown, "mlock_failures": secmemFailures(), "pending_requests": k.PendingCount(), "audit_chain": chain})
	})
	mux.HandleFunc("GET /v1/secrets", func(w http.ResponseWriter, r *http.Request) {
		out := []agentSecret{}
		for _, m := range k.List() {
			a := agentSecret{Name: m.Name, Profile: m.Profile, Sign: m.Sign, Origins: m.Rule.AllowedOrigins, Methods: m.Rule.Methods, PathPrefixes: m.Rule.PathPrefixes}
			if a.Methods == nil {
				a.Methods = []string{}
			}
			if m.EnvVar != "" {
				a.EnvVars = append(a.EnvVars, m.EnvVar)
			}
			for _, p := range m.Parts {
				a.Parts = append(a.Parts, p.Name)
				if p.EnvVar != "" {
					a.EnvVars = append(a.EnvVars, p.EnvVar)
				}
			}
			for _, l := range m.Rule.Locations {
				a.Headers = append(a.Headers, l.Name+":"+l.Scheme)
			}
			out = append(out, a)
		}
		k.guarded(w, 200, out)
	})
	mux.HandleFunc("GET /v1/log", func(w http.ResponseWriter, r *http.Request) {
		n := 20
		if v := r.URL.Query().Get("n"); v != "" {
			if x, err := atoi(v); err == nil && x > 0 && x <= 100 {
				n = x
			}
		}
		b, _ := os.ReadFile(k.AuditPath())
		lines := strings.Split(strings.TrimSpace(string(b)), "\n")
		if len(lines) > n {
			lines = lines[len(lines)-n:]
		}
		evs := []json.RawMessage{}
		for _, l := range lines {
			if json.Valid([]byte(l)) {
				evs = append(evs, json.RawMessage(l))
			}
		}
		k.guarded(w, 200, evs)
	})
	mux.HandleFunc("POST /v1/requests", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Secret       string   `json:"secret"`
			Methods      []string `json:"methods"`
			PathPrefixes []string `json:"path_prefixes"`
			Reason       string   `json:"reason"`
			Client       string   `json:"client"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&in); err != nil {
			k.guarded(w, 400, map[string]string{"error": "requête illisible (champs : secret, methods, path_prefixes, reason, client)"})
			return
		}
		req, err := k.CreateRequest(in.Secret, in.Methods, in.PathPrefixes, in.Reason, in.Client)
		if err != nil {
			k.guarded(w, 400, map[string]string{"error": err.Error()})
			return
		}
		k.guarded(w, 200, req)
	})
	mux.HandleFunc("GET /v1/requests/{id}", func(w http.ResponseWriter, r *http.Request) {
		req, ok := k.GetRequest(r.PathValue("id"))
		if !ok {
			k.guarded(w, 404, map[string]string{"error": "demande inconnue"})
			return
		}
		k.guarded(w, 200, req)
	})
	k.registerAgentUse(mux, false)
	return limitBody(mux)
}

// limitBody borne tous les corps de requête (le routeur n'en lit aucun lui-même).
func limitBody(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 512<<10)
		h.ServeHTTP(w, r)
	})
}

// publicRequests : demandes d'accès par la voie publique, limitées par UID : le pair doit être identifié, au plus
// maxAgentReqUID demandes en attente par UID, l'UID est inscrit dans la demande (étiquette « client », vue par l'humain) et
// seul l'UID demandeur en relit l'état.
func (k *Core) publicRequests(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/requests", func(w http.ResponseWriter, r *http.Request) {
		p := peerOf(r)
		if !p.OK {
			k.logAgent(true, audit.Event{Result: "agent-denied", Method: r.Method, Reason: "POST /v1/requests : pair non identifié"})
			k.guarded(w, 403, map[string]string{"error": "pair non identifié"})
			return
		}
		var in struct {
			Secret       string   `json:"secret"`
			Methods      []string `json:"methods"`
			PathPrefixes []string `json:"path_prefixes"`
			Reason       string   `json:"reason"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&in); err != nil {
			k.guarded(w, 400, map[string]string{"error": "requête illisible (champs : secret, methods, path_prefixes, reason)"})
			return
		}
		// ordre des verrous : demandes puis état agent ; on ne tient jamais agent en appelant GetRequest
		k.as.mu.Lock()
		var mine []string
		for id, uid := range k.as.reqOwner {
			if uid == p.UID {
				mine = append(mine, id)
			}
		}
		k.as.mu.Unlock()
		pending := 0
		for _, id := range mine {
			if rq, ok := k.GetRequest(id); ok && rq.Status == "pending" {
				pending++
			} else {
				k.as.mu.Lock()
				delete(k.as.reqOwner, id)
				k.as.mu.Unlock()
			}
		}
		if pending >= maxAgentReqUID {
			k.logAgent(true, audit.Event{Peer: p.String(), Result: "agent-denied", Reason: "POST /v1/requests : trop de demandes en attente pour cet utilisateur"})
			k.guarded(w, 429, map[string]string{"error": fmt.Sprintf("%d demandes en attente au plus par utilisateur", maxAgentReqUID)})
			return
		}
		req, err := k.CreateRequest(in.Secret, in.Methods, in.PathPrefixes, in.Reason, fmt.Sprintf("uid=%d", p.UID))
		if err != nil {
			k.guarded(w, 400, map[string]string{"error": err.Error()})
			return
		}
		k.as.mu.Lock()
		if k.as.reqOwner == nil {
			k.as.reqOwner = map[string]int{}
		}
		if owner, taken := k.as.reqOwner[req.ID]; taken && owner != p.UID {
			k.as.mu.Unlock() // la même demande est déjà en attente pour un autre utilisateur : on ne la lui rattache pas
			k.guarded(w, 409, map[string]string{"error": "une demande identique est déjà en attente"})
			return
		}
		k.as.reqOwner[req.ID] = p.UID
		k.as.mu.Unlock()
		k.logAgent(false, audit.Event{Peer: p.String(), Result: "agent-call", Secret: cleanText(in.Secret, 200), Reason: "POST /v1/requests -> 200"})
		k.guarded(w, 200, req)
	})
	mux.HandleFunc("GET /v1/requests/{id}", func(w http.ResponseWriter, r *http.Request) {
		p := peerOf(r)
		k.as.mu.Lock()
		uid, mine := k.as.reqOwner[r.PathValue("id")]
		k.as.mu.Unlock()
		req, ok := k.GetRequest(r.PathValue("id"))
		if !ok || !mine || !p.OK || p.UID != uid {
			k.guarded(w, 404, map[string]string{"error": "demande inconnue"})
			return
		}
		k.guarded(w, 200, req)
	})
}

// registerPublicReads : les deux seules lectures de la voie publique, réduites au nécessaire pour lancer un processus.
func (k *Core) registerPublicReads(mux *http.ServeMux) {
	k.publicRequests(mux)
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) {
		k.guarded(w, 200, map[string]any{"locked": !k.Unlocked()})
	})
	mux.HandleFunc("GET /v1/secrets", func(w http.ResponseWriter, r *http.Request) {
		type pub struct {
			Name    string   `json:"name"`
			EnvVars []string `json:"env_vars,omitempty"`
		}
		out := []pub{}
		for _, m := range k.List() {
			p := pub{Name: m.Name}
			if m.EnvVar != "" {
				p.EnvVars = append(p.EnvVars, m.EnvVar)
			}
			for _, pt := range m.Parts {
				if pt.EnvVar != "" {
					p.EnvVars = append(p.EnvVars, pt.EnvVar)
				}
			}
			out = append(out, p)
		}
		k.guarded(w, 200, out)
	})
}

// onlyUIDs : si serve --agent-uid est posé, refuse (journalisé) tout pair hors de la liste, ou inconnu.
func (k *Core) onlyUIDs(h http.Handler) http.Handler {
	if len(k.AgentUIDs) == 0 {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := peerOf(r)
		ok := false
		for _, u := range k.AgentUIDs {
			if p.OK && p.UID == u {
				ok = true
			}
		}
		if !ok {
			k.logAgent(true, audit.Event{Peer: p.String(), Result: "agent-denied", Method: r.Method, Reason: "utilisateur hors de la liste --agent-uid"})
			k.guarded(w, 403, map[string]string{"error": "utilisateur non autorisé"})
			return
		}
		h.ServeHTTP(w, r)
	})
}
