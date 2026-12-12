package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/agentproto/consigne/internal/audit"
	"github.com/agentproto/consigne/internal/cdp"
)

// Voie « agent » : sur agent.sock, en plus de la lecture et des demandes d'accès, un agent peut UNIQUEMENT
//   - ouvrir une session de faux jetons (POST /v1/run/session) et la fermer (DELETE /v1/run/session/{id}) ;
//   - exécuter une commande avec un secret substitué (POST /v1/exec) ;
//   - remplir un champ de page avec un secret (POST /v1/fill),
//
// et seulement dans les limites que la règle de chaque secret autorise déjà (origines, liste blanche exec-allow,
// fill-allow-host). Ni ajout, ni modification, ni suppression, ni décision, ni lecture de valeur, ni verrouillage.
// Tout appel est journalisé avec la voie « agent », sans valeur.

const viaAgent = "agent"

// RunReq : demande de session de faux jetons.
type RunReq struct {
	Label      string   `json:"label,omitempty"`
	TTL        string   `json:"ttl,omitempty"`
	Secrets    []string `json:"secrets,omitempty"`     // vide = tous les secrets existants
	AllowHosts []string `json:"allow_hosts,omitempty"` // exceptions de la session fermée (tunnel aveugle, sans secret)
}

// RunEnv : une variable d'environnement de faux jeton.
type RunEnv struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// RunResp : tout ce qu'il faut pour lancer un processus derrière le proxy. Les valeurs sont de FAUX jetons.
type RunResp struct {
	SessionID string   `json:"session_id"`
	Expires   string   `json:"expires"`
	Listen    string   `json:"listen"`
	CAPEM     string   `json:"ca_pem"`
	Env       []RunEnv `json:"env"`
	Secrets   []string `json:"secrets"`
}

const (
	maxAgentTTL      = 8 * time.Hour
	defaultAgentTTL  = time.Hour
	maxAgentSessions = 32
	maxAgentPerUID   = 8
	maxAgentReqUID   = 5
	maxAgentBusy     = 4
	agentMaxExec     = 60 * time.Second
)

type agentSess struct {
	exp  time.Time
	peer Peer
}

type agentState struct {
	mu       sync.Mutex
	sessions map[string]agentSess
	busy     int
	reqOwner map[string]int // demande d'accès -> UID du demandeur (voie publique)
	denied   rateWin        // refus : 30/min
	calls    rateWin        // appels acceptés : 120/min
}

// rateWin : fenêtre d'une minute au-delà d'un plafond, les lignes sont résumées plutôt qu'écrites une à une.
type rateWin struct {
	start   time.Time
	count   int
	dropped int
}

// dropAgentSessions oublie des sessions agent révoquées (suppression d'un secret) : la place est libérée.
func (k *Core) dropAgentSessions(ids []string) {
	k.as.mu.Lock()
	for _, id := range ids {
		delete(k.as.sessions, id)
	}
	k.as.mu.Unlock()
}

func (k *Core) acquireAgentSlot() bool {
	k.as.mu.Lock()
	defer k.as.mu.Unlock()
	if k.as.busy >= maxAgentBusy {
		return false
	}
	k.as.busy++
	return true
}

func (k *Core) releaseAgentSlot() { k.as.mu.Lock(); k.as.busy--; k.as.mu.Unlock() }

// AgentSession ouvre une session fermée, limitée aux secrets demandés (tous par défaut).
func (k *Core) AgentSession(req RunReq) (RunResp, error) { return k.agentSession(req, Peer{}) }

func (k *Core) agentSession(req RunReq, peer Peer) (RunResp, error) {
	var out RunResp
	if !k.Unlocked() {
		return out, errors.New("coffre verrouillé : l'utilisateur doit le déverrouiller")
	}
	// Les paramètres viennent de l'humain (serve --agent-max-ttl, --agent-allow-host), pas de l'appelant : l'appelant
	// peut seulement demander moins.
	maxTTL := k.AgentMaxTTL
	if maxTTL <= 0 {
		maxTTL = defaultAgentTTL
	}
	if maxTTL > maxAgentTTL {
		maxTTL = maxAgentTTL
	}
	ttl := maxTTL
	if req.TTL != "" {
		d, err := time.ParseDuration(req.TTL)
		if err != nil || d <= 0 || d > maxTTL {
			return out, fmt.Errorf("ttl entre 1s et %s (plafond fixé par l'humain)", maxTTL)
		}
		ttl = d
	}
	if len(req.AllowHosts) > 16 {
		return out, errors.New("allow_hosts : 16 au plus")
	}
	if err := cdp.ValidHosts(req.AllowHosts); err != nil {
		return out, errors.New("allow_hosts : hôte, hôte:port ou *.domaine attendu")
	}
	for _, h := range req.AllowHosts {
		if !contains(k.AgentAllowHosts, h) {
			return out, errors.New("allow_hosts : « " + cleanText(h, 80) + " » n'est pas dans la liste fixée par l'humain (serve --agent-allow-host)")
		}
	}
	k.as.mu.Lock()
	now := time.Now()
	for id, as := range k.as.sessions {
		if now.After(as.exp) {
			delete(k.as.sessions, id)
		}
	}
	full := len(k.as.sessions) >= maxAgentSessions
	mine := 0
	for _, as := range k.as.sessions {
		if peer.OK && as.peer.OK && as.peer.UID == peer.UID {
			mine++
		}
	}
	k.as.mu.Unlock()
	if peer.OK && mine >= maxAgentPerUID {
		return out, fmt.Errorf("trop de sessions ouvertes par cet utilisateur (%d au plus)", maxAgentPerUID)
	}
	if full {
		return out, fmt.Errorf("trop de sessions agent ouvertes (%d au plus) : fermez-en une", maxAgentSessions)
	}
	label := cleanText(req.Label, 64)
	metas := k.List()
	byName := map[string]int{}
	for i, m := range metas {
		byName[m.Name] = i
	}
	names := append([]string(nil), req.Secrets...)
	if len(names) == 0 {
		for _, m := range metas {
			names = append(names, m.Name)
		}
	}
	seen := map[string]bool{}
	var uniq []string
	for _, n := range names {
		i, ok := byName[n]
		if !ok {
			return out, errors.New("secret inconnu : " + cleanText(n, 80))
		}
		_ = i
		if !seen[n] {
			seen[n] = true
			uniq = append(uniq, n)
		}
	}
	sort.Strings(uniq)
	if uniq == nil {
		uniq = []string{} // portée explicite vide : aucun secret
	}
	ids := []string{}
	for _, n := range uniq {
		ids = append(ids, metas[byName[n]].ID) // portée par identifiant stable : un secret supprimé puis recréé n'en hérite pas
	}
	s := k.E.NewSessionScoped(label, ttl, true, req.AllowHosts, ids)
	k.E.SetStrict(s.ID) // tunnels aveugles : pas d'adresses privées ni de lien local
	k.as.mu.Lock()
	if k.as.sessions == nil {
		k.as.sessions = map[string]agentSess{}
	}
	k.as.sessions[s.ID] = agentSess{s.Expires, peer}
	k.as.mu.Unlock()
	out = RunResp{SessionID: s.ID, Expires: s.Expires.Format(time.RFC3339), Listen: k.Listen, CAPEM: k.CAPEM(), Secrets: uniq, Env: []RunEnv{}}
	for _, n := range uniq {
		m := metas[byName[n]]
		if m.EnvVar != "" {
			out.Env = append(out.Env, RunEnv{m.EnvVar, m.Fake})
		}
		for _, pt := range m.Parts {
			if pt.EnvVar != "" {
				out.Env = append(out.Env, RunEnv{pt.EnvVar, pt.Fake})
			}
		}
	}
	k.E.Audit.Record(audit.Event{Via: viaAgent, Peer: peer.String(), Session: s.ID, Result: "session", Reason: fmt.Sprintf("session fermée (%s), %d secret(s) : %s", label, len(uniq), cleanText(strings.Join(uniq, ","), 300))})
	return out, nil
}

// AgentEndSession révoque une session ouverte par la voie agent (jamais une autre).
func (k *Core) AgentEndSession(id string) bool { return k.agentEnd(id, Peer{}) }

func (k *Core) agentEnd(id string, peer Peer) bool {
	k.as.mu.Lock()
	as, ok := k.as.sessions[id]
	if ok && as.peer.OK && (!peer.OK || as.peer.UID != peer.UID) {
		ok = false // une session ne se ferme que par l'utilisateur qui l'a ouverte
	}
	if ok {
		delete(k.as.sessions, id)
	}
	k.as.mu.Unlock()
	if ok {
		k.E.Revoke(id)
		k.E.Audit.Record(audit.Event{Via: viaAgent, Session: id, Result: "session", Reason: "session révoquée"})
	}
	return ok
}

// logAgent journalise un appel de la voie agent (accepté ou refusé), sans corps ni valeur. Les refus sont plafonnés
// à 30 lignes par minute et les appels à 120, puis résumés, pour qu'un client ne gonfle pas le journal.
func (k *Core) logAgent(denied bool, e audit.Event) {
	e.Via = viaAgent
	max, w, what := 120, &k.as.calls, "appels"
	if denied {
		max, w, what = 30, &k.as.denied, "refus"
	}
	k.as.mu.Lock()
	now := time.Now()
	if now.Sub(w.start) > time.Minute {
		if w.dropped > 0 {
			k.E.Audit.Record(audit.Event{Via: viaAgent, Result: "agent-denied", Reason: fmt.Sprintf("%d %s supplémentaires non détaillés (plafond %d/min)", w.dropped, what, max)})
		}
		*w = rateWin{start: now}
	}
	w.count++
	if w.count > max {
		w.dropped++
		k.as.mu.Unlock()
		return
	}
	k.as.mu.Unlock()
	k.E.Audit.Record(e)
}

func adminLike(path string) bool {
	for _, p := range []string{"/v1/secrets", "/v1/import", "/v1/unlock", "/v1/lock", "/v1/seal-key", "/v1/sessions", "/v1/ca.pem"} {
		if path == p || strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	return strings.HasPrefix(path, "/v1/requests/") && (strings.HasSuffix(path, "/approve") || strings.HasSuffix(path, "/deny"))
}

// registerAgentUse ajoute à la voie agent : session de faux jetons, exec, fill, et le refus journalisé du reste.
func (k *Core) registerAgentUse(mux *http.ServeMux, public bool) {
	call := func(what string, r *http.Request, secrets string, code int, err error) {
		reason := what + " -> " + fmt.Sprint(code)
		if err != nil {
			reason += " : " + cleanText(err.Error(), 200)
		}
		k.logAgent(false, audit.Event{Peer: peerOf(r).String(), Result: "agent-call", Secret: cleanText(secrets, 300), Reason: reason})
	}
	fail := func(w http.ResponseWriter, r *http.Request, what, secrets string, err error) {
		call(what, r, secrets, 400, err)
		k.guarded(w, 400, map[string]string{"error": err.Error()})
	}
	mux.HandleFunc("POST /v1/run/session", func(w http.ResponseWriter, r *http.Request) {
		var req RunReq
		dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil {
			fail(w, r, "POST /v1/run/session", "", errors.New("requête illisible (champs : label, ttl, secrets, allow_hosts)"))
			return
		}
		resp, err := k.agentSession(req, peerOf(r))
		if err != nil {
			fail(w, r, "POST /v1/run/session", strings.Join(req.Secrets, ","), err)
			return
		}
		call("POST /v1/run/session", r, strings.Join(resp.Secrets, ","), 200, nil)
		k.guarded(w, 200, resp)
	})
	mux.HandleFunc("DELETE /v1/run/session/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !k.agentEnd(r.PathValue("id"), peerOf(r)) {
			k.logAgent(true, audit.Event{Peer: peerOf(r).String(), Result: "agent-denied", Reason: "DELETE /v1/run/session : session inconnue ou non ouverte par la voie agent"})
			k.guarded(w, 404, map[string]string{"error": "session inconnue"})
			return
		}
		k.guarded(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /v1/exec", func(w http.ResponseWriter, r *http.Request) {
		var req ExecReq
		dec := json.NewDecoder(io.LimitReader(r.Body, 256<<10))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil {
			fail(w, r, "POST /v1/exec", "", errors.New("requête illisible"))
			return
		}
		req.via = viaAgent
		names := strings.Join(append(append([]string(nil), req.Secrets...), req.StdinSecret), ",")
		resp, err := k.Exec(req)
		if err != nil {
			fail(w, r, "POST /v1/exec", names, err)
			return
		}
		call("POST /v1/exec", r, names, 200, nil)
		k.guarded(w, 200, resp) // dernier filet : une réponse qui contiendrait encore une valeur est bloquée
	})
	mux.HandleFunc("POST /v1/fill", func(w http.ResponseWriter, r *http.Request) {
		var req FillReq
		dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil {
			fail(w, r, "POST /v1/fill", "", errors.New("requête illisible"))
			return
		}
		req.via = viaAgent
		resp, err := k.Fill(req)
		if err != nil {
			fail(w, r, "POST /v1/fill", req.Secret, err)
			return
		}
		call("POST /v1/fill", r, req.Secret, 200, nil)
		k.guarded(w, 200, resp)
	})
	if public {
		k.registerPublicReads(mux)
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		code := 404
		if adminLike(r.URL.Path) {
			code = 403
		}
		k.logAgent(true, audit.Event{Peer: peerOf(r).String(), Result: "agent-denied", Method: r.Method, Reason: fmt.Sprintf("%s %s -> %d (hors de la voie agent)", r.Method, cleanText(r.URL.Path, 120), code)})
		k.guarded(w, code, map[string]string{"error": "non disponible par agent.sock"})
	})
}
