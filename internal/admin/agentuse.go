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

const maxAgentTTL = 8 * time.Hour

type agentState struct {
	mu       sync.Mutex
	sessions map[string]bool
	winStart time.Time
	winCount int
	dropped  int
}

// AgentSession ouvre une session fermée, limitée aux secrets demandés (tous par défaut).
func (k *Core) AgentSession(req RunReq) (RunResp, error) {
	var out RunResp
	if !k.Unlocked() {
		return out, errors.New("coffre verrouillé : l'utilisateur doit le déverrouiller")
	}
	ttl := time.Hour
	if req.TTL != "" {
		d, err := time.ParseDuration(req.TTL)
		if err != nil || d <= 0 || d > maxAgentTTL {
			return out, errors.New("ttl entre 1s et 8h")
		}
		ttl = d
	}
	if len(req.AllowHosts) > 16 {
		return out, errors.New("allow_hosts : 16 au plus")
	}
	if err := cdp.ValidHosts(req.AllowHosts); err != nil {
		return out, errors.New("allow_hosts : hôte, hôte:port ou *.domaine attendu")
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
	s := k.E.NewSessionScoped(label, ttl, true, req.AllowHosts, uniq)
	k.as.mu.Lock()
	if k.as.sessions == nil {
		k.as.sessions = map[string]bool{}
	}
	k.as.sessions[s.ID] = true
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
	k.E.Audit.Record(audit.Event{Via: viaAgent, Session: s.ID, Result: "session", Reason: fmt.Sprintf("session fermée (%s), %d secret(s) : %s", label, len(uniq), cleanText(strings.Join(uniq, ","), 300))})
	return out, nil
}

// AgentEndSession révoque une session ouverte par la voie agent (jamais une autre).
func (k *Core) AgentEndSession(id string) bool {
	k.as.mu.Lock()
	ok := k.as.sessions[id]
	delete(k.as.sessions, id)
	k.as.mu.Unlock()
	if ok {
		k.E.Revoke(id)
		k.E.Audit.Record(audit.Event{Via: viaAgent, Session: id, Result: "session", Reason: "session révoquée"})
	}
	return ok
}

// logAgent journalise un appel de la voie agent (accepté ou refusé), sans corps ni valeur. Les refus de chemins
// d'administration sont plafonnés (30 lignes par minute, puis un résumé) pour qu'un client ne gonfle pas le journal.
func (k *Core) logAgent(denied bool, e audit.Event) {
	e.Via = viaAgent
	if denied {
		k.as.mu.Lock()
		now := time.Now()
		if now.Sub(k.as.winStart) > time.Minute {
			if k.as.dropped > 0 {
				k.E.Audit.Record(audit.Event{Via: viaAgent, Result: "agent-denied", Reason: fmt.Sprintf("%d refus supplémentaires non détaillés (plafond 30/min)", k.as.dropped)})
			}
			k.as.winStart, k.as.winCount, k.as.dropped = now, 0, 0
		}
		k.as.winCount++
		if k.as.winCount > 30 {
			k.as.dropped++
			k.as.mu.Unlock()
			return
		}
		k.as.mu.Unlock()
	}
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
func (k *Core) registerAgentUse(mux *http.ServeMux) {
	call := func(what string, w http.ResponseWriter, secrets string, code int, err error) {
		r := what + " -> " + fmt.Sprint(code)
		if err != nil {
			r += " : " + cleanText(err.Error(), 200)
		}
		k.logAgent(false, audit.Event{Result: "agent-call", Secret: cleanText(secrets, 300), Reason: r})
	}
	fail := func(w http.ResponseWriter, what, secrets string, err error) {
		call(what, w, secrets, 400, err)
		k.guarded(w, 400, map[string]string{"error": err.Error()})
	}
	mux.HandleFunc("POST /v1/run/session", func(w http.ResponseWriter, r *http.Request) {
		var req RunReq
		dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil {
			fail(w, "POST /v1/run/session", "", errors.New("requête illisible (champs : label, ttl, secrets, allow_hosts)"))
			return
		}
		resp, err := k.AgentSession(req)
		if err != nil {
			fail(w, "POST /v1/run/session", strings.Join(req.Secrets, ","), err)
			return
		}
		call("POST /v1/run/session", w, strings.Join(resp.Secrets, ","), 200, nil)
		k.guarded(w, 200, resp)
	})
	mux.HandleFunc("DELETE /v1/run/session/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !k.AgentEndSession(r.PathValue("id")) {
			k.logAgent(true, audit.Event{Result: "agent-denied", Reason: "DELETE /v1/run/session : session inconnue ou non ouverte par la voie agent"})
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
			fail(w, "POST /v1/exec", "", errors.New("requête illisible"))
			return
		}
		req.via = viaAgent
		names := strings.Join(append(append([]string(nil), req.Secrets...), req.StdinSecret), ",")
		resp, err := k.Exec(req)
		if err != nil {
			fail(w, "POST /v1/exec", names, err)
			return
		}
		call("POST /v1/exec", w, names, 200, nil)
		k.guarded(w, 200, resp) // dernier filet : une réponse qui contiendrait encore une valeur est bloquée
	})
	mux.HandleFunc("POST /v1/fill", func(w http.ResponseWriter, r *http.Request) {
		var req FillReq
		dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil {
			fail(w, "POST /v1/fill", "", errors.New("requête illisible"))
			return
		}
		req.via = viaAgent
		resp, err := k.Fill(req)
		if err != nil {
			fail(w, "POST /v1/fill", req.Secret, err)
			return
		}
		call("POST /v1/fill", w, req.Secret, 200, nil)
		k.guarded(w, 200, resp)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		code := 404
		if adminLike(r.URL.Path) {
			code = 403
		}
		k.logAgent(true, audit.Event{Result: "agent-denied", Method: r.Method, Reason: fmt.Sprintf("%s %s -> %d (hors de la voie agent)", r.Method, cleanText(r.URL.Path, 120), code)})
		k.guarded(w, code, map[string]string{"error": "non disponible par agent.sock"})
	})
}
