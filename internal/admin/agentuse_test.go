package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/agentproto/consigne/internal/engine"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func agentDo(k *Core, method, path, body string) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	k.AgentHandler().ServeHTTP(rr, req)
	return rr
}

func TestAgentRouteRefusesAdministration(t *testing.T) {
	k := newCore(t)
	if _, err := k.AddOpts("keep", []byte("0123456789abcdef"), rule0, AddOpts{}); err != nil {
		t.Fatal(err)
	}
	before := len(k.List())
	cases := []struct {
		m, p string
		code int
	}{
		{"POST", "/v1/secrets/new", 403}, {"PUT", "/v1/secrets/keep/rule", 403}, {"POST", "/v1/secrets/keep/rename?to=x", 403},
		{"POST", "/v1/secrets/keep/rotate", 403}, {"DELETE", "/v1/secrets/keep", 403}, {"POST", "/v1/import/x", 403},
		{"POST", "/v1/requests/req_0123456789/approve", 403}, {"POST", "/v1/requests/req_0123456789/deny", 403},
		{"POST", "/v1/unlock", 403}, {"POST", "/v1/lock", 403}, {"GET", "/v1/seal-key", 403}, {"POST", "/v1/sessions", 403},
		{"GET", "/v1/ca.pem", 403}, {"GET", "/v1/profiles", 404}, {"POST", "/v1/profile", 404}, {"GET", "/nimporte", 404},
	}
	for _, c := range cases {
		rr := agentDo(k, c.m, c.p, `{"x":1}`)
		if rr.Code != c.code {
			t.Errorf("%s %s : %d, attendu %d", c.m, c.p, rr.Code, c.code)
		}
	}
	if len(k.List()) != before || !k.Unlocked() {
		t.Fatal("état modifié par la voie agent")
	}
	log := logBuf.String()
	if !strings.Contains(log, `"via":"agent"`) || !strings.Contains(log, "agent-denied") || !strings.Contains(log, "DELETE /v1/secrets/keep -") {
		t.Fatalf("refus non journalisés : %s", log)
	}
	if strings.Contains(log, "0123456789abcdef") {
		t.Fatal("valeur au journal")
	}
}

func TestAgentDenialLogCapped(t *testing.T) {
	k := newCore(t)
	for i := 0; i < 100; i++ {
		agentDo(k, "POST", "/v1/secrets/x", "")
	}
	if n := strings.Count(logBuf.String(), "agent-denied"); n > 31 {
		t.Fatalf("journal non plafonné : %d", n)
	}
}

func TestAgentSessionScopedAndClosed(t *testing.T) {
	k := newCore(t)
	k.Listen = "127.0.0.1:1"
	if _, err := k.AddOpts("svc/a/test", []byte("0123456789abcdef"), rule0, AddOpts{Env: "SVC_A"}); err != nil {
		t.Fatal(err)
	}
	if _, err := k.AddOpts("svc/b/test", []byte("fedcba9876543210"), rule0, AddOpts{Env: "SVC_B"}); err != nil {
		t.Fatal(err)
	}
	rr := agentDo(k, "POST", "/v1/run/session", `{"label":"t","secrets":["svc/a/test"]}`)
	if rr.Code != 200 {
		t.Fatalf("%d %s", rr.Code, rr.Body)
	}
	var out RunResp
	json.Unmarshal(rr.Body.Bytes(), &out)
	if len(out.Env) != 1 || out.Env[0].Name != "SVC_A" || !strings.HasPrefix(out.SessionID, "sess_") || out.Listen != "127.0.0.1:1" || out.CAPEM == "" {
		t.Fatalf("%+v", out)
	}
	if strings.Contains(rr.Body.String(), "0123456789abcdef") {
		t.Fatal("valeur dans la réponse")
	}
	s := k.E.SessionCount()
	if s != 1 {
		t.Fatal("session non créée")
	}
	if rr := agentDo(k, "POST", "/v1/run/session", `{"secrets":["nope"]}`); rr.Code != 400 {
		t.Fatalf("secret inconnu : %d", rr.Code)
	}
	if rr := agentDo(k, "POST", "/v1/run/session", `{"open":true}`); rr.Code != 400 {
		t.Fatalf("champ inconnu accepté : %d", rr.Code)
	}
	if rr := agentDo(k, "POST", "/v1/run/session", `{"ttl":"48h"}`); rr.Code != 400 {
		t.Fatalf("ttl trop long : %d", rr.Code)
	}
	if rr := agentDo(k, "POST", "/v1/run/session", `{"allow_hosts":["*"]}`); rr.Code != 400 {
		t.Fatalf("joker seul accepté : %d", rr.Code)
	}
	// une session d'administration ne se révoque pas par la voie agent
	adm := k.E.NewSession("adm", 3600e9)
	if rr := agentDo(k, "DELETE", "/v1/run/session/"+adm.ID, ""); rr.Code != 404 || !k.E.SessionOK(adm.ID) {
		t.Fatal("session d'administration révoquée par la voie agent")
	}
	if rr := agentDo(k, "DELETE", "/v1/run/session/"+out.SessionID, ""); rr.Code != 200 || k.E.SessionOK(out.SessionID) {
		t.Fatal("session agent non révoquée")
	}
	log := logBuf.String()
	if !strings.Contains(log, `"via":"agent"`) || !strings.Contains(log, `"result":"session"`) || !strings.Contains(log, "agent-call") {
		t.Fatalf("journal : %s", log)
	}
}

func TestAgentExecAndFill(t *testing.T) {
	echo := lookEcho(t)
	k := newCore(t)
	r := rule0
	r.ExecArgv = true
	r.ExecAllow = []string{echo + ":hi {SECRET}"}
	val := "valeur-secrete-agent"
	if _, err := k.AddOpts("acct/pwd", []byte(val), r, AddOpts{}); err != nil {
		t.Fatal(err)
	}
	if _, err := k.AddOpts("acct/closed", []byte("autre-valeur-1234"), rule0, AddOpts{}); err != nil {
		t.Fatal(err)
	}
	post := func(p string, v any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(v)
		return agentDo(k, "POST", p, string(b))
	}
	// accepté, sortie filtrée, journal avec la voie agent
	rr := post("/v1/exec", ExecReq{Secrets: []string{"acct/pwd"}, Argv: []string{echo, "hi", "{acct/pwd}"}})
	if rr.Code != 200 || strings.Contains(rr.Body.String(), "secrete") || !strings.Contains(rr.Body.String(), "hi ***") {
		t.Fatalf("%d %s", rr.Code, rr.Body)
	}
	// refus : hors liste blanche, secret sans liste blanche, champ inconnu
	if rr := post("/v1/exec", ExecReq{Secrets: []string{"acct/pwd"}, Argv: []string{echo, "autre", "{acct/pwd}"}}); rr.Code != 400 {
		t.Fatalf("préfixe : %d", rr.Code)
	}
	if rr := post("/v1/exec", ExecReq{Secrets: []string{"acct/closed"}, Argv: []string{echo, "hi", "{acct/closed}"}}); rr.Code != 400 {
		t.Fatalf("sans liste blanche : %d", rr.Code)
	}
	if rr := agentDo(k, "POST", "/v1/exec", `{"secrets":["acct/pwd"],"argv":["x"],"via":""}`); rr.Code != 400 {
		t.Fatalf("champ inconnu : %d", rr.Code)
	}
	// fill : refus faute d'hôte autorisé
	if rr := post("/v1/fill", FillReq{Secret: "acct/pwd", CDP: "http://127.0.0.1:1", Selector: "input"}); rr.Code != 400 || strings.Contains(rr.Body.String(), "secrete") {
		t.Fatalf("fill : %d %s", rr.Code, rr.Body)
	}
	// aucune lecture de valeur ni extension de règle par cette voie
	for _, p := range []string{"/v1/secrets/acct/pwd", "/v1/secrets/acct%2Fpwd/rule", "/v1/secrets/acct%2Fpwd/rotate"} {
		for _, m := range []string{"GET", "PUT", "POST", "DELETE"} {
			if rr := agentDo(k, m, p, `{}`); rr.Code == 200 && m != "GET" {
				t.Errorf("%s %s accepté", m, p)
			}
		}
	}
	if got := k.ListPrefix("acct/pwd")[0].Rule; len(got.ExecAllow) != 1 || len(got.Methods) != 1 {
		t.Fatalf("règle modifiée : %+v", got)
	}
	log := logBuf.String()
	for _, w := range []string{`"via":"agent"`, `"result":"exec"`, `"result":"exec-denied"`, `"result":"fill-denied"`, "agent-call"} {
		if !strings.Contains(log, w) {
			t.Errorf("journal sans %s", w)
		}
	}
	if strings.Contains(log, "secrete") || strings.Contains(log, "autre-valeur") {
		t.Fatal("valeur au journal")
	}
}

func TestAgentSockPublicMode(t *testing.T) {
	k := newCore(t)
	k.AgentSockDir = k.Dir + ".pub"
	defer os.RemoveAll(k.AgentSockDir)
	l, err := k.ServePublicAgentSocket()
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	st, _ := os.Stat(k.AgentSockDir)
	ss, _ := os.Stat(k.PublicSockPath())
	if st.Mode().Perm() != 0o711 || ss.Mode().Perm() != 0o666 {
		t.Fatalf("droits %v %v", st.Mode().Perm(), ss.Mode().Perm())
	}
	if ents, _ := os.ReadDir(k.AgentSockDir); len(ents) != 1 {
		t.Fatal("le dossier public doit contenir seulement agent.sock")
	}
	if _, err := os.Lstat(k.Dir + "/agent.sock"); err == nil {
		t.Fatal("socket privé créé sans ServeAgentSocket")
	}
	// un vrai appel par le socket : le pair est identifié (UID) et la route publique répond
	cl := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", k.PublicSockPath())
	}}}
	resp, err := cl.Get("http://x/v1/status")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("status public : %v %v", err, resp)
	}
	resp.Body.Close()
	resp, _ = cl.Post("http://x/v1/run/session", "application/json", strings.NewReader(`{}`))
	resp.Body.Close()
	if !strings.Contains(logBuf.String(), fmt.Sprintf("uid=%d", os.Getuid())) {
		t.Fatalf("pair non journalisé : %s", logBuf.String())
	}
}

func TestPublicDirSafety(t *testing.T) {
	base := t.TempDir()
	state := filepath.Join(base, "state")
	os.Mkdir(state, 0o700)
	// lien symbolique refusé
	target := filepath.Join(base, "cible")
	os.Mkdir(target, 0o700)
	link := filepath.Join(base, "lien")
	os.Symlink(target, link)
	if err := prepareSockDir(link, state); err == nil {
		t.Fatal("lien symbolique accepté")
	}
	if st, _ := os.Stat(target); st.Mode().Perm() != 0o700 {
		t.Fatal("la cible du lien a été modifiée")
	}
	// parent inscriptible par tous (sans sticky) refusé
	open := filepath.Join(base, "ouvert")
	os.Mkdir(open, 0o700)
	os.Chmod(open, 0o777)
	if err := prepareSockDir(filepath.Join(open, "pub"), state); err == nil {
		t.Fatal("parent inscriptible accepté")
	}
	// grand-parent inscriptible par tous : refusé aussi (le dossier pourrait être renommé)
	gp := filepath.Join(base, "gp")
	os.MkdirAll(filepath.Join(gp, "sous"), 0o700)
	os.Chmod(gp, 0o777)
	if err := prepareSockDir(filepath.Join(gp, "sous", "pub"), state); err == nil {
		t.Fatal("ancêtre inscriptible accepté")
	}
	// dossier d'état refusé, relatif refusé, contenu étranger refusé
	if err := prepareSockDir(state, state); err == nil {
		t.Fatal("dossier d'état accepté")
	}
	if err := prepareSockDir("pub", state); err == nil {
		t.Fatal("chemin relatif accepté")
	}
	pub := filepath.Join(base, "pub")
	if err := prepareSockDir(pub, state); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(pub); st.Mode().Perm() != 0o711 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	os.WriteFile(filepath.Join(pub, "intrus"), nil, 0o600)
	if err := prepareSockDir(pub, state); err == nil {
		t.Fatal("fichier étranger accepté")
	}
}

// Liste blanche stricte : la voie publique ne sert ni journal, ni demandes, ni règles ; seules les routes prévues répondent.
func TestPublicHandlerWhitelist(t *testing.T) {
	k := newCore(t)
	k.AddOpts("keep", []byte("0123456789abcdef"), rule0, AddOpts{Env: "KEEP"})
	do := func(m, p, body string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		k.PublicAgentHandler().ServeHTTP(rr, httptest.NewRequest(m, p, strings.NewReader(body)))
		return rr
	}
	for _, c := range []struct{ m, p string }{{"GET", "/v1/log"}, {"GET", "/v1/log?n=100"}, {"GET", "/v1/requests/x"}, {"POST", "/v1/requests"}, {"GET", "/v1/requests"}, {"GET", "/v1/sessions"}, {"GET", "/v1/ca.pem"}, {"GET", "/"}, {"GET", "/v1/secrets/keep"}} {
		if rr := do(c.m, c.p, `{}`); rr.Code != 403 && rr.Code != 404 {
			t.Errorf("%s %s : %d", c.m, c.p, rr.Code)
		}
	}
	rr := do("GET", "/v1/secrets", "")
	if rr.Code != 200 || strings.Contains(rr.Body.String(), "origins") || strings.Contains(rr.Body.String(), "path_prefixes") || !strings.Contains(rr.Body.String(), "KEEP") {
		t.Fatalf("liste publique : %d %s", rr.Code, rr.Body)
	}
	if rr := do("GET", "/v1/status", ""); rr.Code != 200 || strings.Contains(rr.Body.String(), "audit_chain") {
		t.Fatalf("état public : %s", rr.Body)
	}
}

// Les identifiants de session ne sont jamais écrits en clair au journal.
func TestSessionIDNeverInJournal(t *testing.T) {
	k := newCore(t)
	k.AddOpts("svc/a", []byte("0123456789abcdef"), rule0, AddOpts{})
	rr := agentDo(k, "POST", "/v1/run/session", `{}`)
	var out RunResp
	json.Unmarshal(rr.Body.Bytes(), &out)
	if out.SessionID == "" {
		t.Fatal(rr.Body)
	}
	agentDo(k, "DELETE", "/v1/run/session/"+out.SessionID, "")
	if strings.Contains(logBuf.String(), out.SessionID) || strings.Contains(logBuf.String(), "sess_") {
		t.Fatalf("identifiant de session en clair : %s", logBuf.String())
	}
	if !strings.Contains(logBuf.String(), `"session":"h:`) {
		t.Fatal("empreinte de session absente")
	}
}

func TestAgentSessionCaps(t *testing.T) {
	k := newCore(t)
	k.AddOpts("svc/a", []byte("0123456789abcdef"), rule0, AddOpts{})
	// ttl plafonné par l'humain (1 h par défaut), allow_hosts seulement dans la liste de l'humain
	if rr := agentDo(k, "POST", "/v1/run/session", `{"ttl":"2h"}`); rr.Code != 400 {
		t.Fatalf("ttl au-delà du plafond : %d", rr.Code)
	}
	if rr := agentDo(k, "POST", "/v1/run/session", `{"allow_hosts":["example.org"]}`); rr.Code != 400 {
		t.Fatalf("allow_hosts hors liste : %d", rr.Code)
	}
	k.AgentAllowHosts = []string{"example.org"}
	k.AgentMaxTTL = 2 * time.Hour
	if rr := agentDo(k, "POST", "/v1/run/session", `{"ttl":"2h","allow_hosts":["example.org"]}`); rr.Code != 200 {
		t.Fatalf("liste de l'humain : %d %s", rr.Code, rr.Body)
	}
	// sessions plafonnées
	for i := 0; i < maxAgentSessions+2; i++ {
		agentDo(k, "POST", "/v1/run/session", `{}`)
	}
	if rr := agentDo(k, "POST", "/v1/run/session", `{}`); rr.Code != 400 || !strings.Contains(rr.Body.String(), "trop de sessions") {
		t.Fatalf("plafond de sessions : %d %s", rr.Code, rr.Body)
	}
	if n := k.E.SessionCount(); n > maxAgentSessions {
		t.Fatalf("%d sessions", n)
	}
	// verrouiller révoque les sessions agent
	k.Lock()
	if k.E.SessionCount() != 0 {
		t.Fatal("sessions agent survivantes après lock")
	}
}

// Un secret supprimé puis recréé sous le même nom n'hérite pas des sessions ; un renommage les garde.
func TestSessionScopeSurvivesRenameNotRecreate(t *testing.T) {
	k := newCore(t)
	k.AddOpts("svc/a", []byte("0123456789abcdef"), rule0, AddOpts{})
	rr := agentDo(k, "POST", "/v1/run/session", `{"secrets":["svc/a"]}`)
	var out RunResp
	json.Unmarshal(rr.Body.Bytes(), &out)
	if err := k.Rename("svc/a", "svc/old"); err != nil {
		t.Fatal(err)
	}
	k.AddOpts("svc/a", []byte("fedcba9876543210"), rule0, AddOpts{})
	for _, m := range k.List() {
		if m.Name == "svc/a" && m.ID == k.ListPrefix("svc/old")[0].ID {
			t.Fatal("identifiant réutilisé")
		}
	}
	if err := k.Remove("svc/old"); err != nil {
		t.Fatal(err)
	}
	if k.E.SessionOK(out.SessionID) {
		t.Fatal("session portant un secret supprimé encore valide")
	}
}

// Les garde-fous de la règle s'appliquent à l'identique par agent.sock : exec-argv, empreinte, point CDP fixé.
func TestAgentRouteKeepsRuleGuards(t *testing.T) {
	echo := lookEcho(t)
	k := newCore(t)
	post := func(p string, v any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(v)
		return agentDo(k, "POST", p, string(b))
	}
	// exec : sans exec-argv, {NOM} dans les arguments est refusé ; avec une mauvaise empreinte aussi
	r := rule0
	r.ExecAllow = []string{echo + ":hi {SECRET}"}
	k.AddOpts("noargv", []byte("valeur-assez-longue"), r, AddOpts{})
	if rr := post("/v1/exec", ExecReq{Secrets: []string{"noargv"}, Argv: []string{echo, "hi", "{noargv}"}}); rr.Code != 400 || !strings.Contains(rr.Body.String(), "exec-argv") {
		t.Fatalf("exec-argv : %d %s", rr.Code, rr.Body)
	}
	rp := rule0
	rp.ExecArgv = true
	rp.ExecAllow = []string{realPath(echo) + "@sha256=" + strings.Repeat("0", 64) + ":hi {SECRET}"}
	k.AddOpts("badpin", []byte("valeur-assez-longue"), rp, AddOpts{})
	if rr := post("/v1/exec", ExecReq{Secrets: []string{"badpin"}, Argv: []string{echo, "hi", "{badpin}"}}); rr.Code != 400 || !strings.Contains(rr.Body.String(), "empreinte") {
		t.Fatalf("empreinte : %d %s", rr.Code, rr.Body)
	}
	// fill : la règle fixe le point CDP ; un autre point choisi par l'appelant est refusé, avant toute connexion
	rf := rule0
	rf.FillAllowHosts = []string{"127.0.0.1:8080"}
	rf.FillCDP = []string{"http://127.0.0.1:9"}
	k.AddOpts("fixed", []byte("valeur-assez-longue"), rf, AddOpts{})
	rr := post("/v1/fill", FillReq{Secret: "fixed", CDP: "http://127.0.0.1:12345", Selector: "input"})
	if rr.Code != 400 || !strings.Contains(rr.Body.String(), "fill-cdp") {
		t.Fatalf("point CDP choisi par l'appelant : %d %s", rr.Code, rr.Body)
	}
	// sans point fourni : celui de la règle est utilisé (ici injoignable : erreur de connexion, pas de refus de règle)
	rr = post("/v1/fill", FillReq{Secret: "fixed", Selector: "input"})
	if rr.Code != 400 || strings.Contains(rr.Body.String(), "fill-cdp") || !strings.Contains(rr.Body.String(), "injoignable") {
		t.Fatalf("point de la règle : %d %s", rr.Code, rr.Body)
	}
	// la voie agent ne peut ni poser fill-cdp-any ni élargir la règle
	for _, path := range []string{"/v1/secrets/fixed/rule?widen=1", "/v1/secrets/fixed"} {
		if rr := agentDo(k, "PUT", path, `{"fill_cdp_any":true}`); rr.Code != 403 {
			t.Errorf("PUT %s : %d", path, rr.Code)
		}
	}
	if got := k.ListPrefix("fixed")[0].Rule; got.FillCDPAny || len(got.FillCDP) != 1 {
		t.Fatalf("règle modifiée : %+v", got)
	}
}

// Voie agent : arguments exacts imposés par la règle ; cible CDP fixée imposée pour fill.
func TestAgentRequiresExactArgsAndFixedCDP(t *testing.T) {
	echo := lookEcho(t)
	k := newCore(t)
	r := rule0
	r.ExecArgv = true
	r.ExecAllow = []string{echo + ":hi"} // préfixe : arguments libres ensuite
	k.AddOpts("open", []byte("valeur-assez-longue"), r, AddOpts{})
	post := func(p string, v any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(v)
		return agentDo(k, "POST", p, string(b))
	}
	rr := post("/v1/exec", ExecReq{Secrets: []string{"open"}, Argv: []string{echo, "hi", "{open}", "--unix-socket", "x"}})
	if rr.Code != 400 || !strings.Contains(rr.Body.String(), "arguments exacts") {
		t.Fatalf("arguments libres : %d %s", rr.Code, rr.Body)
	}
	// l'administration (sans voie agent) accepte toujours la même règle
	if _, err := k.Exec(ExecReq{Secrets: []string{"open"}, Argv: []string{echo, "hi", "{open}", "x"}}); err != nil {
		t.Fatal(err)
	}
	rf := rule0
	rf.FillAllowHosts = []string{"127.0.0.1:8080"}
	k.AddOpts("nocdp", []byte("valeur-assez-longue"), rf, AddOpts{})
	rr = post("/v1/fill", FillReq{Secret: "nocdp", CDP: "http://127.0.0.1:9", Selector: "input"})
	if rr.Code != 400 || !strings.Contains(rr.Body.String(), "fixer la cible CDP") {
		t.Fatalf("fill sans cible fixée : %d %s", rr.Code, rr.Body)
	}
	rf.FillCDPAny = true
	k.AddOpts("any", []byte("valeur-assez-longue"), rf, AddOpts{})
	rr = post("/v1/fill", FillReq{Secret: "any", CDP: "http://127.0.0.1:9", Selector: "input"})
	if rr.Code != 400 || !strings.Contains(rr.Body.String(), "fixer la cible CDP") {
		t.Fatalf("fill-cdp-any par agent : %d %s", rr.Code, rr.Body)
	}
}

// N2 : exec tourne dans un dossier privé du démon (0700), jamais /tmp, supprimé ensuite.
func TestExecPrivateCwd(t *testing.T) {
	pwd := "/bin/pwd"
	if _, err := os.Stat(pwd); err != nil {
		t.Skip("pwd absent")
	}
	k := newCore(t)
	r := rule0
	r.ExecAllow = []string{pwd}
	k.AddOpts("cwd/test", []byte("valeur-assez-longue"), r, AddOpts{})
	resp, err := k.Exec(ExecReq{StdinSecret: "cwd/test", Argv: []string{pwd}})
	if err != nil {
		t.Fatal(err)
	}
	got := strings.TrimSpace(resp.Stdout)
	if !strings.HasPrefix(got, realPath(k.Dir)+"/exec-cwd-") || strings.HasPrefix(got, "/tmp") {
		t.Fatalf("dossier de travail : %q", got)
	}
	ents, _ := os.ReadDir(k.Dir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "exec-cwd-") {
			t.Fatalf("dossier de travail non supprimé : %s", e.Name())
		}
	}
}

// N3 : une session d'administration limitée (secrets=) est indexée par identifiant stable ; elle injecte le bon secret.
func TestAdminSessionScopeByName(t *testing.T) {
	k := newCore(t)
	mk, _ := k.AddOpts("svc/a", []byte("0123456789abcdef"), rule0, AddOpts{})
	mo, _ := k.AddOpts("svc/b", []byte("fedcba9876543210"), rule0, AddOpts{})
	do := func(q string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		k.Handler().ServeHTTP(rr, httptest.NewRequest("POST", "/v1/sessions?closed=1&secrets="+q, nil))
		return rr
	}
	if rr := do("nope"); rr.Code != 400 {
		t.Fatalf("secret inconnu : %d", rr.Code)
	}
	rr := do("svc/a")
	if rr.Code != 200 {
		t.Fatalf("%d %s", rr.Code, rr.Body)
	}
	var out struct {
		ID string `json:"session_id"`
	}
	json.Unmarshal(rr.Body.Bytes(), &out)
	ev := func(fake string) *engine.Decision {
		return k.E.Evaluate(&engine.Req{Session: out.ID, Scheme: "https", Authority: "api.example.com:443", Method: "GET", Target: "/x", Header: http.Header{"Authorization": {"Bearer " + fake}}})
	}
	if d := ev(mk.Fake); !d.Allow || len(d.Injections) != 1 {
		t.Fatalf("secret de la portée non injecté : %+v", d)
	}
	if d := ev(mo.Fake); len(d.Injections) != 0 {
		t.Fatalf("secret hors portée injecté : %+v", d)
	}
}

// N4 : demandes d'accès par la voie publique, par UID ; N5 : plafond de sessions par UID.
func TestPublicRequestsPerUID(t *testing.T) {
	k := newCore(t)
	k.AddOpts("svc/a", []byte("0123456789abcdef"), rule0, AddOpts{})
	do := func(uid int, m, p, body string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(m, p, strings.NewReader(body))
		if uid >= 0 {
			req = req.WithContext(context.WithValue(req.Context(), peerKey{}, Peer{UID: uid, PID: 1, OK: true}))
		}
		k.PublicAgentHandler().ServeHTTP(rr, req)
		return rr
	}
	body := `{"secret":"svc/a","methods":["POST"],"reason":"besoin de test"}`
	if rr := do(-1, "POST", "/v1/requests", body); rr.Code != 403 {
		t.Fatalf("pair inconnu : %d", rr.Code)
	}
	rr := do(501, "POST", "/v1/requests", body)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "uid=501") {
		t.Fatalf("%d %s", rr.Code, rr.Body)
	}
	var rq Request
	json.Unmarshal(rr.Body.Bytes(), &rq)
	if r2 := do(501, "GET", "/v1/requests/"+rq.ID, ""); r2.Code != 200 {
		t.Fatalf("relecture par le demandeur : %d", r2.Code)
	}
	if r2 := do(502, "GET", "/v1/requests/"+rq.ID, ""); r2.Code != 404 {
		t.Fatalf("relecture par un autre utilisateur : %d", r2.Code)
	}
	for i := 1; i < maxAgentReqUID; i++ {
		do(501, "POST", "/v1/requests", fmt.Sprintf(`{"secret":"svc/a","methods":["POST"],"path_prefixes":["/p%d"],"reason":"x"}`, i))
	}
	if r2 := do(501, "POST", "/v1/requests", `{"secret":"svc/a","methods":["POST"],"path_prefixes":["/zz"],"reason":"x"}`); r2.Code != 429 {
		t.Fatalf("plafond par UID : %d", r2.Code)
	}
	if r2 := do(502, "POST", "/v1/requests", body); r2.Code != 409 {
		t.Fatalf("demande identique d'un autre UID : %d", r2.Code)
	}
	if r2 := do(502, "POST", "/v1/requests", `{"secret":"svc/a","methods":["PUT"],"reason":"x"}`); r2.Code != 200 {
		t.Fatalf("un autre UID n'est pas pénalisé : %d", r2.Code)
	}
	// sessions : plafond par UID, fermeture réservée à l'UID qui l'a ouverte (pair inconnu refusé)
	var ids []string
	for i := 0; i < maxAgentPerUID+1; i++ {
		r3 := do(700, "POST", "/v1/run/session", `{}`)
		if i < maxAgentPerUID && r3.Code != 200 {
			t.Fatalf("session %d : %d %s", i, r3.Code, r3.Body)
		}
		if i == maxAgentPerUID && r3.Code != 400 {
			t.Fatalf("plafond de sessions par UID : %d", r3.Code)
		}
		var o RunResp
		json.Unmarshal(r3.Body.Bytes(), &o)
		ids = append(ids, o.SessionID)
	}
	if r3 := do(701, "DELETE", "/v1/run/session/"+ids[0], ""); r3.Code != 404 {
		t.Fatalf("fermeture par un autre UID : %d", r3.Code)
	}
	if r3 := do(-1, "DELETE", "/v1/run/session/"+ids[0], ""); r3.Code != 404 {
		t.Fatalf("fermeture par un pair inconnu : %d", r3.Code)
	}
	if r3 := do(700, "DELETE", "/v1/run/session/"+ids[0], ""); r3.Code != 200 {
		t.Fatalf("fermeture par le propriétaire : %d", r3.Code)
	}
}
