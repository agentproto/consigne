package admin

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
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
	r.ExecAllow = []string{echo + ":hi"}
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
	k.AgentSockDir = k.Dir + "/pub"
	l, err := k.ServeAgentSocket()
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	st, _ := os.Stat(k.AgentSockDir)
	ss, _ := os.Stat(k.AgentSockPath())
	if st.Mode().Perm() != 0o711 || ss.Mode().Perm() != 0o666 {
		t.Fatalf("droits %v %v", st.Mode().Perm(), ss.Mode().Perm())
	}
	if ents, _ := os.ReadDir(k.AgentSockDir); len(ents) != 1 {
		t.Fatal("le dossier public doit contenir seulement agent.sock")
	}
	if _, err := os.Lstat(k.Dir + "/agent.sock"); err == nil {
		t.Fatal("socket privé en double")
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
	r.ExecAllow = []string{echo + ":hi"}
	k.AddOpts("noargv", []byte("valeur-assez-longue"), r, AddOpts{})
	if rr := post("/v1/exec", ExecReq{Secrets: []string{"noargv"}, Argv: []string{echo, "hi", "{noargv}"}}); rr.Code != 400 || !strings.Contains(rr.Body.String(), "exec-argv") {
		t.Fatalf("exec-argv : %d %s", rr.Code, rr.Body)
	}
	rp := rule0
	rp.ExecArgv = true
	rp.ExecAllow = []string{realPath(echo) + "@sha256=" + strings.Repeat("0", 64) + ":hi"}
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
