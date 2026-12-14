package cdp

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DefaultFieldTypes : types de champ permis sans option explicite.
var DefaultFieldTypes = []string{"password"}

var knownTypes = []string{"password", "text", "email", "tel", "number", "search", "url"}

func has(l []string, x string) bool {
	for _, v := range l {
		if v == x {
			return true
		}
	}
	return false
}

// ValidFieldTypes : types d'<input> reconnus.
func ValidFieldTypes(ts []string) error {
	for _, t := range ts {
		if !has(knownTypes, t) {
			return fmt.Errorf("fill-field-types : %q inconnu (%s)", t, strings.Join(knownTypes, " "))
		}
	}
	return nil
}

// publicSuffixes : suffixes où des tiers publient du contenu (un joker dessus autoriserait la page d'un inconnu).
// Liste volontairement courte et non exhaustive : préférer des hôtes précis.
var publicSuffixes = []string{"github.io", "githubusercontent.com", "gitlab.io", "vercel.app", "netlify.app", "pages.dev", "workers.dev",
	"herokuapp.com", "web.app", "firebaseapp.com", "appspot.com", "azurewebsites.net", "cloudfront.net", "amazonaws.com", "blogspot.com",
	"wordpress.com", "myshopify.com", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "onrender.com", "fly.dev", "surge.sh", "glitch.me",
	"repl.co", "replit.app", "vercel.com", "s3.amazonaws.com", "r2.dev", "bubbleapps.io", "wixsite.com", "weebly.com", "carrd.co", "notion.site",
	"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "or.jp", "ne.jp", "com.br", "co.in", "co.nz", "co.za", "com.cn",
	"com.mx", "com.tr", "com.ar", "co.kr", "com.sg", "com.hk", "com.tw", "co.il", "co.id", "com.ua", "com.pl"}

// ValidHosts : hôte, hôte:port ou *.domaine ; ni schéma, ni chemin, ni joker seul, trop large ou posé sur un suffixe public.
func ValidHosts(hs []string) error {
	for _, h := range hs {
		if h == "" || strings.ContainsAny(h, "/?# @\\\x00") || strings.ContainsFunc(h, func(r rune) bool { return r < 0x21 || r > 0x7e }) {
			return fmt.Errorf("fill-allow-host : hôte ou hôte:port attendu, pas %q", h)
		}
		name, _, _ := strings.Cut(h, ":")
		if strings.Contains(name, "*") {
			if !strings.HasPrefix(name, "*.") || strings.Count(name, "*") != 1 || strings.Count(name, ".") < 2 {
				return errors.New("fill-allow-host : le joker n'est permis qu'en tête d'un domaine (*.exemple.com)")
			}
			base := strings.ToLower(name[2:])
			for _, ps := range publicSuffixes {
				if base == ps {
					return fmt.Errorf("fill-allow-host : joker refusé sur le suffixe public %s (n'importe qui y publie une page)", ps)
				}
			}
		}
	}
	return nil
}

func defaultPort(scheme string) string {
	if scheme == "https" {
		return "443"
	}
	return "80"
}

// PageAllowed : l'origine de la page (URL) est-elle dans la liste ? https exigé, sauf hôte de la boucle locale.
// Une entrée sans port n'accepte que le port par défaut du schéma (443) ; hôte:port exige ce port exact ;
// *.domaine désigne les sous-domaines au port par défaut (ou *.domaine:port).
func PageAllowed(allow []string, pageURL string) (origin string, ok bool) {
	u, err := url.Parse(pageURL)
	if err != nil || u.Host == "" || u.User != nil {
		return "", false
	}
	hn := strings.ToLower(u.Hostname())
	if u.Scheme != "https" && !(u.Scheme == "http" && IsLoopbackHost(hn)) {
		return "", false
	}
	port := u.Port()
	if port == "" {
		port = defaultPort(u.Scheme)
	}
	origin = u.Scheme + "://" + u.Host
	for _, a := range allow {
		a = strings.ToLower(a)
		ah, ap, hasPort := strings.Cut(a, ":")
		if !hasPort {
			ap = "443"
		}
		if ap != port {
			continue
		}
		if strings.HasPrefix(ah, "*.") {
			if strings.HasSuffix(hn, ah[1:]) && len(hn) > len(ah)-1 {
				return origin, true
			}
		} else if ah == hn {
			return origin, true
		}
	}
	return origin, false
}

// Request : paramètres d'un remplissage. Value n'est jamais renvoyée ni journalisée.
type Request struct {
	CDP           string // http://127.0.0.1:PORT
	Selector      string
	PageURLPrefix string
	AllowHosts    []string
	FieldTypes    []string // défaut : password
	Value         []byte
	Timeout       time.Duration
	// Verify authentifie le point CDP (processus à l'écoute) avant tout envoi de la valeur. Nil = pas de contrôle
	// (l'appelant a posé le point dans la règle, ou l'option explicite « tout point CDP » est active).
	Verify func(host, port string) error
}

// Result : ce qui peut être dit à l'appelant (jamais la valeur).
type Result struct {
	Origin string `json:"origin"`
	Type   string `json:"field_type"`
}

type target struct {
	Type string `json:"type"`
	URL  string `json:"url"`
	WS   string `json:"webSocketDebuggerUrl"`
}

// ParseEndpoint : http://127.0.0.1:PORT ou http://[::1]:PORT, rien d'autre (pas « localhost » : le nom se résout).
func ParseEndpoint(base string) (host, port string, err error) {
	u, e := url.Parse(base)
	if e != nil || u.Scheme != "http" || u.Port() == "" || (u.Path != "" && u.Path != "/") || u.User != nil || u.RawQuery != "" {
		return "", "", errors.New("--cdp : http://127.0.0.1:PORT attendu")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || !ip.IsLoopback() {
		return "", "", errors.New("--cdp : 127.0.0.1 ou [::1] seulement (boucle locale, pas de nom d'hôte)")
	}
	return u.Hostname(), u.Port(), nil
}

func listTargets(host, port string, timeout time.Duration) ([]target, error) {
	cl := &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cl.Get("http://" + net.JoinHostPort(host, port) + "/json/list")
	if err != nil {
		return nil, fmt.Errorf("CDP injoignable : %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("CDP : /json/list a répondu %d", resp.StatusCode)
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var ts []target
	if err := json.Unmarshal(b, &ts); err != nil {
		return nil, errors.New("CDP : réponse /json/list illisible")
	}
	return ts, nil
}

// La garde et l'écriture tournent dans un MONDE ISOLÉ de la page (ses prototypes et fonctions natives ne sont pas ceux
// que le script de la page a pu redéfinir). La valeur ne figure dans aucun texte de script : elle voyage comme
// ARGUMENT de Runtime.callFunctionOn (un client DevTools tiers ne la lit pas via Debugger.getScriptSource).
const checkJS = `function(allow,types,exactOrigin,accountSelector,account){
 try{
  if(window.top!==window) return {s:'iframe'};
  var L=location,hn=L.hostname.toLowerCase(),lb=(hn==='localhost'||hn==='[::1]'||/^127\.\d+\.\d+\.\d+$/.test(hn));
  if(!(L.protocol==='https:'||(L.protocol==='http:'&&lb))) return {s:'scheme'};
  if(exactOrigin && L.origin!==exactOrigin) return {s:'host'};
  var port=L.port||(L.protocol==='https:'?'443':'80'),ok=false;
  for(var i=0;i<allow.length;i++){var a=String(allow[i]).toLowerCase(),c=a.indexOf(':'),ah=c<0?a:a.slice(0,c),ap=c<0?'443':a.slice(c+1);
   if(ap!==port)continue;
   if(ah.indexOf('*.')===0){if(hn.length>ah.length-1&&hn.slice(-(ah.length-1))===ah.slice(1))ok=true}
   else if(ah===hn)ok=true}
  if(!exactOrigin&&!ok) return {s:'host',origin:L.origin};
  var el=this;
  if(!el||el.tagName!=='INPUT') return {s:'not-input',origin:L.origin};
  var t=(el.getAttribute('type')||'text').toLowerCase();
  if(types.indexOf(t)<0) return {s:'bad-type',origin:L.origin,type:t};
  if(el.disabled||el.readOnly) return {s:'disabled',origin:L.origin};
  if(!el.isConnected) return {s:'detached',origin:L.origin};
  var user;
  if(exactOrigin){
   if(!el.form || el.form.method!=='post' || (el.form.target && el.form.target!=='_self') ||
      new URL(el.form.action).origin!==exactOrigin) return {s:'host'};
   user=document.querySelector(accountSelector);
   if(!user || user.tagName!=='INPUT' || (user.type!=='text' && user.type!=='email') ||
      user.form!==el.form || user.disabled || user.readOnly) return {s:'not-input'};
  }
  if(arguments.length>5){
   if(!exactOrigin) el.focus();
   var set=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set;
   if(user) set.call(user,account);
   set.call(el,arguments[5]);
   for(var input of user ? [user,el] : [el]){
    input.dispatchEvent(new Event('input',{bubbles:true}));
    input.dispatchEvent(new Event('change',{bubbles:true}));
   }
  }
  return {s:'ok',origin:L.origin,type:t};
 }catch(e){return {s:'error'}}
}`

type status struct {
	S      string `json:"s"`
	Origin string `json:"origin"`
	Type   string `json:"type"`
}

// Fill écrit Value dans le champ désigné. Ne relit jamais le champ. La valeur n'est envoyée qu'après : (1) point CDP en
// boucle locale authentifié (Verify) ; (2) page de l'hôte autorisé ; (3) contrôle d'origine, d'iframe et de type de
// champ dans le monde isolé ; et contrôlée de nouveau dans l'appel même qui écrit.
func Fill(r Request) (Result, error) {
	var res Result
	if len(r.AllowHosts) == 0 {
		return res, errors.New("le secret n'autorise aucun hôte de page (--fill-allow-host)")
	}
	if r.Selector == "" || len(r.Selector) > 512 {
		return res, errors.New("--selector requis (512 caractères au plus)")
	}
	if r.Timeout <= 0 {
		r.Timeout = 10 * time.Second
	}
	types := r.FieldTypes
	if len(types) == 0 {
		types = DefaultFieldTypes
	}
	host, port, err := ParseEndpoint(r.CDP)
	if err != nil {
		return res, err
	}
	if r.Verify != nil {
		if err := r.Verify(host, port); err != nil {
			return res, fmt.Errorf("point CDP non authentifié, valeur non envoyée : %v", err)
		}
	}
	ts, err := listTargets(host, port, r.Timeout)
	if err != nil {
		return res, err
	}
	var cands []target
	for _, t := range ts {
		if t.Type == "page" && t.WS != "" && strings.HasPrefix(t.URL, r.PageURLPrefix) {
			cands = append(cands, t)
		}
	}
	switch {
	case len(cands) == 0:
		return res, errors.New("aucune page ne correspond (--page-url-prefix)")
	case len(cands) > 1 && r.PageURLPrefix == "":
		return res, errors.New("plusieurs pages ouvertes : précisez --page-url-prefix")
	case len(cands) > 1:
		return res, errors.New("plusieurs pages correspondent à --page-url-prefix : précisez davantage")
	}
	if wu, err := url.Parse(cands[0].WS); err != nil || wu.Host != net.JoinHostPort(host, port) {
		return res, errors.New("le WebSocket de la page n'est pas sur le point CDP indiqué")
	}
	// Contrôle côté courtier avant d'envoyer la valeur : pas de valeur vers une page d'un hôte non autorisé.
	if o, ok := PageAllowed(r.AllowHosts, cands[0].URL); !ok {
		return Result{Origin: o}, fmt.Errorf("hôte de la page non autorisé pour ce secret : %s", clip(o, 100))
	}
	c, err := Dial(cands[0].WS, r.Timeout)
	if err != nil {
		return res, err
	}
	defer c.Close()
	call := func(method string, params any) (json.RawMessage, error) { return c.Call(method, params, r.Timeout) }
	return fillPage(r, types, Document{}, call)
}

// FillDocument uses a caller-owned CDP session attached to a single target.
// Only an exact HTTPS origin and the attested document loader may receive the value.
type Document struct {
	Origin, Loader, Account, AccountSelector string
}

func FillDocument(selector string, document Document, value []byte, call func(string, any) (json.RawMessage, error)) error {
	if selector == "" || len(selector) > 512 || document.Loader == "" || !strings.HasPrefix(document.Origin, "https://") ||
		document.AccountSelector == "" || len(document.AccountSelector) > 512 {
		return errors.New("document cible incomplet")
	}
	_, err := fillPage(Request{Selector: selector, Value: value, AllowHosts: []string{}}, []string{"password"}, document, call)
	return err
}

type documentFrame struct {
	ID             string `json:"id"`
	LoaderID       string `json:"loaderId"`
	SecurityOrigin string `json:"securityOrigin"`
}

func currentFrame(document Document, call func(string, any) (json.RawMessage, error)) (documentFrame, error) {
	var tree struct {
		FrameTree struct {
			Frame documentFrame `json:"frame"`
		} `json:"frameTree"`
	}
	ft, err := call("Page.getFrameTree", map[string]any{})
	if err != nil {
		return documentFrame{}, err
	}
	frame := &tree.FrameTree.Frame
	if json.Unmarshal(ft, &tree) != nil || frame.ID == "" {
		return documentFrame{}, errors.New("CDP : arbre de cadres illisible")
	}
	if document.Loader != "" && (frame.LoaderID != document.Loader || frame.SecurityOrigin != document.Origin) {
		return documentFrame{}, errors.New("document cible changé ou origine interdite")
	}
	return *frame, nil
}

func fillPage(r Request, types []string, document Document, call func(string, any) (json.RawMessage, error)) (Result, error) {
	var res Result
	frame, err := currentFrame(document, call)
	if err != nil {
		return res, err
	}
	iw, err := call("Page.createIsolatedWorld", map[string]any{"frameId": frame.ID, "worldName": "consigne"})
	if err != nil {
		return res, err
	}
	var world struct {
		ID int `json:"executionContextId"`
	}
	if json.Unmarshal(iw, &world) != nil || world.ID == 0 {
		return res, errors.New("CDP : monde isolé indisponible")
	}
	selJS, _ := json.Marshal(r.Selector)
	ev, err := call("Runtime.evaluate", map[string]any{"expression": "document.querySelector(" + string(selJS) + ")", "contextId": world.ID, "silent": true})
	if err != nil {
		return res, err
	}
	var el struct {
		Result struct {
			ObjectID string `json:"objectId"`
			Subtype  string `json:"subtype"`
		} `json:"result"`
		Exc json.RawMessage `json:"exceptionDetails"`
	}
	if json.Unmarshal(ev, &el) != nil || el.Exc != nil {
		return res, errors.New("--selector invalide ou page illisible")
	}
	if el.Result.ObjectID == "" || el.Result.Subtype == "null" {
		return res, errors.New("aucun champ ne correspond à --selector : valeur non envoyée")
	}
	args := func(withValue bool) []map[string]any {
		a := []map[string]any{{"value": r.AllowHosts}, {"value": types}, {"value": document.Origin}, {"value": document.AccountSelector}, {"value": document.Account}}
		if withValue {
			a = append(a, map[string]any{"value": string(r.Value)})
		}
		return a
	}
	run := func(withValue bool) (status, error) {
		var st status
		out, err := call("Runtime.callFunctionOn", map[string]any{"objectId": el.Result.ObjectID, "functionDeclaration": checkJS, "arguments": args(withValue), "returnByValue": true, "silent": true})
		if err != nil {
			return st, err
		}
		var rv struct {
			Result struct {
				Value status `json:"value"`
			} `json:"result"`
			Exc json.RawMessage `json:"exceptionDetails"`
		}
		if json.Unmarshal(out, &rv) != nil || rv.Exc != nil {
			return st, errors.New("la page a refusé l'évaluation")
		}
		return rv.Result.Value, nil
	}
	// 1) contrôle SANS valeur ; 2) écriture, avec le même contrôle refait dans l'appel qui écrit.
	st, err := run(false)
	if err == nil && st.S == "ok" {
		if document.Loader != "" {
			if latest, err := currentFrame(document, call); err != nil || latest.ID != frame.ID {
				return res, errors.New("document cible changé avant remplissage")
			}
		}
		st, err = run(true)
	}
	if err != nil {
		return res, err
	}
	res = Result{Origin: clip(st.Origin, 200), Type: clip(st.Type, 20)}
	switch st.S {
	case "ok":
		return res, nil
	case "host", "scheme", "iframe":
		return res, fmt.Errorf("page non autorisée (%s) : écriture refusée dans la page", st.S)
	case "bad-type", "not-input":
		return res, fmt.Errorf("champ refusé (type %q, autorisés : %s) : écriture refusée dans la page", clip(st.Type, 20), strings.Join(types, ","))
	case "disabled", "detached":
		return res, errors.New("champ désactivé, en lecture seule ou détaché : écriture refusée dans la page")
	}
	return res, errors.New("échec du remplissage")
}
