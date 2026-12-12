package cdp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

// ValidHosts : hôte, hôte:port ou *.domaine ; ni schéma, ni chemin, ni joker seul ou trop large.
func ValidHosts(hs []string) error {
	for _, h := range hs {
		if h == "" || strings.ContainsAny(h, "/?# @\\\x00") || strings.ContainsFunc(h, func(r rune) bool { return r < 0x21 || r > 0x7e }) {
			return fmt.Errorf("fill-allow-host : hôte ou hôte:port attendu, pas %q", h)
		}
		name, _, _ := strings.Cut(h, ":")
		if strings.Contains(name, "*") && (!strings.HasPrefix(name, "*.") || strings.Count(name, "*") != 1 || strings.Count(name, ".") < 2) {
			return errors.New("fill-allow-host : le joker n'est permis qu'en tête d'un domaine (*.exemple.com)")
		}
	}
	return nil
}

// PageAllowed : l'origine de la page (URL) est-elle dans la liste ? https exigé, sauf hôte de la boucle locale.
func PageAllowed(allow []string, pageURL string) (origin string, ok bool) {
	u, err := url.Parse(pageURL)
	if err != nil || u.Host == "" || u.User != nil {
		return "", false
	}
	hn := strings.ToLower(u.Hostname())
	if u.Scheme != "https" && !(u.Scheme == "http" && IsLoopbackHost(hn)) {
		return "", false
	}
	origin = u.Scheme + "://" + u.Host
	for _, a := range allow {
		a = strings.ToLower(a)
		switch {
		case strings.HasPrefix(a, "*."):
			if strings.HasSuffix(hn, a[1:]) && len(hn) > len(a)-1 {
				return origin, true
			}
		case strings.Contains(a, ":"):
			if a == strings.ToLower(u.Host) {
				return origin, true
			}
		default:
			if a == hn {
				return origin, true
			}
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

func listTargets(base string, timeout time.Duration) ([]target, error) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "http" || !IsLoopbackHost(u.Hostname()) {
		return nil, errors.New("--cdp : http://127.0.0.1:PORT attendu (boucle locale seulement)")
	}
	cl := &http.Client{Timeout: timeout}
	resp, err := cl.Get(strings.TrimRight(u.Scheme+"://"+u.Host, "/") + "/json/list")
	if err != nil {
		return nil, fmt.Errorf("CDP injoignable : %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var ts []target
	if err := json.Unmarshal(b, &ts); err != nil {
		return nil, errors.New("CDP : réponse /json/list illisible")
	}
	return ts, nil
}

const guardJS = `(function(allow,sel,types,val){
 try{
  if(window.top!==window) return {s:'iframe'};
  var L=location,hn=L.hostname.toLowerCase(),lb=(hn==='localhost'||hn==='[::1]'||/^127\.\d+\.\d+\.\d+$/.test(hn));
  if(!(L.protocol==='https:'||(L.protocol==='http:'&&lb))) return {s:'scheme'};
  var ok=false;
  for(var i=0;i<allow.length;i++){var a=allow[i].toLowerCase();
   if(a.indexOf('*.')===0){if(hn.length>a.length-1&&hn.slice(-(a.length-1))===a.slice(1))ok=true}
   else if(a.indexOf(':')>=0){if(a===L.host.toLowerCase())ok=true}
   else if(a===hn)ok=true}
  if(!ok) return {s:'host',origin:L.origin};
  var el=document.querySelector(sel);
  if(!el) return {s:'no-element',origin:L.origin};
  if(el.tagName!=='INPUT') return {s:'not-input',origin:L.origin};
  var t=(el.getAttribute('type')||'text').toLowerCase();
  if(types.indexOf(t)<0) return {s:'bad-type',origin:L.origin,type:t};
  if(el.disabled||el.readOnly) return {s:'disabled',origin:L.origin};
  el.focus();
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(el,val);
  el.dispatchEvent(new Event('input',{bubbles:true}));
  el.dispatchEvent(new Event('change',{bubbles:true}));
  return {s:'ok',origin:L.origin,type:t};
 }catch(e){return {s:'error'}}
})`

// Fill écrit Value dans le champ désigné. Contrôle de l'origine et du type du champ DANS la page, dans la même
// évaluation que l'écriture (pas de fenêtre entre vérification et écriture). Ne relit jamais le champ.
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
	ts, err := listTargets(r.CDP, r.Timeout)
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
	// Contrôle côté courtier avant d'envoyer la valeur : on ne la transmet pas à une page d'un hôte non autorisé.
	if o, ok := PageAllowed(r.AllowHosts, cands[0].URL); !ok {
		return Result{Origin: o}, fmt.Errorf("hôte de la page non autorisé pour ce secret : %s", clip(o, 100))
	}
	c, err := Dial(cands[0].WS, r.Timeout)
	if err != nil {
		return res, err
	}
	defer c.Close()
	pre, _ := json.Marshal([]any{r.AllowHosts, r.Selector, types})
	val, _ := json.Marshal(string(r.Value))
	expr := bytes.NewBufferString(guardJS)
	expr.WriteString("(")
	expr.Write(bytes.TrimSuffix(bytes.TrimPrefix(pre, []byte("[")), []byte("]")))
	expr.WriteString(",")
	expr.Write(val)
	expr.WriteString(")")
	for i := range val {
		val[i] = 0
	}
	out, err := c.Call("Runtime.evaluate", map[string]any{"expression": expr.String(), "returnByValue": true, "silent": true, "userGesture": true}, r.Timeout)
	b := expr.Bytes()
	for i := range b {
		b[i] = 0
	}
	if err != nil {
		return res, err
	}
	var ev struct {
		Result struct {
			Value struct {
				S      string `json:"s"`
				Origin string `json:"origin"`
				Type   string `json:"type"`
			} `json:"value"`
		} `json:"result"`
		Exc json.RawMessage `json:"exceptionDetails"`
	}
	if json.Unmarshal(out, &ev) != nil || ev.Exc != nil {
		return res, errors.New("la page a refusé l'évaluation")
	}
	v := ev.Result.Value
	res = Result{Origin: clip(v.Origin, 200), Type: clip(v.Type, 20)}
	switch v.S {
	case "ok":
		return res, nil
	case "host", "scheme", "iframe":
		return res, fmt.Errorf("page non autorisée au moment de l'écriture (%s) : rien n'a été écrit", v.S)
	case "no-element":
		return res, errors.New("aucun champ ne correspond à --selector : rien n'a été écrit")
	case "bad-type", "not-input":
		return res, fmt.Errorf("champ refusé (type %q, autorisés : %s) : rien n'a été écrit", clip(v.Type, 20), strings.Join(types, ","))
	case "disabled":
		return res, errors.New("champ désactivé ou en lecture seule : rien n'a été écrit")
	}
	return res, errors.New("échec du remplissage")
}
