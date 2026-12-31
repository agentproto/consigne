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

// DefaultFieldTypes: field types allowed without an explicit option.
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

// ValidFieldTypes: recognized <input> types.
func ValidFieldTypes(ts []string) error {
	for _, t := range ts {
		if !has(knownTypes, t) {
			return fmt.Errorf("fill-field-types: %q unknown (%s)", t, strings.Join(knownTypes, " "))
		}
	}
	return nil
}

// publicSuffixes: suffixes where third parties publish content (a wildcard on them would allow a stranger's page).
// Deliberately short and non-exhaustive: prefer specific hosts.
var publicSuffixes = []string{"github.io", "githubusercontent.com", "gitlab.io", "vercel.app", "netlify.app", "pages.dev", "workers.dev",
	"herokuapp.com", "web.app", "firebaseapp.com", "appspot.com", "azurewebsites.net", "cloudfront.net", "amazonaws.com", "blogspot.com",
	"wordpress.com", "myshopify.com", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "onrender.com", "fly.dev", "surge.sh", "glitch.me",
	"repl.co", "replit.app", "vercel.com", "s3.amazonaws.com", "r2.dev", "bubbleapps.io", "wixsite.com", "weebly.com", "carrd.co", "notion.site",
	"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "or.jp", "ne.jp", "com.br", "co.in", "co.nz", "co.za", "com.cn",
	"com.mx", "com.tr", "com.ar", "co.kr", "com.sg", "com.hk", "com.tw", "co.il", "co.id", "com.ua", "com.pl"}

// ValidHosts: host, host:port or *.domain; no scheme, no path, no lone, too broad or public-suffix wildcard.
func ValidHosts(hs []string) error {
	for _, h := range hs {
		if h == "" || strings.ContainsAny(h, "/?# @\\\x00") || strings.ContainsFunc(h, func(r rune) bool { return r < 0x21 || r > 0x7e }) {
			return fmt.Errorf("fill-allow-host: host or host:port expected, not %q", h)
		}
		name, _, _ := strings.Cut(h, ":")
		if strings.Contains(name, "*") {
			if !strings.HasPrefix(name, "*.") || strings.Count(name, "*") != 1 || strings.Count(name, ".") < 2 {
				return errors.New("fill-allow-host: the wildcard is only allowed at the head of a domain (*.example.com)")
			}
			base := strings.ToLower(name[2:])
			for _, ps := range publicSuffixes {
				if base == ps {
					return fmt.Errorf("fill-allow-host: wildcard refused on the public suffix %s (anyone can publish a page there)", ps)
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

// PageAllowed: is the page origin (URL) in the list? https required, except for a loopback host.
// An entry without a port only accepts the scheme's default port (443); host:port requires that exact port;
// *.domain designates subdomains on the default port (or *.domain:port).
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

// Request: parameters of a fill. Value is never returned or logged.
type Request struct {
	CDP           string // http://127.0.0.1:PORT
	Selector      string
	PageURLPrefix string
	AllowHosts    []string
	FieldTypes    []string // default: password
	Value         []byte
	Timeout       time.Duration
	// Verify authenticates the CDP endpoint (listening process) before any value is sent. Nil = no check
	// (the caller set the endpoint in the rule, or the explicit "any CDP endpoint" option is active).
	Verify func(host, port string) error
}

// Result: what may be told to the caller (never the value).
type Result struct {
	Origin string `json:"origin"`
	Type   string `json:"field_type"`
}

type target struct {
	Type string `json:"type"`
	URL  string `json:"url"`
	WS   string `json:"webSocketDebuggerUrl"`
}

// ParseEndpoint: http://127.0.0.1:PORT or http://[::1]:PORT, nothing else (not "localhost": the name resolves).
func ParseEndpoint(base string) (host, port string, err error) {
	u, e := url.Parse(base)
	if e != nil || u.Scheme != "http" || u.Port() == "" || (u.Path != "" && u.Path != "/") || u.User != nil || u.RawQuery != "" {
		return "", "", errors.New("--cdp: http://127.0.0.1:PORT expected")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || !ip.IsLoopback() {
		return "", "", errors.New("--cdp: 127.0.0.1 or [::1] only (loopback, no hostname)")
	}
	return u.Hostname(), u.Port(), nil
}

func listTargets(host, port string, timeout time.Duration) ([]target, error) {
	cl := &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cl.Get("http://" + net.JoinHostPort(host, port) + "/json/list")
	if err != nil {
		return nil, fmt.Errorf("CDP unreachable: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("CDP: /json/list answered %d", resp.StatusCode)
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var ts []target
	if err := json.Unmarshal(b, &ts); err != nil {
		return nil, errors.New("CDP: /json/list response unreadable")
	}
	return ts, nil
}

// The guard and the write run in an ISOLATED WORLD of the page (its prototypes and native functions are not those
// the page script may have redefined). The value appears in no script text: it travels as an
// ARGUMENT of Runtime.callFunctionOn (a third-party DevTools client does not read it through Debugger.getScriptSource).
const checkJS = `function(allow,types,exactOrigin,accountSelector,account,scripted){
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
  var user,submitters,formProp;
  if(exactOrigin){
   // A field named "elements" or "method" hides the form's own property: go through the prototype.
   formProp=function(name){return Object.getOwnPropertyDescriptor(HTMLFormElement.prototype,name)};
   if(!el.form) return {s:'host'};
   // A dialog form sends nothing: making it post would create a request carrying the values.
   var method=formProp('method').get.call(el.form);
   if((scripted===true ? method==='dialog' : method!=='post') || (el.form.target && el.form.target!=='_self') ||
      new URL(el.form.action).origin!==exactOrigin) return {s:'host'};
   // Without a target of their own, the form and its submitters inherit the one of a <base> element.
   for(var root of [document,el.getRootNode()]) for(var base of root.querySelectorAll('base[target]')){
    var bt=base.getAttribute('target').toLowerCase();
    if(bt && bt!=='_self') return {s:'host'};
   }
   // Everything that can override how the form is submitted; form.elements omits image buttons.
   submitters=Array.from(formProp('elements').get.call(el.form));
   for(var img of el.getRootNode().querySelectorAll('input[type="image" i]')) if(img.form===el.form) submitters.push(img);
   for(var b of submitters){
    if(b.hasAttribute('formaction') && new URL(b.formAction).origin!==exactOrigin) return {s:'host'};
    var ft=b.getAttribute('formtarget');
    if(ft && ft!=='_self') return {s:'host'};
    // Outside script mode, only post is accepted. Script mode refuses dialog and rewrites the others before the
    // write: they are get (also for an empty or unknown value), which would put the values in the address.
    if(b.hasAttribute('formmethod')){
     var fm=b.getAttribute('formmethod').toLowerCase();
     if(scripted===true ? fm==='dialog' : fm!=='post') return {s:'host'};
    }
   }
   user=document.querySelector(accountSelector);
   if(!user || user.tagName!=='INPUT' || (user.type!=='text' && user.type!=='email') ||
      user.form!==el.form || user.disabled || user.readOnly) return {s:'not-input'};
  }
  if(arguments.length>6){
   if(!exactOrigin) el.focus();
   var set=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set;
   if(exactOrigin && scripted===true){
    // The method is not required to be post, so make it so before the write: every native submission, with or
    // without a submit event, then carries the values in the body to the origin checked above, never in the address.
    formProp('method').set.call(el.form,'post');
    for(var s of submitters) if(s.hasAttribute('formmethod')) s.setAttribute('formmethod','post');
   }
   if(user) set.call(user,account);
   set.call(el,arguments[6]);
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

// Fill writes Value into the designated field. Never reads the field back. The value is only sent after: (1) authenticated
// loopback CDP endpoint (Verify); (2) page of the allowed host; (3) origin, iframe and field type check
// in the isolated world; and checked again in the very call that writes.
func Fill(r Request) (Result, error) {
	var res Result
	if len(r.AllowHosts) == 0 {
		return res, errors.New("the secret allows no page host (--fill-allow-host)")
	}
	if r.Selector == "" || len(r.Selector) > 512 {
		return res, errors.New("--selector required (512 characters at most)")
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
			return res, fmt.Errorf("CDP endpoint not authenticated, value not sent: %v", err)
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
		return res, errors.New("no page matches (--page-url-prefix)")
	case len(cands) > 1 && r.PageURLPrefix == "":
		return res, errors.New("several pages open: specify --page-url-prefix")
	case len(cands) > 1:
		return res, errors.New("several pages match --page-url-prefix: be more specific")
	}
	if wu, err := url.Parse(cands[0].WS); err != nil || wu.Host != net.JoinHostPort(host, port) {
		return res, errors.New("the page's WebSocket is not on the indicated CDP endpoint")
	}
	// Broker-side check before sending the value: no value towards a page of a non-allowed host.
	if o, ok := PageAllowed(r.AllowHosts, cands[0].URL); !ok {
		return Result{Origin: o}, fmt.Errorf("page host not allowed for this secret: %s", clip(o, 100))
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
	// ScriptSubmit: the enrollment declared that page script submits the form,
	// so its method need not be post. Every other check still applies.
	ScriptSubmit bool
}

func FillDocument(selector string, document Document, value []byte, call func(string, any) (json.RawMessage, error)) error {
	if selector == "" || len(selector) > 512 || document.Loader == "" || !strings.HasPrefix(document.Origin, "https://") ||
		document.AccountSelector == "" || len(document.AccountSelector) > 512 {
		return errors.New("incomplete target document")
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
		return documentFrame{}, errors.New("CDP: frame tree unreadable")
	}
	if document.Loader != "" && (frame.LoaderID != document.Loader || frame.SecurityOrigin != document.Origin) {
		return documentFrame{}, errors.New("target document changed or origin forbidden")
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
		return res, errors.New("CDP: isolated world unavailable")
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
		return res, errors.New("--selector invalid or page unreadable")
	}
	if el.Result.ObjectID == "" || el.Result.Subtype == "null" {
		return res, errors.New("no field matches --selector: value not sent")
	}
	args := func(withValue bool) []map[string]any {
		a := []map[string]any{{"value": r.AllowHosts}, {"value": types}, {"value": document.Origin}, {"value": document.AccountSelector}, {"value": document.Account}, {"value": document.ScriptSubmit}}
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
			return st, errors.New("the page refused the evaluation")
		}
		return rv.Result.Value, nil
	}
	// 1) check WITHOUT the value; 2) write, with the same check redone in the call that writes.
	st, err := run(false)
	if err == nil && st.S == "ok" {
		if document.Loader != "" {
			if latest, err := currentFrame(document, call); err != nil || latest.ID != frame.ID {
				return res, errors.New("target document changed before filling")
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
		return res, fmt.Errorf("page not allowed (%s): write refused in the page", st.S)
	case "bad-type", "not-input":
		return res, fmt.Errorf("field refused (type %q, allowed: %s): write refused in the page", clip(st.Type, 20), strings.Join(types, ","))
	case "disabled", "detached":
		return res, errors.New("field disabled, read-only or detached: write refused in the page")
	}
	return res, errors.New("fill failed")
}
