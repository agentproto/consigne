package cdp

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const browserSecret = "s3cret-browser-test-value"

// headless starts the browser named by CHROME_BIN without any window, on a
// throwaway profile, and returns a DevTools connection to its only page.
func headless(t *testing.T) *Conn {
	t.Helper()
	bin := os.Getenv("CHROME_BIN")
	if bin == "" {
		t.Skip("CHROME_BIN not set")
	}
	profile, err := os.MkdirTemp("", "consigne-chrome")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "--headless=new", "--remote-debugging-port=0", "--user-data-dir="+profile,
		"--disable-background-networking", "--no-first-run", "--use-mock-keychain", "--password-store=basic",
		"--ignore-certificate-errors", "about:blank")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = os.RemoveAll(profile)
	})
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		b, err := os.ReadFile(filepath.Join(profile, "DevToolsActivePort"))
		if err != nil {
			continue
		}
		port, _, ok := strings.Cut(string(b), "\n")
		if !ok {
			continue
		}
		targets, err := listTargets("127.0.0.1", port, 5*time.Second)
		if err != nil {
			continue
		}
		for _, target := range targets {
			if target.Type == "page" {
				c, err := Dial(target.WS, 5*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { c.Close() })
				return c
			}
		}
	}
	t.Fatal("browser did not expose a page")
	return nil
}

func TestScriptSubmitInBrowser(t *testing.T) {
	c := headless(t)
	call := func(method string, params any) (json.RawMessage, error) { return c.Call(method, params, 5*time.Second) }
	eval := func(expr string) string {
		t.Helper()
		out, err := call("Runtime.evaluate", map[string]any{"expression": expr, "returnByValue": true})
		if err != nil {
			t.Fatal(err)
		}
		var v struct {
			Result struct {
				Value any `json:"value"`
			} `json:"result"`
		}
		if err := json.Unmarshal(out, &v); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprint(v.Result.Value)
	}

	var mu sync.Mutex
	var page string
	var sent []string // "METHOD query body" of every request to the form action
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == "/session" {
			sent = append(sent, r.Method+" "+r.URL.RawQuery+" "+string(body))
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, page)
	}))
	t.Cleanup(srv.Close)
	requests := func() string {
		mu.Lock()
		defer mu.Unlock()
		return strings.Join(sent, "\n")
	}

	// load serves a sign-in form with the given attributes, extra markup and page script.
	load := func(attrs, extra, script string) Document {
		t.Helper()
		mu.Lock()
		page = `<!doctype html><div id="root"><form id="f" action="/session" ` + attrs + `>` +
			`<input id="user" name="user" type="text"><input id="pw" name="pw" type="password">` + extra +
			`<button id="go">Sign in</button></form></div><script>var f=document.getElementById('f');` + script + `</script>`
		sent = nil
		mu.Unlock()
		// A fresh address each time: the previous case may have left the page on /session.
		if _, err := call("Page.navigate", map[string]any{"url": srv.URL + "/login"}); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(5 * time.Second); eval(`location.pathname+' '+document.readyState`) != "/login complete"; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("page did not load")
			}
		}
		frame, err := currentFrame(Document{}, call)
		if err != nil {
			t.Fatal(err)
		}
		return Document{Origin: srv.URL, Loader: frame.LoaderID, Account: "alice", AccountSelector: "#user"}
	}
	scripted := func(extra, script string) Document {
		t.Helper()
		d := load("", extra, script)
		d.ScriptSubmit = true
		return d
	}
	fill := func(d Document) {
		t.Helper()
		if err := FillDocument("#pw", d, []byte(browserSecret), call); err != nil {
			t.Fatal(err)
		}
	}
	requestSubmit := func() { eval(`document.getElementById('f').requestSubmit()`) }
	formSubmit := func() { eval(`document.getElementById('f').submit()`) }
	enter := func() {
		eval(`document.getElementById('pw').focus()`)
		for _, typ := range []string{"keyDown", "keyUp"} {
			if _, err := call("Input.dispatchKeyEvent", map[string]any{"type": typ, "key": "Enter", "code": "Enter", "text": "\r", "windowsVirtualKeyCode": 13}); err != nil {
				t.Fatal(err)
			}
		}
	}
	click := func(id string) func() { return func() { eval(`document.getElementById('` + id + `').click()`) } }
	settle := func() { time.Sleep(500 * time.Millisecond) } // time for a navigation to reach the server
	const posted = "POST  user=alice&pw=" + browserSecret
	// wantPost: exactly one request, a POST whose body carries the values and whose address does not.
	wantPost := func(t *testing.T, name string) {
		t.Helper()
		settle()
		if got := requests(); !strings.HasPrefix(got, posted) || strings.Contains(got, "\n") {
			t.Errorf("%s: requests = %q, want one %q", name, got, posted)
		}
		if got := eval(`location.search`); got != "" {
			t.Errorf("%s: address query = %q, want empty", name, got)
		}
	}

	t.Run("every native submission of a form without method is a POST", func(t *testing.T) {
		for _, c := range []struct {
			name, extra, script string
			submit              func()
		}{
			{"button", "", "", click("go")},
			{"Enter", "", "", enter},
			{"requestSubmit", "", "", requestSubmit},
			{"form.submit", "", "", formSubmit},
			{"stopImmediatePropagation in window capture", "", `window.addEventListener('submit',e=>e.stopImmediatePropagation(),true)`, requestSubmit},
			{"stopPropagation while bubbling", "", `f.addEventListener('submit',e=>e.stopPropagation())`, requestSubmit},
			{"formmethod button", `<button id="b" formmethod="get">Go</button>`, "", click("b")},
			{"formmethod default button, Enter", `<button formmethod="get">Go</button>`, "", enter},
			{"formmethod button outside the form", "", `document.body.insertAdjacentHTML('beforeend','<button id="b" form="f" formmethod="get">Go</button>')`, click("b")},
			{"formmethod image input", `<input id="b" type="image" alt="Go" formmethod="get">`, "", click("b")},
			{"fields named method and elements", `<input type="hidden" name="method"><input type="hidden" name="elements">`, "", click("go")},
		} {
			fill(scripted(c.extra, c.script))
			c.submit()
			wantPost(t, c.name)
		}
	})

	t.Run("a POST form with a GET submitter is submitted by POST in script mode", func(t *testing.T) {
		d := load(`method="post"`, `<button id="b" formmethod="get">Go</button>`, "")
		d.ScriptSubmit = true
		fill(d)
		click("b")()
		wantPost(t, "formmethod on a post form")
	})

	t.Run("a submitter leaving the origin or the window is refused", func(t *testing.T) {
		const other = `formaction="https://other.example.com/x"`
		for name, c := range map[string]struct{ extra, script string }{
			"formaction":                {`<button ` + other + `>Go</button>`, ""},
			"formaction, image input":   {`<input type="image" alt="Go" ` + other + `>`, ""},
			"formaction, outside form":  {"", `document.body.insertAdjacentHTML('beforeend','<button form="f" formaction="https://other.example.com/x">Go</button>')`},
			"formaction, field clobber": {`<input type="hidden" name="elements"><button ` + other + `>Go</button>`, ""},
			"formtarget":                {`<button formtarget="_blank">Go</button>`, ""},
		} {
			for mode, attrs := range map[string]string{"script": "", "post": `method="post"`} {
				d := load(attrs, c.extra, c.script)
				d.ScriptSubmit = mode == "script"
				if err := FillDocument("#pw", d, []byte(browserSecret), call); err == nil {
					t.Errorf("%s, %s: fill accepted", name, mode)
				}
				want := "||" + map[string]string{"script": "get", "post": "post"}[mode]
				if got := eval(`document.getElementById('user').value+'|'+document.getElementById('pw').value+'|'+(document.getElementById('f').getAttribute('method')||'get')`); got != want {
					t.Errorf("%s, %s: fields and method = %q, want %q", name, mode, got, want)
				}
			}
		}
		fill(scripted(`<button formaction="/session" formtarget="_self">Go</button>`, ""))
	})

	t.Run("a page script that takes the submission over still sends it", func(t *testing.T) {
		handler := `e=>{e.preventDefault();fetch('/session',{method:'POST',body:new URLSearchParams(new FormData(f))})}`
		for name, script := range map[string]string{
			"on the form":          `f.addEventListener('submit',` + handler + `)`,
			"delegated":            `document.getElementById('root').addEventListener('submit',` + handler + `)`,
			"stopping propagation": `f.addEventListener('submit',e=>{e.stopPropagation();(` + handler + `)(e)})`,
		} {
			fill(scripted("", script))
			requestSubmit()
			wantPost(t, name)
		}
	})

	t.Run("nothing lingers: a later submission is neither cancelled nor emptied", func(t *testing.T) {
		fill(scripted("", `f.addEventListener('submit',e=>e.preventDefault(),{once:true})`))
		requestSubmit()
		settle()
		if got := requests(); got != "" {
			t.Fatalf("first attempt: requests = %q, want none", got)
		}
		requestSubmit()
		wantPost(t, "second attempt")
	})

	t.Run("a submitter of another method is refused outside script mode", func(t *testing.T) {
		for name, c := range map[string]struct{ extra, script string }{
			"button":        {`<button formmethod="get">Go</button>`, ""},
			"empty value":   {`<button formmethod="">Go</button>`, ""},
			"dialog":        {`<button formmethod="dialog">Go</button>`, ""},
			"image input":   {`<input type="image" alt="Go" formmethod="get">`, ""},
			"outside form":  {"", `document.body.insertAdjacentHTML('beforeend','<button form="f" formmethod="get">Go</button>')`},
			"field clobber": {`<input type="hidden" name="elements"><button formmethod="get">Go</button>`, ""},
		} {
			err := FillDocument("#pw", load(`method="post"`, c.extra, c.script), []byte(browserSecret), call)
			if err == nil || !strings.Contains(err.Error(), "(host)") {
				t.Errorf("%s: error = %v, want a host refusal", name, err)
			}
			if got := eval(`document.getElementById('user').value+'|'+document.getElementById('pw').value`); got != "|" {
				t.Errorf("%s: fields = %q, want empty", name, got)
			}
		}
		fill(load(`method="post"`, `<button id="b" formmethod="POST">Go</button>`, ""))
		click("b")()
		wantPost(t, "formmethod post")
	})

	// refused: a host refusal, nothing written and the form's attributes left alone.
	refused := func(t *testing.T, name string, d Document) {
		t.Helper()
		const state = `[f.getAttribute('method'),...Array.from(document.querySelectorAll('[formmethod]'),b=>b.getAttribute('formmethod'))].join()`
		before := eval(state)
		err := FillDocument("#pw", d, []byte(browserSecret), call)
		if err == nil || !strings.Contains(err.Error(), "(host)") {
			t.Errorf("%s: error = %v, want a host refusal", name, err)
		}
		if got := eval(`document.getElementById('user').value+'|'+document.getElementById('pw').value`); got != "|" {
			t.Errorf("%s: fields = %q, want empty", name, got)
		}
		if got := eval(state); got != before {
			t.Errorf("%s: methods = %q, want %q", name, got, before)
		}
	}

	t.Run("a dialog method is refused in script mode", func(t *testing.T) {
		for _, c := range []struct{ name, attrs, extra, script string }{
			{"form", `method="dialog"`, "", ""},
			{"form, mixed case and fields named method", `method="DiaLog"`, `<input type="hidden" name="method">`, ""},
			{"button", "", `<button formmethod="dialog">Cancel</button>`, ""},
			{"button on a post form, mixed case", `method="post"`, `<button formmethod="DIALOG">Cancel</button>`, ""},
			{"button after a get one", "", `<button formmethod="get">Go</button><button formmethod="dialog">Cancel</button>`, ""},
			{"image input", "", `<input type="image" alt="Cancel" formmethod="dialog">`, ""},
			{"outside the form", "", "", `document.body.insertAdjacentHTML('beforeend','<button form="f" formmethod="dialog">Cancel</button>')`},
		} {
			d := load(c.attrs, c.extra, c.script)
			d.ScriptSubmit = true
			refused(t, c.name, d)
		}
	})

	t.Run("a dialog form is refused outside script mode", func(t *testing.T) {
		refused(t, "form", load(`method="dialog"`, "", ""))
		refused(t, "fields named method", load(`method="dialog"`, `<input type="hidden" name="method" value="post">`, ""))
	})

	t.Run("the method is read from the form, not from a field named method", func(t *testing.T) {
		fill(load(`method="post"`, `<input type="hidden" name="method">`, ""))
		requestSubmit()
		wantPost(t, "post form with a method field")
	})

	t.Run("a base target other than _self is refused", func(t *testing.T) {
		for mode, attrs := range map[string]string{"script": "", "post": `method="post"`} {
			for name, c := range map[string]struct{ extra, script string }{
				"in the page":       {`<base target="_blank">`, ""},
				"named window":      {"", `document.head.insertAdjacentHTML('beforeend','<base target="other">')`},
				"after a _self one": {`<base target="_self"><base target="_blank">`, ""},
			} {
				d := load(attrs, c.extra, c.script)
				d.ScriptSubmit = mode == "script"
				refused(t, name+", "+mode, d)
			}
			for name, extra := range map[string]string{"_self": `<base target="_SELF">`, "empty": `<base target="">`, "no target": `<base href="/">`} {
				d := load(attrs, extra, "")
				d.ScriptSubmit = mode == "script"
				fill(d)
				requestSubmit()
				wantPost(t, "base "+name+", "+mode)
			}
		}
	})

	t.Run("post mode is unchanged", func(t *testing.T) {
		fill(load(`method="post"`, "", ""))
		requestSubmit()
		wantPost(t, "post")
		if err := FillDocument("#pw", load("", "", ""), []byte(browserSecret), call); err == nil {
			t.Error("a form without method must be refused outside script mode")
		}
	})
}
