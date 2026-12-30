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

	// load serves a sign-in form with the given attributes and page script.
	load := func(attrs, script string) Document {
		t.Helper()
		mu.Lock()
		page = `<!doctype html><div id="root"><form id="f" action="/session" ` + attrs + `>` +
			`<input id="user" name="user" type="text"><input id="pw" name="pw" type="password">` +
			`<button>Sign in</button></form></div><script>var f=document.getElementById('f');` + script + `</script>`
		sent = nil
		mu.Unlock()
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
	fill := func(d Document) {
		t.Helper()
		if err := FillDocument("#pw", d, []byte(browserSecret), call); err != nil {
			t.Fatal(err)
		}
	}
	requestSubmit := func() { eval(`document.getElementById('f').requestSubmit()`) }
	enter := func() {
		eval(`document.getElementById('pw').focus()`)
		for _, typ := range []string{"keyDown", "keyUp"} {
			if _, err := call("Input.dispatchKeyEvent", map[string]any{"type": typ, "key": "Enter", "code": "Enter", "text": "\r", "windowsVirtualKeyCode": 13}); err != nil {
				t.Fatal(err)
			}
		}
	}
	click := func() { eval(`document.querySelector('button').click()`) }
	settle := func() { time.Sleep(500 * time.Millisecond) } // time for a navigation to reach the server

	t.Run("native submission of a form without method is blocked", func(t *testing.T) {
		for name, script := range map[string]string{
			"no handler":               ``,
			"stop on the form":         `f.addEventListener('submit',e=>e.stopPropagation())`,
			"stop on an ancestor":      `document.getElementById('root').addEventListener('submit',e=>e.stopPropagation())`,
			"handler without takeover": `window.addEventListener('submit',()=>{})`,
		} {
			for how, submit := range map[string]func(){"requestSubmit": requestSubmit, "Enter": enter, "button": click} {
				d := load("", script)
				d.ScriptSubmit = true
				fill(d)
				submit()
				settle()
				if got := requests(); got != "" {
					t.Errorf("%s, %s: a request reached the action: %q", name, how, got)
				}
				if got := eval(`location.search+'|'+document.getElementById('user').value+'|'+document.getElementById('pw').value`); got != "||" {
					t.Errorf("%s, %s: address and fields = %q, want empty", name, how, got)
				}
			}
		}
	})

	t.Run("a page script that takes the submission over still sends it", func(t *testing.T) {
		handler := `e=>{e.preventDefault();fetch('/session',{method:'POST',body:new URLSearchParams(new FormData(f))})}`
		for name, script := range map[string]string{
			"on the form":          `f.addEventListener('submit',` + handler + `)`,
			"delegated":            `document.getElementById('root').addEventListener('submit',` + handler + `)`,
			"stopping propagation": `f.addEventListener('submit',e=>{e.stopPropagation();(` + handler + `)(e)})`,
		} {
			d := load("", script)
			d.ScriptSubmit = true
			fill(d)
			requestSubmit()
			settle()
			if got, want := requests(), "POST  user=alice&pw="+browserSecret; got != want {
				t.Errorf("%s: requests = %q, want %q", name, got, want)
			}
		}
	})

	t.Run("post mode is unchanged", func(t *testing.T) {
		fill(load(`method="post"`, ``))
		requestSubmit()
		settle()
		if got, want := requests(), "POST  user=alice&pw="+browserSecret; got != want {
			t.Errorf("requests = %q, want %q", got, want)
		}
		if err := FillDocument("#pw", load("", ``), []byte(browserSecret), call); err == nil {
			t.Error("a form without method must be refused outside script mode")
		}
	})
}
