package cdp

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeCDP : faux navigateur DevTools local (HTTP /json/list + WebSocket). Il note chaque requête CDP reçue.
type fakeCDP struct {
	srv   *httptest.Server
	mu    sync.Mutex
	calls []fakeCall
	page  string
	reply string // statut renvoyé par Runtime.callFunctionOn (JSON)
}

type fakeCall struct{ Method, Raw string }

func newFake(pageURL, reply string) *fakeCDP {
	f := &fakeCDP{page: pageURL, reply: reply}
	mux := http.NewServeMux()
	mux.HandleFunc("/json/list", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `[{"type":"page","url":%q,"webSocketDebuggerUrl":"ws://%s/devtools/page/1"},{"type":"service_worker","url":"x","webSocketDebuggerUrl":"ws://%s/devtools/page/2"}]`, f.page, r.Host, r.Host)
	})
	mux.HandleFunc("/devtools/page/1", f.ws)
	f.srv = httptest.NewServer(mux)
	return f
}

func (f *fakeCDP) answer(method string) string {
	switch method {
	case "Page.getFrameTree":
		return `{"frameTree":{"frame":{"id":"F1"}}}`
	case "Page.createIsolatedWorld":
		return `{"executionContextId":7}`
	case "Runtime.evaluate":
		return `{"result":{"type":"object","subtype":"node","objectId":"obj-1"}}`
	case "Runtime.callFunctionOn":
		return `{"result":{"type":"object","value":` + f.reply + `}}`
	}
	return `{}`
}

// valueCalls : nombre de requêtes qui contiennent v ; inScript : la valeur figure-t-elle dans un texte de script ?
func (f *fakeCDP) valueCalls(v string) (n int, inScript bool) {
	for _, c := range f.calls {
		if strings.Contains(c.Raw, v) {
			n++
		}
		var m struct {
			Params struct {
				Expression          string
				FunctionDeclaration string
			}
		}
		json.Unmarshal([]byte(c.Raw), &m)
		if strings.Contains(m.Params.Expression, v) || strings.Contains(m.Params.FunctionDeclaration, v) {
			inScript = true
		}
	}
	return
}

func (f *fakeCDP) ws(w http.ResponseWriter, r *http.Request) {
	h, _ := w.(http.Hijacker)
	c, rw, _ := h.Hijack()
	defer c.Close()
	sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(sum[:]))
	rw.Flush()
	for {
		msg, err := readClientFrame(rw.Reader)
		if err != nil {
			return
		}
		var req struct {
			ID     int
			Method string
		}
		json.Unmarshal(msg, &req)
		f.mu.Lock()
		f.calls = append(f.calls, fakeCall{req.Method, string(msg)})
		f.mu.Unlock()
		writeServerFrame(c, []byte(`{"method":"Noise.event","params":{}}`))
		writeServerFrame(c, []byte(fmt.Sprintf(`{"id":%d,"result":%s}`, req.ID, f.answer(req.Method))))
	}
}

func readClientFrame(r *bufio.Reader) ([]byte, error) {
	var hd [2]byte
	if _, err := io.ReadFull(r, hd[:]); err != nil {
		return nil, err
	}
	n := uint64(hd[1] & 0x7f)
	if n == 126 {
		var e [2]byte
		io.ReadFull(r, e[:])
		n = uint64(binary.BigEndian.Uint16(e[:]))
	} else if n == 127 {
		var e [8]byte
		io.ReadFull(r, e[:])
		n = binary.BigEndian.Uint64(e[:])
	}
	var mask [4]byte
	io.ReadFull(r, mask[:])
	p := make([]byte, n)
	io.ReadFull(r, p)
	for i := range p {
		p[i] ^= mask[i%4]
	}
	return p, nil
}

func writeServerFrame(c net.Conn, p []byte) {
	h := []byte{0x81}
	switch n := len(p); {
	case n < 126:
		h = append(h, byte(n))
	default:
		h = append(h, 126, byte(n>>8), byte(n))
	}
	c.Write(append(h, p...))
}

func (f *fakeCDP) base() string { return strings.Replace(f.srv.URL, "localhost", "127.0.0.1", 1) }

const secretVal = "S3cr3t-valeur-de-test"

func req(f *fakeCDP, hosts ...string) Request {
	return Request{CDP: f.base(), Selector: "input[type=password]", AllowHosts: hosts, Value: []byte(secretVal)}
}

func hostPort(f *fakeCDP) string { return strings.TrimPrefix(f.base(), "http://") }

func TestFillOK(t *testing.T) {
	f := newFake("http://127.0.0.1:8080/login", `{"s":"ok","origin":"http://127.0.0.1:8080","type":"password"}`)
	defer f.srv.Close()
	res, err := Fill(req(f, "127.0.0.1:8080"))
	if err != nil || res.Origin != "http://127.0.0.1:8080" || res.Type != "password" {
		t.Fatalf("%+v %v", res, err)
	}
	n, inScript := f.valueCalls(secretVal)
	if n != 1 || inScript {
		t.Fatalf("la valeur doit voyager une seule fois, en argument et jamais dans un script : n=%d inScript=%v", n, inScript)
	}
	var methods []string
	for _, c := range f.calls {
		methods = append(methods, c.Method)
	}
	if strings.Join(methods, " ") != "Page.getFrameTree Page.createIsolatedWorld Runtime.evaluate Runtime.callFunctionOn Runtime.callFunctionOn" {
		t.Fatalf("séquence : %v", methods)
	}
	if !strings.Contains(f.calls[1].Raw, "consigne") || !strings.Contains(f.calls[2].Raw, `"contextId":7`) {
		t.Fatal("pas de monde isolé")
	}
	if strings.Contains(fmt.Sprint(res), "S3cr3t") {
		t.Fatal("la valeur ressort")
	}
}

func TestFillRefusesForeignHostBeforeSendingValue(t *testing.T) {
	f := newFake("https://evil.example.net/login", `{"s":"ok"}`)
	defer f.srv.Close()
	_, err := Fill(req(f, "accounts.example.com"))
	if err == nil || !strings.Contains(err.Error(), "non autorisé") {
		t.Fatalf("%v", err)
	}
	if len(f.calls) != 0 {
		t.Fatalf("requête CDP envoyée à une page non autorisée : %v", f.calls)
	}
}

func TestFillVerifyBlocksBeforeAnyCall(t *testing.T) {
	f := newFake("http://127.0.0.1:8080/login", `{"s":"ok"}`)
	defer f.srv.Close()
	r := req(f, "127.0.0.1:8080")
	r.Verify = func(host, port string) error { return errors.New("pas un navigateur") }
	_, err := Fill(r)
	if err == nil || !strings.Contains(err.Error(), "valeur non envoyée") || len(f.calls) != 0 {
		t.Fatalf("%v %v", err, f.calls)
	}
	var seen string
	r.Verify = func(host, port string) error { seen = host + ":" + port; return nil }
	if _, err := Fill(r); err != nil || seen != hostPort(f) {
		t.Fatalf("%v %q", err, seen)
	}
}

func TestFillInPageRefusals(t *testing.T) {
	for _, c := range []struct{ reply, want string }{
		{`{"s":"bad-type","type":"text"}`, "champ refusé"},
		{`{"s":"host"}`, "écriture refusée"},
		{`{"s":"iframe"}`, "écriture refusée"},
		{`{"s":"disabled"}`, "désactivé"},
	} {
		f := newFake("http://127.0.0.1:8080/login", c.reply)
		_, err := Fill(req(f, "127.0.0.1:8080"))
		n, _ := f.valueCalls(secretVal)
		f.srv.Close()
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s : %v", c.reply, err)
		}
		if n != 0 {
			t.Errorf("%s : la valeur a été envoyée malgré le refus du contrôle préalable", c.reply)
		}
	}
}

func TestFillGuards(t *testing.T) {
	f := newFake("http://127.0.0.1:8080/login", `{"s":"ok"}`)
	defer f.srv.Close()
	if _, err := Fill(req(f)); err == nil {
		t.Fatal("sans hôte autorisé")
	}
	for _, bad := range []string{"http://example.com:9222", "http://localhost:9222", "https://127.0.0.1:9222", "http://127.0.0.1", "http://user@127.0.0.1:9222", "http://127.0.0.1:9222/x", "http://10.0.0.1:9222"} {
		r := req(f, "127.0.0.1:8080")
		r.CDP = bad
		if _, err := Fill(r); err == nil {
			t.Errorf("--cdp %q accepté", bad)
		}
	}
	r := req(f, "127.0.0.1:8080")
	r.PageURLPrefix = "https://autre"
	if _, err := Fill(r); err == nil {
		t.Fatal("préfixe non concordant")
	}
	if len(f.calls) != 0 {
		t.Fatal("appel inattendu")
	}
}

func TestFillNoRedirect(t *testing.T) {
	hit := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer other.Close()
	red := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL+"/json/list", 302) }))
	defer red.Close()
	_, err := Fill(Request{CDP: strings.Replace(red.URL, "localhost", "127.0.0.1", 1), Selector: "x", AllowHosts: []string{"127.0.0.1:1"}, Value: []byte(secretVal)})
	if err == nil || hit {
		t.Fatalf("redirection suivie : %v hit=%v", err, hit)
	}
}

func TestPageAllowed(t *testing.T) {
	cases := []struct {
		allow []string
		url   string
		ok    bool
	}{
		{[]string{"accounts.example.com"}, "https://accounts.example.com/signin", true},
		{[]string{"accounts.example.com"}, "https://accounts.example.com:443/signin", true},
		{[]string{"accounts.example.com"}, "https://accounts.example.com:8443/signin", false},
		{[]string{"accounts.example.com:8443"}, "https://accounts.example.com:8443/", true},
		{[]string{"accounts.example.com:8443"}, "https://accounts.example.com/", false},
		{[]string{"accounts.example.com"}, "http://accounts.example.com/signin", false},
		{[]string{"accounts.example.com"}, "https://accounts.example.com.evil.net/", false},
		{[]string{"accounts.example.com"}, "https://evil.net/accounts.example.com", false},
		{[]string{"accounts.example.com"}, "https://accounts.example.com@evil.net/", false},
		{[]string{"*.example.com"}, "https://a.example.com/", true},
		{[]string{"*.example.com"}, "https://a.example.com:8443/", false},
		{[]string{"*.example.com:8443"}, "https://a.example.com:8443/", true},
		{[]string{"*.example.com"}, "https://example.com/", false},
		{[]string{"*.example.com"}, "https://notexample.com/", false},
		{[]string{"127.0.0.1:8080"}, "http://127.0.0.1:8080/x", true},
		{[]string{"127.0.0.1:8080"}, "http://127.0.0.1:9090/x", false},
		{[]string{"127.0.0.1"}, "http://127.0.0.1:9090/x", false},
		{[]string{"example.com"}, "http://example.com/", false},
		{[]string{"example.com"}, "javascript:alert(1)", false},
		{[]string{"example.com"}, "about:blank", false},
	}
	for _, c := range cases {
		if _, ok := PageAllowed(c.allow, c.url); ok != c.ok {
			t.Errorf("%v %s : %v", c.allow, c.url, ok)
		}
	}
	for _, bad := range []string{"*", "*.com", "https://a.com", "a.com/x", "*.github.io", "*.vercel.app", "*.co.uk", "*.Pages.dev", "a.*.example.com"} {
		if ValidHosts([]string{bad}) == nil {
			t.Errorf("ValidHosts accepte %q", bad)
		}
	}
	for _, good := range []string{"a.example.com", "*.example.com", "127.0.0.1:80", "mon.github.io", "*.mon.github.io"} {
		if err := ValidHosts([]string{good}); err != nil {
			t.Errorf("ValidHosts refuse %q : %v", good, err)
		}
	}
}

func TestBrowserName(t *testing.T) {
	for _, n := range []string{"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/usr/bin/chromium", "/opt/x/headless_shell"} {
		if !BrowserName(n) {
			t.Errorf("%s", n)
		}
	}
	for _, n := range []string{"/usr/bin/python3", "/opt/homebrew/bin/node", "/tmp/chrome-fake.sh", ""} {
		if BrowserName(n) {
			t.Errorf("%s accepté", n)
		}
	}
}

// Faux serveur WebSocket hostile : trames invalides.
func TestWSRejectsBadFrames(t *testing.T) {
	for name, frame := range map[string][]byte{
		"masquée":        {0x81, 0x80 | 2, 1, 2, 3, 4, 'h', 'i'},
		"continuation":   {0x80, 2, 'h', 'i'},
		"ping long":      {0x89, 126, 0, 200},
		"ping fragmenté": {0x09, 1, 'x'},
		"bits réservés":  {0xC1, 2, 'h', 'i'},
		"opcode inconnu": {0x83, 1, 'x'},
	} {
		srv, cl := net.Pipe()
		go func(b []byte) { srv.Write(b); srv.Close() }(frame)
		c := &Conn{c: cl, r: bufio.NewReader(cl)}
		if _, err := c.readMessage(); err == nil {
			t.Errorf("%s : trame acceptée", name)
		}
		cl.Close()
	}
}
