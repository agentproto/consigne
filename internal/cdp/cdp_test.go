package cdp

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeCDP : faux navigateur DevTools local (HTTP /json/list + WebSocket). Il note les expressions évaluées.
type fakeCDP struct {
	srv   *httptest.Server
	mu    sync.Mutex
	exprs []string
	page  string
	reply string // valeur JSON renvoyée par Runtime.evaluate
}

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
			Params struct{ Expression string }
		}
		json.Unmarshal(msg, &req)
		f.mu.Lock()
		f.exprs = append(f.exprs, req.Params.Expression)
		f.mu.Unlock()
		out := fmt.Sprintf(`{"method":"Noise.event","params":{}}`)
		writeServerFrame(c, []byte(out))
		resp := fmt.Sprintf(`{"id":%d,"result":{"result":{"type":"object","value":%s}}}`, req.ID, f.reply)
		writeServerFrame(c, []byte(resp))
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

func (f *fakeCDP) base() string { return f.srv.URL }

func req(f *fakeCDP, hosts ...string) Request {
	return Request{CDP: f.base(), Selector: "input[type=password]", AllowHosts: hosts, Value: []byte("S3cr3t-valeur-de-test")}
}

func TestFillOK(t *testing.T) {
	f := newFake("http://127.0.0.1:8080/login", `{"s":"ok","origin":"http://127.0.0.1:8080","type":"password"}`)
	defer f.srv.Close()
	res, err := Fill(req(f, "127.0.0.1:8080"))
	if err != nil || res.Origin != "http://127.0.0.1:8080" || res.Type != "password" {
		t.Fatalf("%+v %v", res, err)
	}
	if len(f.exprs) != 1 || strings.Count(f.exprs[0], "S3cr3t-valeur-de-test") != 1 || !strings.Contains(f.exprs[0], "input[type=password]") {
		t.Fatalf("expression : %v", f.exprs)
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
	if len(f.exprs) != 0 {
		t.Fatalf("la valeur a été envoyée à une page non autorisée : %v", f.exprs)
	}
	if strings.Contains(err.Error(), "S3cr3t") {
		t.Fatal("la valeur dans l'erreur")
	}
}

func TestFillInPageRefusals(t *testing.T) {
	for _, c := range []struct{ reply, want string }{
		{`{"s":"bad-type","type":"text"}`, "champ refusé"},
		{`{"s":"host"}`, "rien n'a été écrit"},
		{`{"s":"iframe"}`, "rien n'a été écrit"},
		{`{"s":"no-element"}`, "aucun champ"},
		{`{"s":"disabled"}`, "désactivé"},
	} {
		f := newFake("http://127.0.0.1:8080/login", c.reply)
		_, err := Fill(req(f, "127.0.0.1"))
		f.srv.Close()
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s : %v", c.reply, err)
		}
	}
}

func TestFillGuards(t *testing.T) {
	f := newFake("http://127.0.0.1:8080/login", `{"s":"ok"}`)
	defer f.srv.Close()
	r := req(f)
	if _, err := Fill(r); err == nil {
		t.Fatal("sans hôte autorisé")
	}
	r = req(f, "127.0.0.1")
	r.CDP = "http://example.com:9222"
	if _, err := Fill(r); err == nil || !strings.Contains(err.Error(), "boucle locale") {
		t.Fatalf("CDP distant accepté : %v", err)
	}
	r = req(f, "127.0.0.1")
	r.PageURLPrefix = "https://autre"
	if _, err := Fill(r); err == nil {
		t.Fatal("préfixe non concordant")
	}
	if len(f.exprs) != 0 {
		t.Fatal("évaluation inattendue")
	}
}

func TestPageAllowed(t *testing.T) {
	cases := []struct {
		allow []string
		url   string
		ok    bool
	}{
		{[]string{"accounts.example.com"}, "https://accounts.example.com/signin", true},
		{[]string{"accounts.example.com"}, "http://accounts.example.com/signin", false},
		{[]string{"accounts.example.com"}, "https://accounts.example.com.evil.net/", false},
		{[]string{"accounts.example.com"}, "https://evil.net/accounts.example.com", false},
		{[]string{"accounts.example.com"}, "https://accounts.example.com@evil.net/", false},
		{[]string{"*.example.com"}, "https://a.example.com/", true},
		{[]string{"*.example.com"}, "https://example.com/", false},
		{[]string{"*.example.com"}, "https://notexample.com/", false},
		{[]string{"127.0.0.1:8080"}, "http://127.0.0.1:8080/x", true},
		{[]string{"127.0.0.1:8080"}, "http://127.0.0.1:9090/x", false},
		{[]string{"127.0.0.1"}, "http://127.0.0.1:9090/x", true},
		{[]string{"example.com"}, "http://example.com/", false},
		{[]string{"example.com"}, "javascript:alert(1)", false},
		{[]string{"example.com"}, "about:blank", false},
	}
	for _, c := range cases {
		if _, ok := PageAllowed(c.allow, c.url); ok != c.ok {
			t.Errorf("%v %s : %v", c.allow, c.url, ok)
		}
	}
	if ValidHosts([]string{"*"}) == nil || ValidHosts([]string{"*.com"}) == nil || ValidHosts([]string{"https://a.com"}) == nil || ValidHosts([]string{"a.com/x"}) == nil || ValidHosts([]string{"a.example.com", "*.example.com", "127.0.0.1:80"}) != nil {
		t.Fatal("ValidHosts")
	}
}
