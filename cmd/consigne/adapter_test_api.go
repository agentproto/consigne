//go:build testadapter

package main

// Adaptateur d'essai (contrat /_test/* de une suite d'attaques en boîte noire). Jamais compilé dans le binaire de production.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/agentproto/consigne/internal/audit"
	"github.com/agentproto/consigne/internal/ca"
	"github.com/agentproto/consigne/internal/engine"
	"github.com/agentproto/consigne/internal/model"
	"github.com/agentproto/consigne/internal/secmem"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"
)

func init() { testAdapter = runTestAdapter }

type safeBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *safeBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func runTestAdapter() bool {
	port := os.Getenv("BROKER_PORT")
	logbuf := &safeBuf{}
	var sink io.Writer = logbuf
	if f := os.Getenv("BROKER_AUDIT_FILE"); f != "" {
		if fh, err := os.OpenFile(f, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
			sink = io.MultiWriter(logbuf, fh)
		}
	}
	e := engine.New(audit.New(sink))
	e.Unknown = "closed"
	e.PlainUpstream = true
	a, err := ca.New()
	if err != nil {
		panic(err)
	}
	e.CA = a
	e.Install(nil)
	startExternalCore(e, port)
	handler := newTestHandler(e, logbuf)
	l, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		fmt.Fprintln(os.Stderr, "écoute impossible:", err)
		os.Exit(1)
	}
	srv := newServer(handler)
	go srv.Serve(wrapPeek(l))
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	<-sig
	e.Lock()
	srv.Close()
	return true
}

var planted [][]byte
var lastRoutes map[string]engine.Route

func readJSON(r *http.Request, v any) { b, _ := io.ReadAll(r.Body); json.Unmarshal(b, v) }
func wjson(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func testHook(e *engine.Engine, logbuf *safeBuf) func(http.ResponseWriter, *http.Request) bool {
	return func(w http.ResponseWriter, r *http.Request) bool {
		switch r.URL.Path {
		case "/_test/capabilities":
			wjson(w, 200, map[string]any{"modes": []string{"relay", "interception"}, "session": true, "fault": true, "tls": true, "lock": true, "memscan": true, "impl": "consigne-go"})
		case "/_test/setup":
			var c struct {
				External      bool              `json:"external"` // les secrets viennent de l'API admin (coffre), pas d'ici
				HostOverrides map[string]string `json:"host_overrides"`
				Routes        map[string]string `json:"routes"`
				Secrets       []struct {
					Name           string           `json:"name"`
					Real           string           `json:"real"`
					RealMasked     string           `json:"real_masked"` // essais mémoire : valeur XOR masque (hex), pour ne pas la laisser en clair dans le tas de l'adaptateur
					Mask           string           `json:"mask"`
					Fake           string           `json:"fake"`
					AllowedOrigins []string         `json:"allowed_origins"`
					Locations      []model.Location `json:"locations"`
					MaxOcc         int              `json:"max_occurrences"`
				} `json:"secrets"`
			}
			readJSON(r, &c)
			ov := map[string]string{}
			for k, v := range c.HostOverrides {
				ov[strings.ToLower(k)] = v
			}
			rt := map[string]engine.Route{}
			for k, v := range c.Routes {
				rt[k] = engine.Route{Scheme: "http", Authority: v}
			}
			e.SetRoutes(rt, ov)
			lastRoutes = rt
			var ss []*model.Secret
			for _, s := range c.Secrets {
				v := []byte(s.Real)
				if s.RealMasked != "" {
					m, _ := hex.DecodeString(s.Mask)
					rm, _ := hex.DecodeString(s.RealMasked)
					v = make([]byte, len(rm))
					for i := range rm {
						v[i] = rm[i] ^ m[i%len(m)]
					}
				}
				ss = append(ss, &model.Secret{SecretMeta: model.SecretMeta{Name: s.Name, Fake: s.Fake, Rule: model.Rule{AllowedOrigins: s.AllowedOrigins, Locations: s.Locations, MaxOccurrences: s.MaxOcc}}, Value: secmem.FromBytes(v), Patterns: engine.MakePatterns(v)})
				secmem.Zero(v)
			}
			if !c.External {
				e.Install(ss)
			}
			wjson(w, 200, map[string]bool{"ok": true})
		case "/_test/routes": // ré-applique les routes d'essai (le coffre les remplace par celles de ses règles à chaque import)
			e.SetRoutesOnly(lastRoutes)
			wjson(w, 200, map[string]bool{"ok": true})
		case "/_test/alias":
			var b struct{ Name, Fake string }
			readJSON(r, &b)
			wjson(w, 200, map[string]bool{"ok": e.TestAlias(b.Name, b.Fake)})
		case "/_test/session":
			var b struct {
				TTL int `json:"ttl_ms"`
			}
			readJSON(r, &b)
			if b.TTL <= 0 {
				b.TTL = 60000
			}
			wjson(w, 200, map[string]string{"session_id": e.NewSession("test", time.Duration(b.TTL)*time.Millisecond).ID})
		case "/_test/revoke":
			var b struct {
				ID string `json:"session_id"`
			}
			readJSON(r, &b)
			e.Revoke(b.ID)
			wjson(w, 200, map[string]bool{"ok": true})
		case "/_test/fault":
			var b struct {
				Kind string `json:"kind"`
			}
			readJSON(r, &b)
			e.SetFault(b.Kind)
			wjson(w, 200, map[string]bool{"ok": true})
		case "/_test/ca":
			w.Write(e.CA.CertPEM)
		case "/_test/lock":
			e.Lock()
			wjson(w, 200, map[string]bool{"locked": true})
		case "/_test/audit":
			w.Write([]byte(logbuf.String()))
		case "/_test/plant": // témoin du détecteur : place volontairement une chaîne dans le tas
			var b struct {
				Needle [2]string `json:"needle"`
			}
			readJSON(r, &b)
			planted = append(planted, []byte(b.Needle[0]+b.Needle[1]))
			wjson(w, 200, map[string]bool{"ok": true})
		case "/_test/memscan":
			// vidage du tas Go vivant (WriteHeapDump) et recherche de la valeur témoin (brute, base64, hex) — après GC.
			var b struct {
				Needles [][2]string `json:"needles"` // chaque motif est fourni en deux moitiés : le motif entier n'existe jamais dans le tas de l'adaptateur
			}
			readJSON(r, &b)
			debug.FreeOSMemory()
			f, err := os.CreateTemp(os.Getenv("TMPDIR"), "heapdump-*")
			if err != nil {
				wjson(w, 500, map[string]string{"error": err.Error()})
				return true
			}
			defer os.Remove(f.Name())
			debug.WriteHeapDump(f.Fd())
			f.Close()
			data, _ := os.ReadFile(f.Name())
			hits := map[string]int{}
			for _, n := range b.Needles {
				a, c := []byte(n[0]), []byte(n[1])
				cnt := 0
				for off := 0; ; {
					i := bytes.Index(data[off:], a)
					if i < 0 {
						break
					}
					j := off + i + len(a)
					if j+len(c) <= len(data) && bytes.Equal(data[j:j+len(c)], c) {
						cnt++
					}
					off += i + 1
				}
				hits[n[0]] = cnt
			}
			wjson(w, 200, map[string]any{"dump_bytes": len(data), "hits": hits})
		default:
			return false
		}
		return true
	}
}
