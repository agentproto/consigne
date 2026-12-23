package admin

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/agentproto/consigne/internal/audit"
	"github.com/agentproto/consigne/internal/model"
)

type consoleSecret struct {
	Name     string     `json:"name"`
	Space    string     `json:"space"`
	Rule     model.Rule `json:"rule"`
	EnvVar   string     `json:"env_var"`
	Profile  string     `json:"profile"`
	Note     string     `json:"note"`
	Created  string     `json:"created"`
	Replaced string     `json:"replaced"`
	LastUsed string     `json:"last_used"`
}

type consoleStatus struct {
	Locked        bool     `json:"locked"`
	Version       string   `json:"version"`
	Passkeys      []string `json:"passkeys"`
	UIFingerprint string   `json:"ui_fingerprint,omitempty"`
}

type consoleLogResponse struct {
	Lines []json.RawMessage `json:"lines"`
	Chain consoleChain      `json:"chain"`
}

type consoleChain struct {
	OK           bool `json:"ok"`
	Lines        int  `json:"lines"`
	AlteredAfter *int `json:"altered_after,omitempty"`
}

func (k *Core) lastUseBySecret() map[string]string {
	b, err := os.ReadFile(k.AuditPath())
	if err != nil {
		return nil
	}
	out := map[string]string{}
	for _, raw := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if len(raw) == 0 {
			continue
		}
		var e struct {
			Time   string `json:"t"`
			Secret string `json:"secret,omitempty"`
			Result string `json:"result"`
		}
		if json.Unmarshal([]byte(raw), &e) != nil || e.Secret == "" || e.Time == "" {
			continue
		}
		switch e.Result {
		case "allow", "deny", "exec", "exec-denied", "fill", "fill-denied", "request", "request-approved", "request-denied":
			out[e.Secret] = e.Time
		}
	}
	return out
}

func verifyChain(data []byte) consoleChain {
	n, err := audit.Verify(data)
	if err == nil {
		return consoleChain{OK: true, Lines: n}
	}
	// n is number of valid lines before failure
	altered := n
	return consoleChain{OK: false, Lines: n, AlteredAfter: &altered}
}

func splitNonEmptyLines(data []byte) [][]byte {
	var out [][]byte
	for _, raw := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		raw = strings.TrimSpace(raw)
		if raw != "" {
			out = append(out, []byte(raw))
		}
	}
	return out
}

func (k *Core) consoleLog(secret, space string, before int, n int) (consoleLogResponse, error) {
	if n <= 0 {
		n = 20
	}
	if n > 200 {
		n = 200
	}
	b, err := os.ReadFile(k.AuditPath())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return consoleLogResponse{}, err
	}
	all := splitNonEmptyLines(b)
	filtered := make([][]byte, 0, len(all))
	for _, raw := range all {
		if secret == "" && space == "" {
			filtered = append(filtered, raw)
			continue
		}
		var e struct {
			Secret string `json:"secret,omitempty"`
			Space  string `json:"space,omitempty"`
		}
		if json.Unmarshal(raw, &e) != nil {
			continue
		}
		if secret != "" && e.Secret != secret {
			continue
		}
		if space != "" {
			sp := e.Space
			if sp == "" && e.Secret != "" {
				sp = model.SpacesOfList(e.Secret) // line written before spaces existed
			}
			if !inList(sp, space) {
				continue
			}
		}
		filtered = append(filtered, raw)
	}
	if before < 0 {
		before = 0
	}
	end := len(filtered) - before
	if end < 0 {
		end = 0
	}
	start := end - n
	if start < 0 {
		start = 0
	}
	page := filtered[start:end]
	lines := make([]json.RawMessage, 0, len(page))
	for _, raw := range page {
		lines = append(lines, json.RawMessage(append([]byte(nil), raw...)))
	}
	return consoleLogResponse{Lines: lines, Chain: verifyChain(b)}, nil
}

func inList(csv, want string) bool {
	for _, x := range strings.Split(csv, ",") {
		if x == want {
			return true
		}
	}
	return false
}

func (k *Core) ConsoleHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/console/secrets", func(w http.ResponseWriter, r *http.Request) {
		space := r.URL.Query().Get("space")
		if space != "" && !model.ValidSpace(space) {
			writeJSON(w, 400, map[string]string{"error": "invalid space"})
			return
		}
		metas := k.List()
		last := k.lastUseBySecret()
		out := make([]consoleSecret, 0, len(metas))
		for _, m := range metas {
			if space != "" && model.SpaceOf(m.Name) != space {
				continue
			}
			out = append(out, consoleSecret{Name: m.Name, Space: model.SpaceOf(m.Name), Rule: m.Rule, EnvVar: m.EnvVar, Profile: m.Profile, Note: m.Note, Created: m.Created, Replaced: m.Replaced, LastUsed: last[m.Name]})
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
		writeJSON(w, 200, out)
	})
	mux.HandleFunc("GET /v1/console/log", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		before, _ := strconv.Atoi(r.URL.Query().Get("before"))
		space := r.URL.Query().Get("space")
		if space != "" && !model.ValidSpace(space) {
			writeJSON(w, 400, map[string]string{"error": "invalid space"})
			return
		}
		resp, err := k.consoleLog(r.URL.Query().Get("secret"), space, before, n)
		if err != nil {
			writeJSON(w, 500, map[string]string{"error": "cannot read the log"})
			return
		}
		writeJSON(w, 200, resp)
	})
	mux.HandleFunc("GET /v1/console/spaces", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, k.Spaces())
	})
	mux.HandleFunc("GET /v1/console/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, consoleStatus{Locked: !k.Unlocked(), Version: k.Version, Passkeys: []string{}, UIFingerprint: ""})
	})
	return mux
}

// consolePeerCred is the peer-credential lookup used by the console socket;
// tests can replace it to exercise a non-allowed UID.
var consolePeerCred = peerCred

// ServeConsoleSocket exposes a read-only console API on a separate Unix socket.
// The socket is mode 0666 so the allowed UID can connect across users; every
// request is allowed only from the expected UID.
func (k *Core) ServeConsoleSocket(path string, uid int) (net.Listener, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || uid < 0 {
		return nil, errors.New("invalid console socket configuration")
	}
	parent, err := openBrowserSocketDirectory(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	original, err := parent.Stat()
	if err != nil {
		return nil, err
	}
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("the socket path already contains a file")
		}
		// Same probe as the browser socket: never unlink a live socket, so a
		// second daemon refuses to steal the path from the first.
		if dialed, dialErr := net.DialTimeout("unix", path, 100*time.Millisecond); dialErr == nil {
			dialed.Close()
			return nil, errors.New("console socket already active")
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	// syscall.Umask is process-wide: any file another goroutine creates while
	// it is set is created stricter (0600) than usual. That is acceptable here:
	// it is only ever more restrictive, the window covers one bind call at
	// startup, and the socket is widened explicitly with Chmod below.
	old := syscall.Umask(0o177)
	l, err := net.Listen("unix", path)
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	after, err := os.Lstat(filepath.Dir(path))
	if err != nil || !os.SameFile(original, after) {
		l.Close()
		return nil, errors.New("console socket directory replaced")
	}
	if err := os.Chmod(path, 0o666); err != nil {
		l.Close()
		return nil, err
	}
	limited := &limitListener{Listener: l, sem: make(chan struct{}, 16)}
	handler := k.ConsoleHandler()
	denials := newDenialLimiter(consoleDenyWindow, consoleDenyMaxPeers)
	go func() {
		for {
			c, err := limited.Accept()
			if err != nil {
				return
			}
			conn := c.(*limitConn).Conn
			go func() {
				defer c.Close()
				peerUID, peerPID, ok := consolePeerCred(conn)
				if !ok || peerUID != uid {
					key := peerUID
					if !ok {
						key = -1
					}
					if log, suppressed := denials.allow(key, time.Now()); log {
						reason := "uid refused"
						if suppressed > 0 {
							reason += " (" + strconv.Itoa(suppressed) + " similar refusals suppressed)"
						}
						k.E.Audit.Record(audit.Event{Result: "console-denied", Reason: reason, Peer: peerString(peerUID, peerPID, ok)})
					}
					drainRefusedRequest(conn)
					writeConsoleHTTPError(conn, http.StatusForbidden, "peer not authorized")
					return
				}
				serveConsoleConn(k, conn, handler, peerUID, peerPID)
			}()
		}
	}()
	return l, nil
}

const (
	consoleDenyWindow   = 10 * time.Second
	consoleDenyMaxPeers = 256
)

// denialLimiter coalesces refusal audit records: at most one line per peer
// UID per window, carrying the number of refusals suppressed since the
// previous line. State is bounded by maxPeers.
type denialLimiter struct {
	mu       sync.Mutex
	window   time.Duration
	maxPeers int
	peers    map[int]*denialState
}

type denialState struct {
	last       time.Time
	suppressed int
}

func newDenialLimiter(window time.Duration, maxPeers int) *denialLimiter {
	return &denialLimiter{window: window, maxPeers: maxPeers, peers: map[int]*denialState{}}
}

// allow reports whether this refusal should be written to the audit log and
// how many refusals from the same peer were dropped since the last written one.
func (d *denialLimiter) allow(key int, now time.Time) (bool, int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	st, ok := d.peers[key]
	if !ok {
		if len(d.peers) >= d.maxPeers {
			for k, v := range d.peers {
				if now.Sub(v.last) >= d.window {
					delete(d.peers, k)
				}
			}
		}
		if len(d.peers) >= d.maxPeers {
			// Table full of active peers: drop the line rather than grow.
			return false, 0
		}
		d.peers[key] = &denialState{last: now}
		return true, 0
	}
	if now.Sub(st.last) < d.window {
		st.suppressed++
		return false, 0
	}
	n := st.suppressed
	st.suppressed = 0
	st.last = now
	return true, n
}

func peerString(uid, pid int, ok bool) string {
	if !ok {
		return "uid=? pid=?"
	}
	return "uid=" + strconv.Itoa(uid) + " pid=" + strconv.Itoa(pid)
}

// Bounds for reading a refused peer's request before answering it.
const (
	refusedDrainMax      = 16 << 10
	refusedDrainDeadline = 250 * time.Millisecond
)

// refusedDrainSem bounds how many refused peers are drained at once, so
// refused connections cannot hold the listener slots for long. When it is
// full the drain is skipped and the 403 is sent immediately.
var refusedDrainSem = make(chan struct{}, 4)

// drainRefusedRequest reads and discards the request head of a refused peer
// (up to the blank line ending the headers), bounded in size and time, so a
// well-behaved client has finished writing before the 403 is sent and the
// connection closed; otherwise its write could fail with EPIPE/ECONNRESET.
// A slow or silent peer is never waited on beyond the short deadline.
//
// Only the head is drained, not a request body. That is fine: the console
// API is read-only GET and the peer is refused anyway. Do not extend this to
// read bodies.
func drainRefusedRequest(conn net.Conn) {
	select {
	case refusedDrainSem <- struct{}{}:
		defer func() { <-refusedDrainSem }()
	default:
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(refusedDrainDeadline))
	buf := make([]byte, 4096)
	var tail []byte
	total := 0
	for total < refusedDrainMax {
		n, err := conn.Read(buf)
		total += n
		tail = append(tail, buf[:n]...)
		if bytes.Contains(tail, []byte("\r\n\r\n")) {
			return
		}
		if len(tail) > 3 {
			tail = tail[len(tail)-3:]
		}
		if err != nil {
			return
		}
	}
}

func writeConsoleHTTPError(conn net.Conn, code int, msg string) {
	body, _ := json.Marshal(map[string]string{"error": msg})
	_, _ = io.WriteString(conn, "HTTP/1.1 "+strconv.Itoa(code)+" "+http.StatusText(code)+"\r\nContent-Type: application/json\r\nContent-Length: "+strconv.Itoa(len(body))+"\r\nConnection: close\r\n\r\n")
	_, _ = conn.Write(body)
}

func serveConsoleConn(k *Core, conn net.Conn, handler http.Handler, uid, pid int) {
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	rd := bufio.NewReader(conn)
	req, err := http.ReadRequest(rd)
	if err != nil {
		return
	}
	req.RemoteAddr = peerString(uid, pid, true)
	rec := &consoleRecorder{header: make(http.Header)}
	allowed := req.Method == http.MethodGet && (req.URL.Path == "/v1/console/secrets" || req.URL.Path == "/v1/console/log" || req.URL.Path == "/v1/console/spaces" || req.URL.Path == "/v1/console/status")
	peer := peerString(uid, pid, true)
	if !allowed {
		k.E.Audit.Record(audit.Event{Result: "console-denied", Reason: cleanText(req.Method+" "+req.URL.Path, 200), Peer: peer})
		rec.Header().Set("Content-Type", "application/json")
		rec.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(rec).Encode(map[string]string{"error": "unknown route"})
	} else {
		k.E.Audit.Record(audit.Event{Result: "console", Reason: cleanText(req.Method+" "+req.URL.Path, 200), Peer: peer})
		handler.ServeHTTP(rec, req)
	}
	if rec.code == 0 {
		rec.code = 200
	}
	body := []byte(rec.body.String())
	if rec.header.Get("Content-Type") == "" {
		rec.header.Set("Content-Type", "application/json")
	}
	_, _ = io.WriteString(conn, "HTTP/1.1 "+strconv.Itoa(rec.code)+" "+http.StatusText(rec.code)+"\r\n")
	for hk, vals := range rec.header {
		for _, v := range vals {
			_, _ = io.WriteString(conn, hk+": "+v+"\r\n")
		}
	}
	_, _ = io.WriteString(conn, "Content-Length: "+strconv.Itoa(len(body))+"\r\nConnection: close\r\n\r\n")
	_, _ = conn.Write(body)
}

type consoleRecorder struct {
	header http.Header
	body   strings.Builder
	code   int
}

func (r *consoleRecorder) Header() http.Header { return r.header }
func (r *consoleRecorder) Write(b []byte) (int, error) {
	if r.code == 0 {
		r.code = 200
	}
	return r.body.Write(b)
}
func (r *consoleRecorder) WriteHeader(statusCode int) { r.code = statusCode }
