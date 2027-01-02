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
	// LastUsed: last successful use (proxy allow, exec, fill). Refusals and access requests do not count.
	LastUsed string `json:"last_used"`
	// LastAttempt: last event of any kind about the secret (use, refusal, access request).
	LastAttempt string `json:"last_attempt"`
}

type consoleStatus struct {
	Locked        bool           `json:"locked"`
	Version       string         `json:"version"`
	Counts        *consoleCounts `json:"counts,omitempty"` // absent while the vault is locked
	UIFingerprint string         `json:"ui_fingerprint,omitempty"`
}

type consoleCounts struct {
	Secrets         int `json:"secrets"`
	Spaces          int `json:"spaces"`
	PendingRequests int `json:"pending_requests"`
	ActiveSessions  int `json:"active_sessions"`
	ActiveGrants    int `json:"active_grants"`
}

// consoleRequest: a pending access request as the console sees it. Never a value.
type consoleRequest struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"` // space | secret
	Space     string `json:"space"`
	Secret    string `json:"secret,omitempty"`
	Requester string `json:"requester"`        // attested peer ("uid=N") when known, else empty
	Client    string `json:"client,omitempty"` // label supplied by the requester (untrusted)
	Reason    string `json:"reason"`
	Created   string `json:"created"`
	TTL       string `json:"ttl,omitempty"` // requested grant lifetime (space requests); requests themselves do not expire
	Status    string `json:"status"`
	Decided   string `json:"decided,omitempty"`
	// CooldownUntil: a denied space request blocks the same requester from asking for that space again until then
	// (the same rule that refuses new requests on the agent lane); present only while it applies.
	CooldownUntil string `json:"cooldown_until,omitempty"`
}

type consoleGrant struct {
	ID      string `json:"id"`
	Space   string `json:"space"`
	Label   string `json:"label"`
	PeerUID *int   `json:"peer_uid"` // null: not yet bound to a peer
	Created string `json:"created"`
	Expires string `json:"expires"`
	Via     string `json:"via"`
}

type consoleSpaceState struct {
	Space           string           `json:"space"`
	Policy          string           `json:"policy"`
	Secrets         int              `json:"secrets"`
	ActiveGrants    []consoleGrant   `json:"active_grants"`
	PendingRequests []consoleRequest `json:"pending_requests"`
}

// consoleBrowser: a browser enrollment as the console sees it. Metadata only:
// no value, no revision, no selector.
type consoleBrowser struct {
	Name      string `json:"name"`
	Account   string `json:"account"`
	Origin    string `json:"origin"`
	Principal string `json:"principal"`
	Instance  string `json:"instance"`
	Access    string `json:"access"` // effective policy: free, human, agent:identifier or deny
	Submit    string `json:"submit"` // form submission the enrollment accepts: post or script
	// LastUsed: last successful fill of this reference. LastAttempt: last
	// event of any kind about it, refusals included.
	LastUsed    string `json:"last_used"`
	LastAttempt string `json:"last_attempt"`
}

func toConsoleBrowser(m BrowserCredential, used, attempt map[string]string) consoleBrowser {
	return consoleBrowser{Name: m.Name, Account: m.Account, Origin: m.Origin, Principal: m.Principal,
		Instance: m.Instance, Access: m.policy(), Submit: m.SubmitMode(),
		LastUsed: used[m.Name], LastAttempt: attempt[m.Name]}
}

func toConsoleRequest(r Request) consoleRequest {
	c := consoleRequest{ID: r.ID, Kind: "secret", Space: r.Space, Secret: r.Secret, Client: r.Client, Reason: r.Reason, Created: r.Created, TTL: r.TTL, Status: r.Status}
	if r.Space != "" {
		c.Kind = "space"
	} else {
		c.Space = model.SpaceOf(r.Secret)
	}
	if r.UID != nil {
		c.Requester = "uid=" + strconv.Itoa(*r.UID)
	}
	c.Decided = r.Decided
	if r.Status == "denied" && r.Space != "" {
		if t, err := time.Parse(time.RFC3339, r.Decided); err == nil && time.Now().Before(t.Add(denyCooldown)) {
			c.CooldownUntil = t.Add(denyCooldown).UTC().Format(time.RFC3339)
		}
	}
	return c
}

func toConsoleGrant(g Grant) consoleGrant {
	return consoleGrant{ID: g.ID, Space: g.Space, Label: g.Label, PeerUID: g.UID, Created: g.Created.UTC().Format(time.RFC3339), Expires: g.Expires.UTC().Format(time.RFC3339), Via: g.Via}
}

// consoleLocked answers 423 vault_locked and reports whether it did: a locked vault is not an empty one.
func (k *Core) consoleLocked(w http.ResponseWriter) bool {
	if k.Unlocked() {
		return false
	}
	writeJSON(w, http.StatusLocked, map[string]string{"error": "vault is locked", "code": "vault_locked"})
	return true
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

// lastUseBySecret returns, per secret, the last successful use (proxy allow, exec, fill) and the last attempt of
// any kind (uses, refusals, access requests).
//
// The scan is cached per audit file by size and modification time: an unchanged log is not parsed again.
// The returned maps are shared and must not be modified.
func (k *Core) lastUseBySecret() (used, attempt map[string]string) {
	path := k.AuditPath()
	st, err := os.Stat(path)
	if err != nil {
		return nil, nil
	}
	lastUseMu.Lock()
	defer lastUseMu.Unlock()
	if c, ok := lastUseCache[path]; ok && c.size == st.Size() && c.mtime.Equal(st.ModTime()) {
		return c.used, c.attempt
	}
	used, attempt, size := k.scanLastUse(path)
	lastUseCache[path] = lastUseEntry{size: size, mtime: st.ModTime(), used: used, attempt: attempt}
	return used, attempt
}

type lastUseEntry struct {
	size          int64
	mtime         time.Time
	used, attempt map[string]string
}

var (
	lastUseMu    sync.Mutex
	lastUseCache = map[string]lastUseEntry{}
	lastUseScans int // number of full scans (tests)
)

func (k *Core) scanLastUse(path string) (used, attempt map[string]string, size int64) {
	lastUseScans++
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, -1
	}
	size = int64(len(b))
	used, attempt = map[string]string{}, map[string]string{}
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
		ok := false
		switch e.Result {
		case "allow", "exec", "fill", "browser-fill":
			ok = true
		case "deny", "exec-denied", "fill-denied", "browser-denied", "request", "request-approved", "request-denied":
		default:
			continue
		}
		for _, n := range strings.Split(e.Secret, ",") {
			if n = strings.TrimSpace(n); n != "" {
				attempt[n] = e.Time
				if ok {
					used[n] = e.Time
				}
			}
		}
	}
	return used, attempt, size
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
		if k.consoleLocked(w) {
			return
		}
		space := r.URL.Query().Get("space")
		if space != "" && !model.ValidSpace(space) {
			writeJSON(w, 400, map[string]string{"error": "invalid space"})
			return
		}
		metas := k.List()
		used, attempt := k.lastUseBySecret()
		out := make([]consoleSecret, 0, len(metas))
		for _, m := range metas {
			if space != "" && model.SpaceOf(m.Name) != space {
				continue
			}
			out = append(out, consoleSecret{Name: m.Name, Space: model.SpaceOf(m.Name), Rule: m.Rule, EnvVar: m.EnvVar, Profile: m.Profile, Note: m.Note, Created: m.Created, Replaced: m.Replaced, LastUsed: used[m.Name], LastAttempt: attempt[m.Name]})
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
		if k.consoleLocked(w) {
			return
		}
		writeJSON(w, 200, k.Spaces())
	})
	mux.HandleFunc("GET /v1/console/space", func(w http.ResponseWriter, r *http.Request) {
		space := r.URL.Query().Get("space")
		if !model.ValidSpace(space) {
			writeJSON(w, 400, map[string]string{"error": "invalid space"})
			return
		}
		if k.consoleLocked(w) {
			return
		}
		st := k.settingsOf(space)
		out := consoleSpaceState{Space: space, Policy: st.EffectivePolicy(), Secrets: len(k.ListSpace(space)), ActiveGrants: []consoleGrant{}, PendingRequests: []consoleRequest{}}
		for _, g := range k.ListGrants() {
			if g.Space == space {
				out.ActiveGrants = append(out.ActiveGrants, toConsoleGrant(g))
			}
		}
		for _, q := range k.ListRequests("pending") {
			if c := toConsoleRequest(q); c.Space == space {
				out.PendingRequests = append(out.PendingRequests, c)
			}
		}
		writeJSON(w, 200, out)
	})
	mux.HandleFunc("GET /v1/console/grants", func(w http.ResponseWriter, r *http.Request) {
		if k.consoleLocked(w) {
			return
		}
		out := []consoleGrant{}
		for _, g := range k.ListGrants() {
			out = append(out, toConsoleGrant(g))
		}
		writeJSON(w, 200, out)
	})
	mux.HandleFunc("GET /v1/console/requests", func(w http.ResponseWriter, r *http.Request) {
		if k.consoleLocked(w) { // a locked vault hides names, like the other routes
			return
		}
		status := r.URL.Query().Get("status")
		if status == "" {
			status = "pending"
		}
		if status != "pending" && status != "approved" && status != "denied" && status != "all" {
			writeJSON(w, 400, map[string]string{"error": "invalid status (pending, approved, denied or all)"})
			return
		}
		out := []consoleRequest{}
		for _, q := range k.ListRequests(status) {
			out = append(out, toConsoleRequest(q))
		}
		writeJSON(w, 200, out)
	})
	mux.HandleFunc("GET /v1/console/browser-secrets", func(w http.ResponseWriter, r *http.Request) {
		if k.consoleLocked(w) { // a locked vault hides names, like the other routes
			return
		}
		used, attempt := k.lastUseBySecret()
		out := []consoleBrowser{}
		for _, m := range k.ListBrowser() {
			out = append(out, toConsoleBrowser(m, used, attempt))
		}
		writeJSON(w, 200, out)
	})
	mux.HandleFunc("GET /v1/console/status", func(w http.ResponseWriter, r *http.Request) {
		st := consoleStatus{Locked: !k.Unlocked(), Version: k.Version}
		if !st.Locked {
			st.Counts = &consoleCounts{Secrets: len(k.List()), Spaces: len(k.Spaces()), PendingRequests: k.PendingCount(), ActiveSessions: k.E.ActiveSessionCount(), ActiveGrants: len(k.ListGrants())}
		}
		writeJSON(w, 200, st)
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
	reads := newReadLimiter(consoleReadWindow, func(route, peer string, skipped int) {
		k.E.Audit.Record(audit.Event{Result: "console", Reason: "GET " + route + " (" + strconv.Itoa(skipped) + " similar reads skipped)", Peer: peer})
	})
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
				serveConsoleConn(k, conn, handler, reads, peerUID, peerPID)
			}()
		}
	}()
	return &flushListener{Listener: l, reads: reads}, nil
}

var consoleRoutes = map[string]bool{
	"/v1/console/secrets": true, "/v1/console/log": true, "/v1/console/spaces": true, "/v1/console/status": true,
	"/v1/console/requests": true, "/v1/console/grants": true, "/v1/console/space": true,
	"/v1/console/browser-secrets": true,
}

// consoleReadWindow: repeated reads of a coalesced route by the same peer write at most one audit line per window.
// Refusals are never coalesced this way (see denialLimiter for refused peers). A var so tests can shorten it.
var consoleReadWindow = time.Minute

// consoleCoalesced: the only route whose accepted reads are coalesced (the one a UI polls). Every other
// accepted read is logged individually.
var consoleCoalesced = map[string]bool{"/v1/console/status": true}

// readLimiter coalesces accepted reads per route and peer (the peer string includes the PID, so a new process
// always logs). Skipped reads are never lost: a summary line is written when the window closes (timer) and by
// flush on shutdown.
type readLimiter struct {
	mu      sync.Mutex
	window  time.Duration
	entries map[string]*readEntry
	summary func(route, peer string, skipped int)
}

type readEntry struct {
	route, peer string
	last        time.Time
	n           int
	timer       *time.Timer
}

const maxReadEntries = 1024

func newReadLimiter(window time.Duration, summary func(route, peer string, skipped int)) *readLimiter {
	return &readLimiter{window: window, entries: map[string]*readEntry{}, summary: summary}
}

// allow reports whether to write a line for this read now. Skipped reads are reported later by summary.
func (l *readLimiter) allow(route, peer string, now time.Time) bool {
	key := route + "|" + peer
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[key]
	if !ok {
		if len(l.entries) >= maxReadEntries {
			for k, v := range l.entries {
				if v.n == 0 && now.Sub(v.last) >= l.window {
					delete(l.entries, k)
				}
			}
			if len(l.entries) >= maxReadEntries {
				return true // table full of active peers: log rather than skip
			}
		}
		l.entries[key] = &readEntry{route: route, peer: peer, last: now}
		return true
	}
	if elapsed := now.Sub(e.last); elapsed < l.window {
		e.n++
		if e.timer == nil {
			e.timer = time.AfterFunc(l.window-elapsed, func() { l.flushKey(key) })
		}
		return false
	}
	// Window over: the timer (if any) is about to flush the skipped reads; the new line starts a new window.
	e.last = now
	return true
}

func (l *readLimiter) flushKey(key string) {
	l.mu.Lock()
	e := l.entries[key]
	if e == nil {
		l.mu.Unlock()
		return
	}
	n, route, peer := e.n, e.route, e.peer
	e.n, e.timer = 0, nil
	l.mu.Unlock()
	if n > 0 {
		l.summary(route, peer, n)
	}
}

// flush writes every pending summary (shutdown).
func (l *readLimiter) flush() {
	l.mu.Lock()
	keys := make([]string, 0, len(l.entries))
	for k, e := range l.entries {
		if e.timer != nil {
			e.timer.Stop()
		}
		keys = append(keys, k)
	}
	l.mu.Unlock()
	for _, k := range keys {
		l.flushKey(k)
	}
}

// flushListener writes the pending read summaries when the console socket is closed.
type flushListener struct {
	net.Listener
	reads *readLimiter
	once  sync.Once
}

func (f *flushListener) Close() error {
	err := f.Listener.Close()
	f.once.Do(f.reads.flush)
	return err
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

func serveConsoleConn(k *Core, conn net.Conn, handler http.Handler, reads *readLimiter, uid, pid int) {
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	rd := bufio.NewReader(conn)
	req, err := http.ReadRequest(rd)
	if err != nil {
		return
	}
	req.RemoteAddr = peerString(uid, pid, true)
	rec := &consoleRecorder{header: make(http.Header)}
	allowed := req.Method == http.MethodGet && consoleRoutes[req.URL.Path]
	peer := peerString(uid, pid, true)
	if !allowed {
		k.E.Audit.Record(audit.Event{Result: "console-denied", Reason: cleanText(req.Method+" "+req.URL.Path, 200), Peer: peer})
		rec.Header().Set("Content-Type", "application/json")
		rec.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(rec).Encode(map[string]string{"error": "unknown route"})
	} else {
		// Only the polled status route is coalesced (summary lines carry the skipped count); the rest is always logged.
		if !consoleCoalesced[req.URL.Path] || reads.allow(req.URL.Path, peer, time.Now()) {
			k.E.Audit.Record(audit.Event{Result: "console", Reason: cleanText(req.Method+" "+req.URL.Path, 200), Peer: peer})
		}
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
