package admin

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/agentproto/consigne/internal/audit"
	"github.com/agentproto/consigne/internal/cdp"
	"github.com/agentproto/consigne/internal/secmem"
)

const browserTimeout = 8 * time.Second

type browserReceipt struct {
	intent  browserIntent
	record  *secmem.Buf
	expires time.Time
}

type browserIntent struct {
	Receipt          string `json:"receipt"`
	ApprovedRevision string `json:"approved_revision"`
	Operation        string `json:"operation"`
	Challenge        string `json:"challenge"`
	ExpiresAt        int64  `json:"expires_at"`
	Principal        string `json:"principal"`
	Instance         string `json:"instance"`
	Origin           string `json:"origin"`
	Reference        string `json:"reference"`
	Target           string `json:"target"`
	Loader           string `json:"loader"`
	Selector         string `json:"selector"`
	AccountSelector  string `json:"account_selector"`
}

type browserWire struct {
	Challenge string          `json:"challenge,omitempty"`
	Payload   json.RawMessage `json:"payload,omitempty"`
	Signature []byte          `json:"signature,omitempty"`
	Method    string          `json:"method,omitempty"`
	Params    any             `json:"params,omitempty"`
	Result    json.RawMessage `json:"result,omitempty"`
	Error     string          `json:"error,omitempty"`
	Receipt   string          `json:"receipt,omitempty"`
	Access    string          `json:"access,omitempty"`
	Revision  string          `json:"revision,omitempty"`
}

func browserNonce() string {
	b := make([]byte, 24)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Bounds on the refusal lines a peer can write before it proves anything: the
// socket is 0666, so a local user reaches the exchange with no credential at
// all, and a silent connection must not be worth a line of its own.
//
// browserDenyWindow is a variable so tests can shorten it.
var browserDenyWindow = 10 * time.Second

const browserDenyMaxKeys = 256

// browserDenials coalesces the refusals a client can repeat at will: a
// connection from an account the socket does not serve, and an attestation
// that is missing or invalid. One line per window per reason and peer UID,
// carrying the number of refusals dropped since the last line; the balance of
// a window is written when the window closes (timer) and when the socket is
// shut down (flush), so a burst is never silent. Refusals after a valid intent
// do not come through here: they are written one by one.
type browserDenials struct {
	core    *Core
	mu      sync.Mutex
	window  time.Duration
	maxKeys int
	entries map[string]*browserDenial
}

type browserDenial struct {
	reason, peer string
	last         time.Time
	kept         int
	timer        *time.Timer
}

func newBrowserDenials(k *Core, window time.Duration) *browserDenials {
	return &browserDenials{core: k, window: window, maxKeys: browserDenyMaxKeys, entries: map[string]*browserDenial{}}
}

// note writes the line for this refusal unless one was already written for the
// same reason and peer in the current window, in which case the refusal is
// counted and reported by flushKey.
func (d *browserDenials) note(reason string, uid int, peer string, now time.Time) {
	if d == nil {
		return
	}
	id := reason + "|" + strconv.Itoa(uid)
	d.mu.Lock()
	e, known := d.entries[id]
	if !known {
		if len(d.entries) >= d.maxKeys {
			for k, v := range d.entries {
				if v.kept == 0 && now.Sub(v.last) >= d.window {
					delete(d.entries, k)
				}
			}
			if len(d.entries) >= d.maxKeys {
				// Table full of active peers: log rather than drop.
				d.mu.Unlock()
				d.write(reason, peer, 0)
				return
			}
		}
		d.entries[id] = &browserDenial{reason: reason, peer: peer, last: now}
		d.mu.Unlock()
		d.write(reason, peer, 0)
		return
	}
	if elapsed := now.Sub(e.last); elapsed < d.window {
		e.kept++
		e.peer = peer
		if e.timer == nil {
			e.timer = time.AfterFunc(d.window-elapsed, func() { d.flushKey(id) })
		}
		d.mu.Unlock()
		return
	}
	// Window over: this line opens the next one; the timer still reports the
	// refusals it counted.
	e.last, e.peer = now, peer
	d.mu.Unlock()
	d.write(reason, peer, 0)
}

// write is the single audit line for a refusal: the reason, the peer, and the
// number of refusals dropped since the last line for the same reason.
func (d *browserDenials) write(reason, peer string, suppressed int) {
	if suppressed > 0 {
		reason += " (" + strconv.Itoa(suppressed) + " similar refusals suppressed)"
	}
	d.core.E.Audit.Record(audit.Event{Result: "browser-denied", Reason: reason, Peer: peer})
}

// flushKey writes the balance of one window and starts a new one.
func (d *browserDenials) flushKey(id string) {
	d.mu.Lock()
	e := d.entries[id]
	if e == nil {
		d.mu.Unlock()
		return
	}
	kept, reason, peer := e.kept, e.reason, e.peer
	e.kept, e.timer = 0, nil
	d.mu.Unlock()
	if kept > 0 {
		d.write(reason, peer, kept)
	}
}

// flush writes every pending balance (socket shutdown).
func (d *browserDenials) flush() {
	if d == nil {
		return
	}
	d.mu.Lock()
	ids := make([]string, 0, len(d.entries))
	for id, e := range d.entries {
		if e.timer != nil {
			e.timer.Stop()
		}
		ids = append(ids, id)
	}
	d.mu.Unlock()
	for _, id := range ids {
		d.flushKey(id)
	}
}

// browserFlushListener writes the pending refusal balances when the browser
// socket is closed.
type browserFlushListener struct {
	net.Listener
	denials *browserDenials
	once    sync.Once
}

func (f *browserFlushListener) Close() error {
	err := f.Listener.Close()
	f.once.Do(f.denials.flush)
	return err
}

// peerAccounts caches UID -> account name, so a repeated decision does not pay
// for a directory lookup. Bounded: the UIDs of a machine are a small set, and
// the cache stops growing at maxPeerAccounts.
var peerAccounts = struct {
	sync.Mutex
	names map[int]string
}{names: map[int]string{}}

const maxPeerAccounts = 1024

// peerAccount returns the account name the local system resolves for a UID,
// bounded to the characters an account name may hold and to 64 characters.
// Empty when the name is unknown or holds something else.
func peerAccount(uid int) string {
	if uid < 0 {
		return ""
	}
	peerAccounts.Lock()
	name, known := peerAccounts.names[uid]
	peerAccounts.Unlock()
	if known {
		return name
	}
	name = ""
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		n := strings.TrimSpace(u.Username)
		if n != "" && len(n) <= 64 && strings.IndexFunc(n, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.')
		}) < 0 {
			name = n
		}
	}
	peerAccounts.Lock()
	if len(peerAccounts.names) < maxPeerAccounts {
		peerAccounts.names[uid] = name
	}
	peerAccounts.Unlock()
	return name
}

// browserPeerString names the peer the kernel attested on the socket, for one
// audit line: UID and account name, plus the PID when it is known.
func browserPeerString(p Peer) string {
	if !p.OK {
		return "uid=? user=? pid=?"
	}
	name := peerAccount(p.UID)
	if name == "" {
		name = "?"
	}
	return "uid=" + strconv.Itoa(p.UID) + " user=" + name + " pid=" + strconv.Itoa(p.PID)
}

// ServeBrowserSocket exposes only the browser operation, with one freshly
// signed intent per connection. It shares no routes with either admin socket.
func (k *Core) ServeBrowserSocket(path string, key ed25519.PublicKey, uid int) (net.Listener, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(key) != ed25519.PublicKeySize || uid < 0 {
		return nil, errors.New("invalid browser socket configuration")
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
			return nil, errors.New("the browser path already contains a file")
		}
		dialed, dialErr := net.DialTimeout("unix", path, 100*time.Millisecond)
		if dialErr == nil {
			dialed.Close()
			return nil, errors.New("browser socket already active")
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	// The ancestor walk excludes every untrusted path writer. Confirm that
	// bind kept using the directory opened for validation before exposing it.
	after, err := os.Lstat(filepath.Dir(path))
	if err != nil || !os.SameFile(original, after) {
		l.Close()
		return nil, errors.New("browser socket directory replaced")
	}
	if err := os.Chmod(path, 0o666); err != nil {
		l.Close()
		return nil, err
	}
	limited := &limitListener{Listener: l, sem: make(chan struct{}, 16)}
	denials := newBrowserDenials(k, browserDenyWindow)
	go func() {
		for {
			c, err := limited.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				uidOfPeer, pid, ok := peerCred(c.(*limitConn).Conn)
				peer := Peer{UID: uidOfPeer, PID: pid, OK: ok}
				if ok && uidOfPeer == uid {
					k.browserExchange(c, key, peer, denials)
					return
				}
				// One line per refused peer, coalesced per UID: a local user
				// must not be able to flood the audit log.
				reason := "peer uid refused"
				if !ok {
					reason = "peer uid unreadable"
					uidOfPeer = -1
				}
				denials.note(reason, uidOfPeer, browserPeerString(peer), time.Now())
			}()
		}
	}()
	return &browserFlushListener{Listener: l, denials: denials}, nil
}

// Walk a canonical path without following any component symlinks. Each
// root opened for the next component is anchored in the validated directory.
func openBrowserSocketDirectory(path string) (*os.File, error) {
	root, err := os.OpenRoot("/")
	if err != nil {
		return nil, err
	}
	defer func() { root.Close() }()
	components := strings.Split(strings.TrimPrefix(path, "/"), "/")
	uid := uint32(os.Geteuid())
	for index, name := range components {
		f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
		if err != nil {
			return nil, err
		}
		fi, err := f.Stat()
		if err != nil {
			f.Close()
			return nil, err
		}
		info, ok := fi.Sys().(*syscall.Stat_t)
		final := index == len(components)-1
		if !ok || (info.Uid != 0 && info.Uid != uid) ||
			(fi.Mode().Perm()&0o022 != 0 && (final || fi.Mode()&os.ModeSticky == 0)) ||
			(final && info.Uid != uid) {
			f.Close()
			return nil, errors.New("browser socket directory writable by a third party or unexpected owner")
		}
		if final {
			return f, nil
		}
		next, err := root.OpenRoot(name)
		if err == nil {
			var actual os.FileInfo
			actual, err = next.Stat(".")
			if err == nil && !os.SameFile(fi, actual) {
				err = errors.New("browser socket ancestor replaced")
			}
			if err != nil {
				next.Close()
			}
		}
		f.Close()
		if err != nil {
			return nil, err
		}
		root.Close()
		root = next
	}
	return nil, errors.New("browser socket directory missing")
}

func (k *Core) browserExchange(conn net.Conn, key ed25519.PublicKey, peer Peer, denials *browserDenials) {
	if denials == nil {
		denials = newBrowserDenials(k, browserDenyWindow)
	}
	deadline := time.Now().Add(browserTimeout)
	if conn.SetDeadline(deadline) != nil {
		return
	}
	const maxLine = 128 << 10
	reader := bufio.NewReaderSize(io.LimitReader(conn, 8*maxLine), maxLine+1)
	read := func() (browserWire, error) {
		var msg browserWire
		b, err := reader.ReadSlice('\n')
		if err == nil {
			err = json.Unmarshal(b, &msg)
		}
		return msg, err
	}
	write := json.NewEncoder(conn).Encode
	// One audit line per decision of this socket: the operation and the peer
	// the kernel attested, never a value, never a selector. The reference is
	// carried only once it is a well-formed name, so a peer cannot write
	// arbitrary text into the log through it.
	attested := browserPeerString(peer)
	operation, reference := "", ""
	journal := func(result, reason string) {
		k.E.Audit.Record(audit.Event{Result: result, Secret: reference, Reason: reason, Peer: attested})
	}
	refuse := func(code string) {
		reason := code
		if operation != "" {
			reason += " (" + operation + ")"
		}
		journal("browser-denied", reason)
		_ = write(browserWire{Error: code})
	}
	// Before a valid intent, a client can make the daemon write a line at will:
	// those refusals are coalesced per reason and peer UID.
	refuseEarly := func(code string) {
		denials.note(code, peer.UID, attested, time.Now())
		_ = write(browserWire{Error: code})
	}
	challenge := browserNonce()
	if write(browserWire{Challenge: challenge}) != nil {
		return
	}
	msg, err := read()
	if err != nil || !json.Valid(msg.Payload) || !ed25519.Verify(key, msg.Payload, msg.Signature) {
		refuseEarly("attestation_missing")
		return
	}
	var intent browserIntent
	if json.Unmarshal(msg.Payload, &intent) != nil || (intent.Operation != "fill_password" && intent.Operation != "submit_login" && intent.Operation != "browser_policy") || intent.Challenge != challenge ||
		intent.ExpiresAt <= time.Now().UnixMilli() || intent.ExpiresAt > deadline.UnixMilli() ||
		(intent.Operation != "browser_policy" && (intent.Target == "" || intent.Loader == "" || intent.Selector == "")) ||
		len(intent.Target) > 128 || len(intent.Loader) > 128 || len(intent.Selector) > 512 {
		refuseEarly("attestation_invalid")
		return
	}
	operation = intent.Operation
	if nameRe(intent.Reference) {
		reference = cleanText(intent.Reference, 128)
	}
	call := func(method string, params any) (json.RawMessage, error) {
		if err := write(browserWire{Method: method, Params: params}); err != nil {
			return nil, err
		}
		reply, err := read()
		if err != nil || reply.Error != "" || !json.Valid(reply.Result) {
			return nil, errors.New("browser command refused")
		}
		return reply.Result, nil
	}

	// Serialize the bounded CDP exchange with revocation and rotation.
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.c == nil || !k.v.Unlocked() {
		refuse("vault_locked")
		return
	}
	if !nameRe(intent.Reference) {
		refuse("scope_denied")
		return
	}
	record := k.c.Values[browserKeyPrefix+intent.Reference]
	if record == nil {
		refuse("scope_denied")
		return
	}
	m, value, err := decodeBrowser(record.Bytes())
	if err != nil || m.Name != intent.Reference || m.Principal != intent.Principal || m.Instance != intent.Instance || m.Origin != intent.Origin ||
		!strings.HasPrefix(intent.Origin, "https://") {
		refuse("scope_denied")
		return
	}
	reference = m.Name
	if time.Now().UnixMilli() >= intent.ExpiresAt {
		refuse("attestation_invalid")
		return
	}
	if err := conn.SetDeadline(time.UnixMilli(intent.ExpiresAt)); err != nil {
		return
	}
	access := m.policy()
	if access == "deny" || !validBrowserAccess(access) {
		refuse("scope_denied")
		return
	}
	if intent.Operation == "browser_policy" {
		journal("browser-policy", "browser access read (browser_policy)")
		_ = write(browserWire{Access: access, Revision: m.Revision})
		return
	}
	now := time.Now()
	for id, previous := range k.browserReceipts {
		if !now.Before(previous.expires) {
			delete(k.browserReceipts, id)
		}
	}
	if intent.Operation == "submit_login" {
		r, ok := k.browserReceipts[intent.Receipt]
		if !ok || r.record != record || r.intent.Reference != intent.Reference ||
			r.intent.Principal != intent.Principal || r.intent.Origin != intent.Origin ||
			r.intent.Instance != intent.Instance || r.intent.Target != intent.Target ||
			r.intent.Loader != intent.Loader || r.intent.Selector != intent.Selector ||
			r.intent.AccountSelector != intent.AccountSelector {
			refuse("receipt_denied")
			return
		}
		delete(k.browserReceipts, intent.Receipt)
		journal("browser-submit", "browser login submitted (submit_login)")
		_ = write(browserWire{Receipt: intent.Receipt})
		return
	}
	if access != "free" && (m.Revision == "" || intent.ApprovedRevision != m.Revision) {
		refuse("approval_required")
		return
	}
	if len(k.browserReceipts) >= 128 {
		refuse("busy")
		return
	}
	if cdp.FillDocument(intent.Selector, cdp.Document{Origin: m.Origin, Loader: intent.Loader, Account: m.Account, AccountSelector: intent.AccountSelector, ScriptSubmit: m.Submit == "script"}, value, call) != nil {
		refuse("document_denied")
		return
	}
	receipt := browserNonce()
	if k.browserReceipts == nil {
		k.browserReceipts = make(map[string]browserReceipt)
	}
	k.browserReceipts[receipt] = browserReceipt{intent: intent, record: record, expires: now.Add(time.Minute)}
	journal("browser-fill", "browser field filled (fill_password)")
	_ = write(browserWire{Receipt: receipt})
}
