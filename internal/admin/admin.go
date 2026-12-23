// Package admin: user-side state of the core (vault, unlocking) and local API on a Unix socket (0600).
package admin

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/agentproto/consigne/internal/audit"
	"github.com/agentproto/consigne/internal/ca"
	"github.com/agentproto/consigne/internal/cdp"
	"github.com/agentproto/consigne/internal/engine"
	"github.com/agentproto/consigne/internal/execx"
	"github.com/agentproto/consigne/internal/faketoken"
	"github.com/agentproto/consigne/internal/model"
	"github.com/agentproto/consigne/internal/profiles"
	"github.com/agentproto/consigne/internal/seal"
	"github.com/agentproto/consigne/internal/secmem"
	"github.com/agentproto/consigne/internal/vault"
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
)

type Core struct {
	browserReceipts map[string]browserReceipt
	Version         string
	Revision        string
	Dir             string
	E               *engine.Engine
	Listen          string // proxy address
	mu              sync.Mutex
	v               *vault.Vault
	c               *vault.Content
	timer           *time.Timer
	// AutoLock: duration after which the vault locks itself again (0 = never).
	AutoLock time.Duration
	rs       reqStore
	sp       spaceState
	as       agentState
	// AgentSockDir: if non-empty, agent.sock is created in this directory (0711 by default under the state), with mode 0666, so
	// that another system user can reach it; nothing else is placed there. Empty = <state>/agent.sock with mode 0600.
	AgentSockDir string
	// AgentAllowHosts / AgentMaxTTL: set by the human at startup; the agent path session can only depend on them.
	AgentAllowHosts []string
	AgentMaxTTL     time.Duration
	// AgentUIDs: if non-empty, only these UIDs (peer of the public socket) may use it.
	AgentUIDs []int
	// AgentRequireScope: set by the human (serve --agent-require-scope). A session opened on the agent lane that
	// names neither a space nor a secret receives nothing; the public name list is empty without a space.
	AgentRequireScope bool
	// BackupDir: if set (serve --backup-dir), an encrypted backup of the state is written there after each vault
	// write (debounced by BackupDebounce, 30 s by default) and every BackupDaily (24 h by default).
	BackupDir      string
	BackupDebounce time.Duration
	BackupDaily    time.Duration
	BackupKeep     int // newest backups kept (0 = all)
	bk             backupState
	// AgentExecOff: set by the human (serve --agent-exec off). exec and fill received on the agent lane (private and
	// public sockets) are refused and logged; the admin socket is unaffected. Zero value = open.
	AgentExecOff bool
}

// AgentSockPath: the PRIVATE agent socket (MCP): <state>/agent.sock, 0600, in the 0700 state directory.
func (k *Core) AgentSockPath() string { return filepath.Join(k.Dir, "agent.sock") }

// PublicSockPath: the public socket (0666), alone in AgentSockDir; empty if there is no public path.
func (k *Core) PublicSockPath() string {
	if k.AgentSockDir == "" {
		return ""
	}
	return filepath.Join(k.AgentSockDir, "agent.sock")
}

func secmemFailures() int64 { return secmem.MlockFailures() }

func atoi(s string) (int, error) { return strconv.Atoi(s) }

// ServeAgentSocket listens on the private agent socket <state>/agent.sock (0600): API of the MCP integration.
func (k *Core) ServeAgentSocket() (net.Listener, error) {
	os.Remove(k.AgentSockPath())
	l, err := net.Listen("unix", k.AgentSockPath())
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(k.AgentSockPath(), 0o600); err != nil {
		l.Close()
		return nil, err
	}
	k.serveHTTP(l, k.AgentHandler())
	return l, nil
}

// ServePublicAgentSocket listens on the PUBLIC socket (0666), alone in AgentSockDir: strict allowlist of routes
// (PublicAgentHandler). The directory is created or checked without following links and without a permission window.
func (k *Core) ServePublicAgentSocket() (net.Listener, error) {
	if k.AgentSockDir == "" {
		return nil, errors.New("no public directory")
	}
	if err := prepareSockDir(k.AgentSockDir, k.Dir); err != nil {
		return nil, err
	}
	p := k.PublicSockPath()
	if st, err := os.Lstat(p); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, errors.New(p + " exists and is not a socket: refusing to overwrite it")
		}
		os.Remove(p)
	}
	old := syscall.Umask(0o077) // the socket is born 0600: never more open than intended during creation
	l, err := net.Listen("unix", p)
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(p, 0o666); err != nil {
		l.Close()
		return nil, err
	}
	k.serveHTTP(&limitListener{Listener: l, sem: make(chan struct{}, maxAgentConns)}, k.PublicAgentHandler())
	return l, nil
}

const maxAgentConns = 64

// limitListener caps simultaneous connections (no external dependency: x/net/netutil is excluded).
type limitListener struct {
	net.Listener
	sem chan struct{}
}

func (l *limitListener) Accept() (net.Conn, error) {
	l.sem <- struct{}{}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &limitConn{Conn: c, rel: func() { <-l.sem }}, nil
}

type limitConn struct {
	net.Conn
	once sync.Once
	rel  func()
}

func (c *limitConn) Close() error { c.once.Do(c.rel); return c.Conn.Close() }

type peerKey struct{}

// Peer: UID and PID of the caller on the socket (known only on a Unix socket).
type Peer struct {
	UID, PID int
	OK       bool
}

func peerOf(r *http.Request) Peer { p, _ := r.Context().Value(peerKey{}).(Peer); return p }

func (p Peer) String() string {
	if !p.OK {
		return ""
	}
	return fmt.Sprintf("uid=%d pid=%d", p.UID, p.PID)
}

func (k *Core) serveHTTP(l net.Listener, h http.Handler) {
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      3 * time.Minute, // an exec lasts up to 60 s on the agent path
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			inner := c
			if lc, ok := c.(*limitConn); ok {
				inner = lc.Conn
			}
			uid, pid, ok := peerCred(inner)
			return context.WithValue(ctx, peerKey{}, Peer{uid, pid, ok})
		},
	}
	go srv.Serve(l)
}

// prepareSockDir creates or checks the public socket directory: never a symbolic link, owned by the daemon, parents
// not writable by others (except sticky), content limited to agent.sock. Mode 0711 applied on the descriptor.
func prepareSockDir(dir, state string) error {
	dir = filepath.Clean(dir)
	if !filepath.IsAbs(dir) {
		return errors.New("public directory: absolute path required")
	}
	if samePath(dir, state) {
		return errors.New("public directory: cannot be the state directory")
	}
	parent := filepath.Dir(dir)
	pst, err := os.Stat(parent)
	if err != nil {
		return fmt.Errorf("public directory: parent unreadable: %w", err)
	}
	if !pst.IsDir() {
		return errors.New("public directory: the parent is not a directory")
	}
	if pst.Mode().Perm()&0o022 != 0 && pst.Mode()&os.ModeSticky == 0 {
		return errors.New("public directory: the parent " + parent + " is writable by the group or others (without sticky): refused")
	}
	if ps, ok := pst.Sys().(*syscall.Stat_t); ok && pst.Mode().Perm()&0o022 != 0 && int(ps.Uid) != os.Getuid() && ps.Uid != 0 {
		return errors.New("public directory: sticky parent owned by another user")
	}
	if os.Getenv("CONSIGNE_TRUST_SOCK") != "1" { // the whole chain of parents, as the CLI does (dev: CONSIGNE_TRUST_SOCK=1)
		rp, err := filepath.EvalSymlinks(parent)
		if err != nil {
			return err
		}
		for d := rp; ; d = filepath.Dir(d) {
			ds, err := os.Stat(d)
			if err != nil {
				return err
			}
			if sys, ok := ds.Sys().(*syscall.Stat_t); ok && ds.Mode().Perm()&0o022 != 0 && !(ds.Mode()&os.ModeSticky != 0 && (sys.Uid == 0 || int(sys.Uid) == os.Getuid())) {
				return errors.New("public directory: the ancestor " + d + " is writable by others: refused")
			}
			if filepath.Dir(d) == d {
				break
			}
		}
	}
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		if err := os.Mkdir(dir, 0o700); err != nil {
			return fmt.Errorf("public directory: %w", err)
		}
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		return errors.New("public directory: symbolic link or non-directory: refused")
	}
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return fmt.Errorf("public directory: %w", err)
	}
	defer f.Close()
	fst, err := f.Stat()
	if err != nil {
		return err
	}
	if sys, ok := fst.Sys().(*syscall.Stat_t); !ok || int(sys.Uid) != os.Getuid() {
		return errors.New("public directory: not owned by the daemon's user: refused")
	}
	if err := f.Chmod(0o711); err != nil { // traversable, non listable
		return fmt.Errorf("public directory: %w", err)
	}
	ents, err := f.ReadDir(-1)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if e.Name() != "agent.sock" {
			return errors.New("public directory: contains something other than agent.sock (" + cleanText(e.Name(), 40) + "): refused")
		}
	}
	return nil
}

func samePath(a, b string) bool {
	ra, e1 := filepath.EvalSymlinks(a)
	rb, e2 := filepath.EvalSymlinks(b)
	if e1 != nil || e2 != nil {
		return filepath.Clean(a) == filepath.Clean(b)
	}
	return ra == rb
}

func (k *Core) VaultPath() string { return filepath.Join(k.Dir, "vault.sbv") }
func (k *Core) AuditPath() string { return filepath.Join(k.Dir, "audit.log") }
func (k *Core) SockPath() string  { return filepath.Join(k.Dir, "admin.sock") }

// Init creates the vault (passphrase supplied) with a fresh local CA.
func Init(dir string, pass []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	c, err := ca.New()
	if err != nil {
		return err
	}
	kd, err := c.MarshalKey()
	if err != nil {
		return err
	}
	fk := make([]byte, 32)
	rand.Read(fk)
	sk, err := newSealKeyDER()
	if err != nil {
		return err
	}
	content := &vault.Content{Meta: vault.Meta{CACertPEM: string(c.CertPEM), FakeKey: hex.EncodeToString(fk)}, Values: map[string]*secmem.Buf{}, CAKey: secmem.FromBytes(kd), SealKey: sk}
	secmem.Zero(kd)
	v, err := vault.Create(filepath.Join(dir, "vault.sbv"), pass, vault.Meta{})
	if err != nil {
		return err
	}
	defer v.Lock()
	defer content.Wipe()
	pem := append([]byte(nil), c.CertPEM...)
	c.Wipe()
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), pem, 0o644); err != nil {
		return err
	}
	return v.Save(content)
}

func newSealKeyDER() (*secmem.Buf, error) {
	kp, err := seal.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	der, _ := base64.StdEncoding.DecodeString(kp.Private)
	b := secmem.FromBytes(der)
	secmem.Zero(der)
	return b, nil
}

func (k *Core) Unlock(pass []byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.v != nil && k.v.Unlocked() {
		return errors.New("already unlocked")
	}
	v, c, err := vault.Open(k.VaultPath(), pass)
	if err != nil {
		k.E.Audit.Record(audit.Event{Result: "unlock-failed"})
		return err
	}
	k.v, k.c = v, c
	if k.BackupDir != "" {
		v.OnSave = k.scheduleBackup
	}
	if len(c.Damaged) > 0 { // the other spaces stay usable; the human restores the damaged ones from a backup
		sort.Strings(c.Damaged)
		k.E.Audit.Record(audit.Event{Result: "vault-space-damaged", Reason: "section failed authentication: " + cleanText(strings.Join(c.Damaged, ", "), 400)})
	}
	k.setSpaceSnapshotLocked()
	k.installSpaceHooks()
	if !k.AgentExecOff && k.approvalPresentLocked() {
		k.lockLocked()
		k.E.Audit.Record(audit.Event{Result: "unlock-refused", Reason: approvalWithExecOn})
		return errors.New("unlock refused: the vault holds rules that require approval, but " + approvalWithExecOn)
	}
	if k.c.SealKey == nil { // vault created before sealing: add the key
		sk, err := newSealKeyDER()
		if err == nil {
			k.c.SealKey = sk
			err = k.v.Save(k.c)
		}
		if err != nil {
			k.lockLocked()
			return err
		}
	}
	fill := false
	for i := range k.c.Meta.Secrets { // older vaults: stable identifiers added at the first unlock
		if k.c.Meta.Secrets[i].ID == "" {
			k.c.Meta.Secrets[i].ID, fill = newSecretID(), true
		}
	}
	if fill {
		if err := k.v.Save(k.c); err != nil {
			k.lockLocked()
			return err
		}
	}
	if err := k.rebuildLocked(); err != nil {
		k.lockLocked()
		return err
	}
	k.E.Audit.Record(audit.Event{Result: "unlock"})
	if k.AutoLock > 0 {
		k.timer = time.AfterFunc(k.AutoLock, func() { k.Lock() })
	}
	return nil
}

// scopeIDs: secret names -> stable identifiers (a session's scope is by identifier). nil = all secrets.
func (k *Core) scopeIDs(names []string) ([]string, error) {
	if names == nil {
		return nil, nil
	}
	byName := map[string]string{}
	for _, m := range k.List() {
		byName[m.Name] = m.ID
	}
	ids := []string{}
	for _, n := range names {
		id, ok := byName[n]
		if !ok {
			return nil, errors.New("unknown secret: " + cleanText(n, 80))
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// newSecretID: random internal identifier of a secret (scope of agent path sessions).
func newSecretID() string {
	b := make([]byte, 12)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (k *Core) rebuildLocked() error {
	var secrets []*model.Secret
	for _, m := range k.c.Meta.Secrets {
		val, ok := k.c.Values[m.Name]
		if !ok {
			continue
		}
		var pats []*secmem.Buf
		if m.Sign != "" { // composite secret: each part is masked in the responses
			for i := range m.Parts {
				pats = append(pats, engine.MakePatterns(model.PartBytes(val.Bytes(), i))...)
			}
		} else {
			pats = engine.MakePatterns(val.Bytes())
		}
		secrets = append(secrets, &model.Secret{SecretMeta: m, Value: secmem.FromBytes(val.Bytes()), Patterns: pats})
	}
	k.E.Install(secrets)
	routes := map[string]engine.Route{}
	for _, m := range k.c.Meta.Secrets { // relay: /relay/<secret name in lowercase>/… -> first origin of the rule
		if len(m.Rule.AllowedOrigins) == 0 || strings.Contains(m.Rule.AllowedOrigins[0], "*") {
			continue
		}
		o := m.Rule.AllowedOrigins[0]
		sch := "https"
		if strings.HasPrefix(o, "http://") {
			sch = "http"
		}
		routes[RouteKey(m.Name)] = engine.Route{Scheme: sch, Authority: strings.TrimPrefix(strings.TrimPrefix(o, "https://"), "http://")}
	}
	k.E.SetRoutesOnly(routes)
	if k.c.CAKey != nil && k.E.CA == nil {
		a, err := ca.Load([]byte(k.c.Meta.CACertPEM), k.c.CAKey.Bytes())
		if err != nil {
			return err
		}
		k.E.CA = a
	}
	return nil
}

func (k *Core) Lock() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.lockLocked()
}

func (k *Core) lockLocked() {
	if k.timer != nil {
		k.timer.Stop()
		k.timer = nil
	}
	k.as.mu.Lock()
	k.as.sessions = nil // locking also revokes the agent path sessions
	k.as.mu.Unlock()
	k.dropGrantsLocked() // grants never outlive the unlocked vault
	k.E.Lock()           // wipes values, patterns and CA from memory (audited)
	if k.c != nil {
		k.c.Wipe()
		k.c = nil
	}
	if k.v != nil {
		k.v.Lock()
		k.v = nil
	}
}

func (k *Core) Unlocked() bool { k.mu.Lock(); defer k.mu.Unlock(); return k.v != nil && k.v.Unlocked() }

// nameRe: secret name. Free form "service/account/environment": segments separated by "/" (none empty, nor "." or
// ".."), each in [A-Za-z0-9_.@+-]; 128 characters at most. The name is never a file path (the vault
// is a single file) nor an environment variable (--env is explicit); in the relay, "/" becomes "~".
var nameRe = func(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
		for _, c := range seg {
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("_-.@+", c)) {
				return false
			}
		}
	}
	return true
}

// RouteKey: relay key of a secret (/relay/<key>/…): lowercase, "/" replaced by "~" (absent from names).
func RouteKey(name string) string { return strings.ToLower(strings.ReplaceAll(name, "/", "~")) }

// checkNewName: charset, then the space convention (project/env/[service/]NAME), for add, import and rename.
func checkNewName(name string) error {
	if !nameRe(name) {
		return errors.New("invalid name (segments [A-Za-z0-9_.@+-] separated by \"/\", 128 max; expected project/env/[service/]NAME, e.g. acme/prod/api/STRIPE_KEY)")
	}
	return model.CheckNewName(name)
}

// Add adds a new simple secret; an existing name is refused (use Rotate to replace a value). value is wiped by the caller.
func (k *Core) Add(name string, value []byte, rule model.Rule, env string) (string, error) {
	m, err := k.AddOpts(name, value, rule, AddOpts{Env: env})
	return m.Fake, err
}

// AddOpts: creation options of a secret (optional provider profile).
type AddOpts struct {
	Env     string
	Profile string
	Note    string
}

func cleanMetaNote(s string) (string, error) {
	n := cleanText(s, 200)
	if len(n) > 400 {
		return "", errors.New("note: too long")
	}
	return n, nil
}

func validOrigin(o string) error {
	if !strings.HasPrefix(o, "https://") && !strings.HasPrefix(o, "http://") {
		return errors.New("origin: https://host[:port] expected")
	}
	host := strings.TrimPrefix(strings.TrimPrefix(o, "https://"), "http://")
	if strings.ContainsAny(host, "/?# ") {
		return errors.New("origin: scheme + host only (no path)")
	}
	if strings.Contains(host, "*") {
		h, _, _ := strings.Cut(host, ":")
		if !strings.HasPrefix(h, "*.") || strings.Count(h, "*") != 1 || strings.Count(h, ".") < 2 {
			return errors.New("origin: the wildcard is only allowed at the head of a domain (https://*.example.com)")
		}
	}
	return nil
}

func checkValue(value []byte, allowShort bool) error {
	if len(value) > 16<<10 || len(value) < 8 && !(allowShort && len(value) >= 1) {
		if allowShort {
			return errors.New("value: 1 to 16384 bytes (--allow-short)")
		}
		return errors.New("value: 8 to 16384 bytes (--allow-short for a shorter value)")
	}
	for _, b := range value {
		if b == '\r' || b == '\n' || b == 0 {
			return errors.New("value: CR, LF and NUL forbidden")
		}
	}
	return nil
}

// AddOpts adds a new secret, never replaces one (Rotate is the only replace path), simple or composite (signing profile: value "part1:part2[:part3]").
func (k *Core) AddOpts(name string, value []byte, rule model.Rule, o AddOpts) (model.SecretMeta, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	var none model.SecretMeta
	if k.v == nil || !k.v.Unlocked() {
		return none, errors.New("vault locked")
	}
	if err := checkNewName(name); err != nil {
		return none, err
	}
	if err := checkValue(value, rule.AllowShort); err != nil {
		return none, err
	}
	if k.secretExistsLocked(name) {
		k.E.Audit.Record(audit.Event{Result: "admin", Secret: name, Reason: "add refused: name already exists (use rotate)"})
		return none, errSecretExists
	}
	var prof *profiles.Profile
	if o.Profile != "" {
		p, ok := profiles.GetIn(k.Dir, o.Profile)
		if !ok {
			return none, errors.New("unknown profile: " + o.Profile)
		}
		prof = &p
	}
	return k.putLocked(name, value, rule, o, prof, "secret added")
}

var errSecretExists = errors.New("secret already exists: add never replaces a value; use rotate NAME to replace it")

// secretExistsLocked: a secret (simple or composite) already uses this name (k.mu held).
func (k *Core) secretExistsLocked(name string) bool {
	for _, m := range k.c.Meta.Secrets {
		if m.Name == name {
			return true
		}
	}
	return k.c.Values[name] != nil
}

// putLocked: creates or replaces the secret (k.mu held, vault unlocked, name and value already checked).
func (k *Core) putLocked(name string, value []byte, rule model.Rule, o AddOpts, prof *profiles.Profile, what string) (model.SecretMeta, error) {
	var none model.SecretMeta
	if k.c.Values[browserKeyPrefix+name] != nil {
		return none, errBrowserExists
	}
	note, err := cleanMetaNote(o.Note)
	if err != nil {
		return none, err
	}
	signed := prof != nil && prof.Sign != ""
	if err := checkRule(rule, signed); err != nil {
		return none, err
	}
	if err := k.checkApprovalWriteLocked(name, rule); err != nil {
		return none, err
	}
	if rule.MaxOccurrences == 0 {
		rule.MaxOccurrences = 1
	}
	fk, _ := hex.DecodeString(k.c.Meta.FakeKey)
	meta := model.SecretMeta{Name: name, EnvVar: o.Env, Rule: rule, Note: note}
	if prof != nil {
		meta.Profile = prof.Name
	}
	if signed {
		if o.Env != "" {
			return none, errors.New("--env: does not apply to a signing profile (variables imposed by the profile)")
		}
		meta.Sign = prof.Sign
		meta.EnvVar = ""
		n := 1 + strings.Count(string(value), ":")
		if n < prof.Required() || n > len(prof.Parts) {
			return none, errors.New("value: " + strconv.Itoa(prof.Required()) + " to " + strconv.Itoa(len(prof.Parts)) + " parts separated by \":\" expected (profile " + prof.Name + ")")
		}
		for i := 0; i < n; i++ {
			pv := model.PartBytes(value, i)
			if len(pv) < 8 && !rule.AllowShort {
				return none, errors.New("value: the part \"" + prof.Parts[i].Name + "\" is empty or too short (8 characters minimum)")
			}
			var hints []string
			if prof.Parts[i].FakePrefix != "" {
				hints = []string{prof.Parts[i].FakePrefix}
			}
			meta.Parts = append(meta.Parts, model.Part{Name: prof.Parts[i].Name, EnvVar: prof.Parts[i].Env, Fake: faketoken.New(fk, name+"/"+prof.Parts[i].Name, pv, hints...)})
		}
		meta.Fake = meta.Parts[0].Fake
	} else {
		var hints []string
		if prof != nil {
			hints = prof.FakePrefixes
			if meta.EnvVar == "" {
				meta.EnvVar = prof.Env
			}
		}
		meta.Fake = faketoken.New(fk, name, value, hints...)
	}
	meta.ID = newSecretID()
	now := time.Now().UTC().Format(time.RFC3339)
	meta.Created = now
	meta.Replaced = now
	replaced := false
	for i := range k.c.Meta.Secrets {
		if k.c.Meta.Secrets[i].Name == name {
			old := k.c.Meta.Secrets[i]
			if old.ID != "" {
				meta.ID = old.ID // replacement/rotation: same secret, same identifier
			}
			if old.Created != "" {
				meta.Created = old.Created
			}
			if o.Note == "" {
				meta.Note = old.Note
			}
			k.c.Meta.Secrets[i] = meta
			replaced = true
		}
	}
	if !replaced {
		k.c.Meta.Secrets = append(k.c.Meta.Secrets, meta)
	}
	k.c.Values[name].Wipe()
	k.c.Values[name] = secmem.FromBytes(value)
	if err := k.v.Save(k.c); err != nil {
		return none, err
	}
	reason := what
	if rule.AllowShort && len(value) < 8 {
		reason += " (short value, --allow-short)"
	}
	if meta.Profile != "" {
		reason += " (profile " + meta.Profile + ")"
	}
	k.E.Audit.Record(audit.Event{Result: "admin", Secret: name, Reason: reason})
	return meta, k.rebuildLocked()
}

// checkRule validates a rule (origins, locations) for a secret; signed: re-signing secret (no location).
func checkRule(rule model.Rule, signed bool) error {
	if len(rule.AllowedOrigins) == 0 || (len(rule.Locations) == 0 && !signed) {
		return errors.New("rule: at least one origin and one location")
	}
	for _, og := range rule.AllowedOrigins {
		if err := validOrigin(og); err != nil {
			return err
		}
	}
	return checkExtras(rule)
}

// checkExtras validates the exec and fill guardrails of the rule.
func checkExtras(rule model.Rule) error {
	for _, e := range rule.ExecAllow {
		if _, _, err := execx.ParseAllow(e); err != nil {
			return err
		}
	}
	if err := cdp.ValidHosts(rule.FillAllowHosts); err != nil {
		return err
	}
	for _, c := range rule.FillCDP {
		if _, _, err := cdp.ParseEndpoint(c); err != nil {
			return err
		}
	}
	return cdp.ValidFieldTypes(rule.FillFieldTypes)
}

func added(old, new []string) []string {
	var out []string
	for _, n := range new {
		found := false
		for _, o := range old {
			if o == n {
				found = true
			}
		}
		if !found {
			out = append(out, n)
		}
	}
	return out
}

// Widening: what the new rule allows beyond the old one (origins, methods, paths, locations,
// exec-allow, fill, flags). Empty = simple narrowing or equivalent. Without values, loggable.
func Widening(old, nu model.Rule) []string {
	var d []string
	if a := added(old.AllowedOrigins, nu.AllowedOrigins); len(a) > 0 {
		d = append(d, "origins +"+strings.Join(a, ","))
	}
	if len(old.Methods) > 0 {
		if len(nu.Methods) == 0 {
			d = append(d, "methods: all")
		} else if a := added(old.Methods, nu.Methods); len(a) > 0 {
			d = append(d, "methods +"+strings.Join(a, ","))
		}
	}
	if len(old.PathPrefixes) > 0 {
		if len(nu.PathPrefixes) == 0 {
			d = append(d, "paths: all")
		} else {
			var wider []string
			for _, np := range nu.PathPrefixes {
				covered := false
				for _, op := range old.PathPrefixes {
					if strings.HasPrefix(np, op) {
						covered = true
					}
				}
				if !covered {
					wider = append(wider, np)
				}
			}
			if len(wider) > 0 {
				d = append(d, "paths +"+strings.Join(wider, ","))
			}
		}
	}
	key := func(ls []model.Location) []string {
		var o []string
		for _, l := range ls {
			o = append(o, l.Type+":"+l.Name+":"+l.Scheme+":"+l.User)
		}
		return o
	}
	if a := added(key(old.Locations), key(nu.Locations)); len(a) > 0 {
		d = append(d, "emplacements +"+strings.Join(a, ","))
	}
	if a := added(old.ExecAllow, nu.ExecAllow); len(a) > 0 {
		d = append(d, "exec-allow +"+strings.Join(a, ","))
	}
	if a := added(old.FillAllowHosts, nu.FillAllowHosts); len(a) > 0 {
		d = append(d, "fill-allow-host +"+strings.Join(a, ","))
	}
	if a := added(old.FillFieldTypes, nu.FillFieldTypes); len(a) > 0 || (len(old.FillFieldTypes) > 0 && len(nu.FillFieldTypes) == 0 && len(nu.FillAllowHosts) > 0) {
		d = append(d, "fill-field-types +"+strings.Join(a, ","))
	}
	if a := added(old.FillCDP, nu.FillCDP); len(a) > 0 {
		d = append(d, "fill-cdp +"+strings.Join(a, ","))
	}
	for _, f := range []struct {
		o, n bool
		name string
	}{{old.AllowShort, nu.AllowShort, "allow-short"}, {old.AllowPrivate, nu.AllowPrivate, "allow-private"}, {old.ExecArgv, nu.ExecArgv, "exec-argv"}, {old.FillCDPAny, nu.FillCDPAny, "fill-cdp-any"}} {
		if !f.o && f.n {
			d = append(d, f.name)
		}
	}
	if nu.MaxOccurrences > old.MaxOccurrences && old.MaxOccurrences > 0 {
		d = append(d, "occurrences max")
	}
	return d
}

// UpdateNote replaces a secret's non-secret note.
func (k *Core) UpdateNote(name, note string, clear bool) (model.SecretMeta, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	var none model.SecretMeta
	if k.v == nil || !k.v.Unlocked() {
		return none, errors.New("vault locked")
	}
	for i := range k.c.Meta.Secrets {
		m := &k.c.Meta.Secrets[i]
		if m.Name != name {
			continue
		}
		if clear {
			m.Note = ""
		} else {
			n, err := cleanMetaNote(note)
			if err != nil {
				return none, err
			}
			m.Note = n
		}
		meta := *m
		if err := k.v.Save(k.c); err != nil {
			return none, err
		}
		k.E.Audit.Record(audit.Event{Result: "admin", Secret: name, Reason: "note changed"})
		return meta, k.rebuildLocked()
	}
	return none, errors.New("unknown secret: " + name)
}

// UpdateRule replaces the rule of an existing secret. The value, the fake token and the profile do not change.
func (k *Core) UpdateRule(name string, rule model.Rule, widen bool) (model.SecretMeta, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	var none model.SecretMeta
	if k.v == nil || !k.v.Unlocked() {
		return none, errors.New("vault locked")
	}
	for i := range k.c.Meta.Secrets {
		m := &k.c.Meta.Secrets[i]
		if m.Name != name {
			continue
		}
		if err := checkRule(rule, m.Sign != ""); err != nil {
			return none, err
		}
		if err := k.checkApprovalWriteLocked(name, rule); err != nil {
			return none, err
		}
		if rule.MaxOccurrences == 0 {
			rule.MaxOccurrences = 1
		}
		diff := Widening(m.Rule, rule)
		if len(diff) > 0 && !widen {
			return none, errors.New("the change WIDENS the rule (" + strings.Join(diff, "; ") + "): --widen to confirm it")
		}
		m.Rule = rule
		meta := *m
		if err := k.v.Save(k.c); err != nil {
			return none, err
		}
		if len(diff) > 0 {
			k.E.Audit.Record(audit.Event{Result: "rule-widen", Secret: name, Reason: cleanText("widening: "+strings.Join(diff, "; "), 480)})
		} else {
			k.E.Audit.Record(audit.Event{Result: "admin", Secret: name, Reason: "rule changed (no widening)"})
		}
		return meta, k.rebuildLocked()
	}
	return none, errors.New("unknown secret: " + name)
}

// Rename renames a secret: same value, same rule, same fake token (it does not depend on the stored name). Refuses if the
// new name exists. Pending access requests follow the new name. Logged.
func (k *Core) Rename(oldName, newName string) error {
	if err := checkNewName(newName); err != nil {
		return err
	}
	if oldName == newName {
		return errors.New("old and new names are identical")
	}
	k.rs.mu.Lock() // during the WHOLE rename: no request can be created on the old name in the meantime
	defer k.rs.mu.Unlock()
	k.loadReqs()
	if err := k.renameLocked(oldName, newName); err != nil {
		return err
	}
	n := 0
	for _, r := range k.rs.list {
		if r.Secret == oldName && r.Status == "pending" {
			r.Secret = newName
			n++
		}
	}
	if n > 0 {
		k.saveReqs()
	}
	return nil
}

func (k *Core) renameLocked(oldName, newName string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.v == nil || !k.v.Unlocked() {
		return errors.New("vault locked")
	}
	if k.c.Values[browserKeyPrefix+newName] != nil {
		return errBrowserExists
	}
	idx := -1
	for i, m := range k.c.Meta.Secrets {
		if m.Name == newName {
			return errors.New("the secret already exists: " + newName)
		}
		if m.Name == oldName {
			idx = i
		}
	}
	if idx < 0 {
		return errors.New("unknown secret: " + oldName)
	}
	val, ok := k.c.Values[oldName]
	if !ok {
		return errors.New("secret without a value: " + oldName)
	}
	k.c.Meta.Secrets[idx].Name = newName
	k.c.Values[newName] = val
	delete(k.c.Values, oldName)
	if err := k.v.Save(k.c); err != nil {
		k.c.Meta.Secrets[idx].Name = oldName
		k.c.Values[oldName] = val
		delete(k.c.Values, newName)
		return err
	}
	k.E.Audit.Record(audit.Event{Result: "admin", Secret: newName, Reason: "secret renamed (old name: " + oldName + ")"})
	return k.rebuildLocked()
}

// Rotate replaces the value of an existing secret; the rule, the variable and the profile remain. The fake token is derived
// from the name and the shape of the value: it stays the same if the shape (length, prefix) does not change.
func (k *Core) Rotate(name string, value []byte) (model.SecretMeta, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	var none model.SecretMeta
	if k.v == nil || !k.v.Unlocked() {
		return none, errors.New("vault locked")
	}
	for _, m := range k.c.Meta.Secrets {
		if m.Name != name {
			continue
		}
		if err := checkValue(value, m.Rule.AllowShort); err != nil {
			return none, err
		}
		var prof *profiles.Profile
		if m.Profile != "" {
			if p, ok := profiles.GetIn(k.Dir, m.Profile); ok && p.Sign == m.Sign {
				prof = &p
			}
		}
		if m.Sign != "" && (prof == nil || len(prof.Parts) < len(m.Parts)) { // profile gone or modified: rely on the stored parts
			prof = &profiles.Profile{Name: m.Profile, Sign: m.Sign}
			for _, pt := range m.Parts {
				prof.Parts = append(prof.Parts, profiles.PartDef{Name: pt.Name, Env: pt.EnvVar})
			}
		}
		if m.Sign == "" && prof == nil && m.Profile != "" {
			prof = &profiles.Profile{Name: m.Profile, Env: m.EnvVar}
		}
		return k.putLocked(name, value, m.Rule, AddOpts{Env: m.EnvVar, Profile: m.Profile}, prof, "value replaced (rotation)")
	}
	return none, errors.New("unknown secret: " + name)
}

func (k *Core) Remove(name string) error {
	k.rs.mu.Lock() // lock order: requests then vault
	defer k.rs.mu.Unlock()
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.v == nil {
		return errors.New("vault locked")
	}
	k.loadReqs()
	nreq := 0
	for _, r := range k.rs.list { // a pending request must not apply later to a NEW secret of the same name
		if r.Secret == name && r.Status == "pending" {
			r.Status, r.Note, r.Decided = "denied", "secret deleted", time.Now().UTC().Format(time.RFC3339)
			nreq++
		}
	}
	if nreq > 0 {
		k.saveReqs()
	}
	var keep []model.SecretMeta
	for _, m := range k.c.Meta.Secrets {
		if m.Name != name {
			keep = append(keep, m)
		} else if m.ID != "" {
			k.dropAgentSessions(k.E.RevokeScoped(m.ID)) // sessions that carried this secret do not survive its deletion
		}
	}
	k.c.Meta.Secrets = keep
	k.c.Values[name].Wipe()
	delete(k.c.Values, name)
	if err := k.v.Save(k.c); err != nil {
		return err
	}
	k.E.Audit.Record(audit.Event{Result: "admin", Secret: name, Reason: "secret deleted"})
	return k.rebuildLocked()
}

// SealPublic: public sealing key (base64 SPKI) and identifier; publishable.
func (k *Core) SealPublic() (pub, id string, err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.c == nil || k.c.SealKey == nil {
		return "", "", errors.New("vault locked")
	}
	priv, err := seal.PrivateFromDER(k.c.SealKey.Bytes())
	if err != nil {
		return "", "", err
	}
	der := seal.PublicDER(priv)
	return base64.StdEncoding.EncodeToString(der), seal.KeyID(der), nil
}

// Import opens a sealed envelope (@agentproto/secrets format) with the vault key and adds it as a secret.
func (k *Core) Import(name, sealed string, rule model.Rule, env string) (string, error) {
	return k.ImportOpts(name, sealed, rule, AddOpts{Env: env})
}

func (k *Core) ImportOpts(name, sealed string, rule model.Rule, o AddOpts) (string, error) {
	k.mu.Lock()
	if k.c == nil || k.c.SealKey == nil {
		k.mu.Unlock()
		return "", errors.New("vault locked")
	}
	priv, err := seal.PrivateFromDER(k.c.SealKey.Bytes())
	k.mu.Unlock()
	if err != nil {
		return "", err
	}
	pt, err := seal.Unseal(strings.TrimSpace(sealed), priv)
	if err != nil {
		return "", err
	}
	defer pt.Wipe()
	m, err := k.AddOpts(name, pt.Bytes(), rule, o)
	fake := m.Fake
	if err == nil {
		k.E.Audit.Record(audit.Event{Result: "admin", Secret: name, Reason: "secret imported (sealed)"})
	}
	return fake, err
}

// List: public metadata (never a value).
func (k *Core) List() []model.SecretMeta { return k.ListPrefix("") }

// ListSpace: public metadata of the secrets of one space ("project/env" or "legacy").
func (k *Core) ListSpace(space string) []model.SecretMeta { return k.ListSpaces([]string{space}) }

// ListSpaces: secrets belonging to any of these spaces. An empty list means no filter (all secrets).
func (k *Core) ListSpaces(spaces []string) []model.SecretMeta {
	all := k.List()
	if len(spaces) == 0 {
		return all
	}
	want := map[string]bool{}
	for _, sp := range spaces {
		want[sp] = true
	}
	out := []model.SecretMeta{}
	for _, m := range all {
		if want[model.SpaceOf(m.Name)] {
			out = append(out, m)
		}
	}
	return out
}

// SpaceInfo: a space and its number of secrets.
type SpaceInfo struct {
	Space   string `json:"space"`
	Secrets int    `json:"secrets"`
	Policy  string `json:"policy"` // open | approval | deny
}

// Spaces lists the spaces that hold at least one secret, sorted.
func (k *Core) Spaces() []SpaceInfo {
	cnt := map[string]int{}
	for _, m := range k.List() {
		cnt[model.SpaceOf(m.Name)]++
	}
	out := []SpaceInfo{}
	for sp, n := range cnt {
		out = append(out, SpaceInfo{sp, n, k.settingsOf(sp).EffectivePolicy()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Space < out[j].Space })
	return out
}

// ListPrefix: public metadata of the secrets whose name starts with prefix ("stripe/").
func (k *Core) ListPrefix(prefix string) []model.SecretMeta {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.c == nil {
		return nil
	}
	var out []model.SecretMeta
	for _, m := range k.c.Meta.Secrets {
		if strings.HasPrefix(m.Name, prefix) {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (k *Core) CAPEM() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.c != nil {
		return k.c.Meta.CACertPEM
	}
	b, err := os.ReadFile(filepath.Join(k.Dir, "ca.pem"))
	if err != nil {
		return ""
	}
	return string(b)
}

// ---------- HTTP API on a Unix socket ----------

func readLimited(r io.Reader, max int) *secmem.Buf {
	buf := secmem.New(max)
	n, _ := io.ReadFull(io.LimitReader(r, int64(max)), buf.Bytes())
	out := secmem.FromBytes(buf.Bytes()[:n])
	buf.Wipe()
	return out
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func (k *Core) Handler() http.Handler {
	mux := http.NewServeMux()
	k.registerBrowserAdmin(mux)
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"locked": !k.Unlocked(), "secrets": k.E.SecretCount(), "sessions": k.E.SessionCount(), "listen": k.Listen, "unknown_hosts": k.E.Unknown, "mlock_failures": secmem.MlockFailures(), "version": k.Version, "revision": k.Revision})
	})
	mux.HandleFunc("POST /v1/unlock", func(w http.ResponseWriter, r *http.Request) {
		p := readLimited(r.Body, 1024)
		defer p.Wipe()
		if err := k.Unlock(p.Bytes()); err != nil {
			writeJSON(w, 403, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"locked": false})
	})
	mux.HandleFunc("POST /v1/recovery-key", func(w http.ResponseWriter, r *http.Request) {
		// The key is in this response only: never stored, never logged (the audit event carries no key).
		// replace=1 needs the passphrase (request body) to re-wrap the rotated master key.
		pass := readLimited(r.Body, 1024)
		defer pass.Wipe()
		rk, err := k.RecoveryKeyCreate(r.URL.Query().Get("replace") == "1", pass.Bytes())
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		defer secmem.Zero(rk)
		writeJSON(w, 200, map[string]string{"recovery_key": string(rk)})
	})
	mux.HandleFunc("POST /v1/lock", func(w http.ResponseWriter, r *http.Request) {
		k.Lock()
		writeJSON(w, 200, map[string]any{"locked": true})
	})
	mux.HandleFunc("GET /v1/secrets", func(w http.ResponseWriter, r *http.Request) {
		out := k.ListPrefix(r.URL.Query().Get("prefix"))
		if sp := r.URL.Query()["space"]; len(sp) > 0 {
			want := map[string]bool{}
			for _, x := range sp {
				want[x] = true
			}
			kept := out[:0:0]
			for _, m := range out {
				if want[model.SpaceOf(m.Name)] {
					kept = append(kept, m)
				}
			}
			out = kept
		}
		if out == nil {
			out = []model.SecretMeta{}
		}
		writeJSON(w, 200, out)
	})
	mux.HandleFunc("GET /v1/spaces", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, k.Spaces())
	})
	k.registerSpacePolicy(mux)
	mux.HandleFunc("PUT /v1/secrets/{name}/rule", func(w http.ResponseWriter, r *http.Request) {
		var rule model.Rule
		raw, _ := base64.StdEncoding.DecodeString(r.Header.Get("X-Rule"))
		if err := json.Unmarshal(raw, &rule); err != nil {
			writeJSON(w, 400, map[string]string{"error": "rule unreadable"})
			return
		}
		m, err := k.UpdateRule(r.PathValue("name"), rule, r.URL.Query().Get("widen") == "1")
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"name": m.Name, "rule": m.Rule})
	})
	mux.HandleFunc("PUT /v1/secrets/{name}/note", func(w http.ResponseWriter, r *http.Request) {
		noteRaw, _ := base64.StdEncoding.DecodeString(r.Header.Get("X-Note"))
		m, err := k.UpdateNote(r.PathValue("name"), string(noteRaw), r.URL.Query().Get("clear") == "1")
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"name": m.Name, "note": m.Note})
	})
	mux.HandleFunc("POST /v1/secrets/{name}/rename", func(w http.ResponseWriter, r *http.Request) {
		to := r.URL.Query().Get("to")
		if err := k.Rename(r.PathValue("name"), to); err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]string{"name": to, "was": r.PathValue("name")})
	})
	mux.HandleFunc("POST /v1/audit-note", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 512))
		if len(b) == 0 {
			writeJSON(w, 400, map[string]string{"error": "note vide"})
			return
		}
		k.E.Audit.Record(audit.Event{Result: "admin", Reason: cleanText(string(b), 300)})
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /v1/exec", func(w http.ResponseWriter, r *http.Request) {
		var req ExecReq
		if json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&req) != nil {
			writeJSON(w, 400, map[string]string{"error": "request unreadable"})
			return
		}
		resp, err := k.Exec(req)
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, resp)
	})
	mux.HandleFunc("POST /v1/fill", func(w http.ResponseWriter, r *http.Request) {
		var req FillReq
		if json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req) != nil {
			writeJSON(w, 400, map[string]string{"error": "request unreadable"})
			return
		}
		resp, err := k.Fill(req)
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, resp)
	})
	mux.HandleFunc("POST /v1/secrets/{name}/rotate", func(w http.ResponseWriter, r *http.Request) {
		val := readLimited(r.Body, 16<<10)
		defer val.Wipe()
		m, err := k.Rotate(r.PathValue("name"), val.Bytes())
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"name": m.Name, "fake": m.Fake, "parts": m.Parts})
	})
	mux.HandleFunc("POST /v1/secrets/{name}", func(w http.ResponseWriter, r *http.Request) {
		var rule model.Rule
		raw, _ := base64.StdEncoding.DecodeString(r.Header.Get("X-Rule"))
		if err := json.Unmarshal(raw, &rule); err != nil {
			writeJSON(w, 400, map[string]string{"error": "rule unreadable"})
			return
		}
		val := readLimited(r.Body, 16<<10)
		defer val.Wipe()
		note, _ := base64.StdEncoding.DecodeString(r.Header.Get("X-Note"))
		m, err := k.AddOpts(r.PathValue("name"), val.Bytes(), rule, AddOpts{Env: r.Header.Get("X-Env"), Profile: r.Header.Get("X-Profile"), Note: string(note)})
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"name": m.Name, "fake": m.Fake, "parts": m.Parts})
	})
	mux.HandleFunc("DELETE /v1/secrets/{name}", func(w http.ResponseWriter, r *http.Request) {
		if err := k.Remove(r.PathValue("name")); err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("GET /v1/requests", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, k.ListRequests(r.URL.Query().Get("status")))
	})
	mux.HandleFunc("POST /v1/requests/{id}/{verdict}", func(w http.ResponseWriter, r *http.Request) {
		v := r.PathValue("verdict")
		if v != "approve" && v != "deny" {
			writeJSON(w, 404, map[string]string{"error": "unknown"})
			return
		}
		note := readLimited(r.Body, 512)
		defer note.Wipe()
		req, err := k.Decide(r.PathValue("id"), v == "approve", string(note.Bytes()))
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, req)
	})
	mux.HandleFunc("GET /v1/seal-key", func(w http.ResponseWriter, r *http.Request) {
		pub, id, err := k.SealPublic()
		if err != nil {
			writeJSON(w, 403, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]string{"publicKey": pub, "keyId": id, "alg": seal.Alg})
	})
	mux.HandleFunc("POST /v1/import/{name}", func(w http.ResponseWriter, r *http.Request) {
		var rule model.Rule
		raw, _ := base64.StdEncoding.DecodeString(r.Header.Get("X-Rule"))
		if err := json.Unmarshal(raw, &rule); err != nil {
			writeJSON(w, 400, map[string]string{"error": "rule unreadable"})
			return
		}
		body := readLimited(r.Body, 64<<10)
		defer body.Wipe()
		note, _ := base64.StdEncoding.DecodeString(r.Header.Get("X-Note"))
		fake, err := k.ImportOpts(r.PathValue("name"), string(body.Bytes()), rule, AddOpts{Env: r.Header.Get("X-Env"), Profile: r.Header.Get("X-Profile"), Note: string(note)})
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]string{"name": r.PathValue("name"), "fake": fake})
	})
	mux.HandleFunc("POST /v1/sessions", func(w http.ResponseWriter, r *http.Request) {
		ttl, _ := time.ParseDuration(r.URL.Query().Get("ttl"))
		if ttl <= 0 {
			ttl = time.Hour
		}
		closed := r.URL.Query().Get("closed") == "1"
		var allow []string
		for _, a := range strings.Split(r.URL.Query().Get("allow"), ",") {
			if a = strings.TrimSpace(a); a != "" {
				allow = append(allow, a)
			}
		}
		var only []string
		if v := r.URL.Query().Get("secrets"); v != "" {
			for _, n := range strings.Split(v, ",") {
				if n = strings.TrimSpace(n); n != "" {
					only = append(only, n)
				}
			}
		}
		spaces := r.URL.Query()["space"]
		for _, sp := range spaces {
			if !model.ValidSpace(sp) {
				writeJSON(w, 400, map[string]string{"error": "invalid space: " + cleanText(sp, 60)})
				return
			}
			found := false
			for _, m := range k.ListSpace(sp) {
				only = append(only, m.Name)
				found = true
			}
			if !found {
				writeJSON(w, 400, map[string]string{"error": "unknown space: " + cleanText(sp, 60)})
				return
			}
		}
		ids, err := k.scopeIDs(only)
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		s := k.E.NewSessionScoped(r.URL.Query().Get("label"), ttl, closed, allow, ids)
		if len(spaces) > 0 {
			k.E.SetSpaces(s.ID, spaces)
		}
		mode := "ouverte"
		if closed {
			mode = "closed"
		}
		k.E.Audit.Record(audit.Event{Session: s.ID, Result: "admin", Space: strings.Join(spaces, ","), Reason: "session " + mode + " (" + s.Label + ")"})
		writeJSON(w, 200, map[string]any{"session_id": s.ID, "expires": s.Expires.Format(time.RFC3339), "closed": closed, "allow": allow})
	})
	mux.HandleFunc("DELETE /v1/sessions/{id}", func(w http.ResponseWriter, r *http.Request) {
		k.E.Revoke(r.PathValue("id"))
		k.E.Audit.Record(audit.Event{Session: r.PathValue("id"), Result: "admin", Reason: "session revoked"})
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("GET /v1/ca.pem", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, k.CAPEM()) })
	mux.HandleFunc("GET /v1/log", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		if n <= 0 {
			n = 20
		}
		b, _ := os.ReadFile(k.AuditPath())
		lines := strings.Split(strings.TrimSpace(string(b)), "\n")
		if len(lines) > n {
			lines = lines[len(lines)-n:]
		}
		io.WriteString(w, strings.Join(lines, "\n")+"\n")
	})
	return mux
}

// ServeSocket listens on the local API's Unix socket (0700 directory, 0600 socket).
func (k *Core) ServeSocket() (net.Listener, error) {
	os.Remove(k.SockPath())
	l, err := net.Listen("unix", k.SockPath())
	if err != nil {
		return nil, err
	}
	os.Chmod(k.SockPath(), 0o600)
	go http.Serve(l, k.Handler())
	return l, nil
}
