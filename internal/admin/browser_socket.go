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
	"path/filepath"
	"strings"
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

// ServeBrowserSocket exposes only the browser operation, with one freshly
// signed intent per connection. It shares no routes with either admin socket.
func (k *Core) ServeBrowserSocket(path string, key ed25519.PublicKey, uid int) (net.Listener, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(key) != ed25519.PublicKeySize || uid < 0 {
		return nil, errors.New("configuration du socket navigateur invalide")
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
			return nil, errors.New("le chemin navigateur contient déjà un fichier")
		}
		dialed, dialErr := net.DialTimeout("unix", path, 100*time.Millisecond)
		if dialErr == nil {
			dialed.Close()
			return nil, errors.New("socket navigateur déjà actif")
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
		return nil, errors.New("dossier du socket navigateur remplacé")
	}
	if err := os.Chmod(path, 0o666); err != nil {
		l.Close()
		return nil, err
	}
	limited := &limitListener{Listener: l, sem: make(chan struct{}, 16)}
	go func() {
		for {
			c, err := limited.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				peer, _, ok := peerCred(c.(*limitConn).Conn)
				if ok && peer == uid {
					k.browserExchange(c, key)
				}
			}()
		}
	}()
	return l, nil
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
			return nil, errors.New("dossier du socket navigateur modifiable par un tiers ou propriétaire inattendu")
		}
		if final {
			return f, nil
		}
		next, err := root.OpenRoot(name)
		if err == nil {
			var actual os.FileInfo
			actual, err = next.Stat(".")
			if err == nil && !os.SameFile(fi, actual) {
				err = errors.New("ancêtre du socket navigateur remplacé")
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
	return nil, errors.New("dossier du socket navigateur absent")
}

func (k *Core) browserExchange(conn net.Conn, key ed25519.PublicKey) {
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
	challenge := browserNonce()
	if write(browserWire{Challenge: challenge}) != nil {
		return
	}
	refuse := func(reason string) { _ = write(browserWire{Error: reason}) }
	msg, err := read()
	if err != nil || !json.Valid(msg.Payload) || !ed25519.Verify(key, msg.Payload, msg.Signature) {
		refuse("attestation_missing")
		return
	}
	var intent browserIntent
	if json.Unmarshal(msg.Payload, &intent) != nil || (intent.Operation != "fill_password" && intent.Operation != "submit_login" && intent.Operation != "browser_policy") || intent.Challenge != challenge ||
		intent.ExpiresAt <= time.Now().UnixMilli() || intent.ExpiresAt > deadline.UnixMilli() ||
		(intent.Operation != "browser_policy" && (intent.Target == "" || intent.Loader == "" || intent.Selector == "")) ||
		len(intent.Target) > 128 || len(intent.Loader) > 128 || len(intent.Selector) > 512 {
		refuse("attestation_invalid")
		return
	}
	call := func(method string, params any) (json.RawMessage, error) {
		if err := write(browserWire{Method: method, Params: params}); err != nil {
			return nil, err
		}
		reply, err := read()
		if err != nil || reply.Error != "" || !json.Valid(reply.Result) {
			return nil, errors.New("commande navigateur refusée")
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
		k.E.Audit.Record(audit.Event{Result: "deny", Secret: intent.Reference, Reason: "périmètre navigateur refusé"})
		refuse("scope_denied")
		return
	}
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
	if cdp.FillDocument(intent.Selector, cdp.Document{Origin: m.Origin, Loader: intent.Loader, Account: m.Account, AccountSelector: intent.AccountSelector}, value, call) != nil {
		k.E.Audit.Record(audit.Event{Result: "deny", Secret: m.Name, Reason: "document ou champ navigateur refusé"})
		refuse("document_denied")
		return
	}
	receipt := browserNonce()
	if k.browserReceipts == nil {
		k.browserReceipts = make(map[string]browserReceipt)
	}
	k.browserReceipts[receipt] = browserReceipt{intent: intent, record: record, expires: now.Add(time.Minute)}
	k.E.Audit.Record(audit.Event{Result: "allow", Secret: m.Name, Reason: "champ navigateur rempli"})
	_ = write(browserWire{Receipt: receipt})
}
