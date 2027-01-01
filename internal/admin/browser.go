package admin

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/agentproto/consigne/internal/audit"
	"github.com/agentproto/consigne/internal/secmem"
)

// BrowserCredential identifies the account and bounds its use to one browser
// instance, runtime principal and HTTPS origin.
type BrowserCredential struct {
	Name      string `json:"name"`
	Account   string `json:"account"`
	Principal string `json:"principal"`
	Instance  string `json:"instance"`
	Origin    string `json:"origin"`
	Access    string `json:"access,omitempty"`
	Revision  string `json:"revision,omitempty"`
	// Submit says how the login form is sent: "" or "post" requires a POST
	// form; "script" lets page script submit a form of another method.
	Submit string `json:"submit,omitempty"`
}

// These encrypted records have no proxy metadata. The prefix cannot collide
// with an ordinary secret name, and older versions preserve opaque values when
// rewriting the vault.
const browserKeyPrefix = "/browser/"

var (
	errBrowserExists  = errors.New("this reference already exists")
	errBrowserMissing = errors.New("unknown browser reference")
)

var browserApprover = regexp.MustCompile(`^agent:[a-z][a-z0-9_-]*(?:@[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*)?$`)

func validBrowserAccess(access string) bool {
	return access == "free" || access == "human" || access == "deny" || len(access) <= 128 && browserApprover.MatchString(access)
}

func (m BrowserCredential) policy() string {
	if m.Access == "" {
		return "deny"
	}
	return m.Access
}

// SubmitMode names the form submission the enrollment accepts.
func (m BrowserCredential) SubmitMode() string {
	if m.Submit == "" {
		return "post"
	}
	return m.Submit
}

func (m BrowserCredential) Validate() error {
	if m.Submit != "" && m.Submit != "post" && m.Submit != "script" {
		return errors.New("browser submit: post or script")
	}
	if !validBrowserAccess(m.Access) {
		return errors.New("browser access: free, human, agent:identifier or deny")
	}
	if !nameRe(m.Name) || !nameRe(m.Principal) || !nameRe(m.Instance) || m.Account == "" ||
		len(m.Account) > 256 || strings.IndexFunc(m.Account, func(r rune) bool { return r < ' ' || r == 127 }) >= 0 {
		return errors.New("valid name, account, principal and instance required")
	}
	u, err := url.Parse(m.Origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		strings.ContainsAny(m.Origin, "*?#") || m.Origin != "https://"+strings.ToLower(u.Host) {
		return errors.New("exact HTTPS origin required, without path or wildcard")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n <= 0 || n > 65535 || n == 443 || strconv.Itoa(n) != port {
			return errors.New("non-canonical port in the HTTPS origin")
		}
	}
	host := u.Hostname()
	wantHost := host
	if ip := net.ParseIP(host); ip != nil {
		wantHost = ip.String()
		if strings.Contains(wantHost, ":") {
			wantHost = "[" + wantHost + "]"
		}
	} else {
		labels := strings.Split(host, ".")
		last := labels[len(labels)-1]
		if strings.Trim(last, "0123456789") == "" ||
			strings.HasPrefix(last, "0x") && strings.Trim(last[2:], "0123456789abcdef") == "" {
			return errors.New("non-canonical HTTPS host")
		}
		for _, label := range labels {
			if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' ||
				strings.IndexFunc(label, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') }) >= 0 {
				return errors.New("non-canonical HTTPS host")
			}
		}
	}
	if u.Port() != "" {
		wantHost += ":" + u.Port()
	}
	if wantHost != u.Host {
		return errors.New("non-canonical HTTPS host")
	}
	return nil
}

func decodeBrowser(record []byte) (BrowserCredential, []byte, error) {
	header, value, ok := bytes.Cut(record, []byte{'\n'})
	var metadata BrowserCredential
	if !ok || json.Unmarshal(header, &metadata) != nil {
		return metadata, nil, errors.New("browser record unreadable")
	}
	return metadata, value, nil
}

func (k *Core) saveBrowserLocked(name string, next *secmem.Buf) error {
	key := browserKeyPrefix + name
	previous := k.c.Values[key]
	if next == nil {
		delete(k.c.Values, key)
	} else {
		k.c.Values[key] = next
	}
	if err := k.v.Save(k.c); err != nil {
		if previous == nil {
			delete(k.c.Values, key)
		} else {
			k.c.Values[key] = previous
		}
		next.Wipe()
		return errors.New("cannot write the vault")
	}
	previous.Wipe()
	return nil
}

func (k *Core) changeBrowser(name string, metadata *BrowserCredential, value []byte, operation string, policy string) (BrowserCredential, error) {
	var empty BrowserCredential
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.v == nil || !k.v.Unlocked() {
		return empty, errors.New("vault locked")
	}
	previous := k.c.Values[browserKeyPrefix+name]
	if metadata != nil {
		if previous != nil || k.c.Values[name] != nil {
			return empty, errBrowserExists
		}
	} else {
		if previous == nil {
			return empty, errBrowserMissing
		}
		stored, oldValue, err := decodeBrowser(previous.Bytes())
		if err != nil {
			return empty, err
		}
		metadata = &stored
		if operation == http.MethodPatch {
			metadata.Access = policy
			value = oldValue
		} else if metadata.Access == "" {
			metadata.Access = "deny"
		}
	}
	if operation == http.MethodDelete {
		if err := k.saveBrowserLocked(name, nil); err != nil {
			return empty, err
		}
	} else {
		if err := checkValue(value, true); err != nil {
			return empty, err
		}
		if !utf8.Valid(value) {
			return empty, errors.New("UTF-8 input required")
		}
		if err := metadata.Validate(); err != nil {
			return empty, err
		}
		metadata.Revision = newSecretID()
		header, err := json.Marshal(metadata)
		if err != nil {
			return empty, err
		}
		next := secmem.New(len(header) + 1 + len(value))
		n := copy(next.Bytes(), header)
		next.Bytes()[n] = '\n'
		copy(next.Bytes()[n+1:], value)
		if err := k.saveBrowserLocked(name, next); err != nil {
			return empty, err
		}
	}
	reason := "browser secret stored"
	switch operation {
	case http.MethodPut:
		reason = "browser secret replaced"
	case http.MethodPatch:
		reason = "browser secret policy changed"
	case http.MethodDelete:
		reason = "browser secret revoked"
	}
	k.E.Audit.Record(audit.Event{Result: "admin", Secret: name, Reason: reason})
	return *metadata, nil
}

// ListBrowser: metadata of the browser enrollments, sorted by name and without
// any value. A record that does not decode is left out rather than reported
// half-read.
func (k *Core) ListBrowser() []BrowserCredential {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.c == nil {
		return nil
	}
	var out []BrowserCredential
	for key, record := range k.c.Values {
		if !strings.HasPrefix(key, browserKeyPrefix) {
			continue
		}
		m, _, err := decodeBrowser(record.Bytes())
		if err != nil {
			continue
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (k *Core) registerBrowserAdmin(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/browser-secrets/{name}", func(w http.ResponseWriter, r *http.Request) {
		k.mu.Lock()
		defer k.mu.Unlock()
		if k.c == nil {
			writeJSON(w, http.StatusLocked, map[string]string{"error": "vault locked"})
			return
		}
		b := k.c.Values[browserKeyPrefix+r.PathValue("name")]
		if b == nil {
			writeJSON(w, 404, map[string]string{"error": errBrowserMissing.Error()})
			return
		}
		m, _, err := decodeBrowser(b.Bytes())
		if err != nil {
			writeJSON(w, 500, map[string]string{"error": err.Error()})
			return
		}
		m.Access = m.policy()
		m.Submit = m.SubmitMode()
		m.Revision = ""
		writeJSON(w, 200, m)
	})
	change := func(w http.ResponseWriter, r *http.Request) {
		var m *BrowserCredential
		name := r.PathValue("name")
		if r.Method == http.MethodPost {
			m = &BrowserCredential{
				Name: name, Account: r.Header.Get("X-Browser-Account"),
				Origin: r.Header.Get("X-Browser-Origin"), Instance: r.Header.Get("X-Browser-Instance"),
				Principal: r.Header.Get("X-Browser-Principal"), Access: r.Header.Get("X-Browser-Access"),
				Submit: r.Header.Get("X-Browser-Submit"),
			}
		}
		value := secmem.New((16 << 10) + 1)
		defer value.Wipe()
		n, err := io.ReadFull(r.Body, value.Bytes())
		if n > 16<<10 || err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			writeJSON(w, 400, map[string]string{"error": "input unreadable or too long"})
			return
		}
		result, err := k.changeBrowser(name, m, value.Bytes()[:n], r.Method, r.Header.Get("X-Browser-Access"))
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, errBrowserExists) {
				status = http.StatusConflict
			} else if errors.Is(err, errBrowserMissing) {
				status = http.StatusNotFound
			}
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		result.Revision = ""
		result.Submit = result.SubmitMode()
		writeJSON(w, 200, result)
	}
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		mux.HandleFunc(method+" /v1/browser-secrets/{name}", change)
	}
}
