package vault

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/agentproto/consigne/internal/secmem"
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// FormatRecoveryKey renders 32 key bytes as the text the human keeps: base32 of key + 2 checksum bytes,
// in groups of 5 characters ("ABCDE-FGHIJ-…"). The checksum only catches typing errors.
func FormatRecoveryKey(k []byte) []byte {
	sum := sha256.Sum256(append([]byte("consigne recovery key|"), k...))
	raw := append(append([]byte(nil), k...), sum[0], sum[1])
	enc := b32.EncodeToString(raw)
	secmem.Zero(raw)
	var out []byte
	for i := 0; i < len(enc); i += 5 {
		if i > 0 {
			out = append(out, '-')
		}
		end := i + 5
		if end > len(enc) {
			end = len(enc)
		}
		out = append(out, enc[i:end]...)
	}
	return out
}

// ParseRecoveryKey accepts the text form (case, dashes and spaces ignored) and returns the 32 key bytes.
func ParseRecoveryKey(text []byte) ([]byte, error) {
	clean := strings.ToUpper(strings.NewReplacer("-", "", " ", "", "\t", "", "\r", "", "\n", "").Replace(string(text)))
	raw, err := b32.DecodeString(clean)
	bad := errors.New("vault: recovery key malformed (typing error?)")
	if err != nil || len(raw) != 34 {
		return nil, bad
	}
	sum := sha256.Sum256(append([]byte("consigne recovery key|"), raw[:32]...))
	if raw[32] != sum[0] || raw[33] != sum[1] {
		return nil, bad
	}
	return raw[:32], nil
}

// HasRecovery reports whether the vault carries a recovery slot.
func (v *Vault) HasRecovery() bool {
	for _, s := range v.slots {
		if s.Type == slotRecovery {
			return true
		}
	}
	return false
}

// commit writes the vault with slots replacing the current ones; on failure the slots are restored.
// keep, if not empty, preserves the file being replaced under a new name first.
func (v *Vault) commit(c *Content, slots []slot, keep string) (string, error) {
	old := v.slots
	v.slots = slots
	kept := ""
	var err error
	if keep != "" {
		if kept, err = keepCopy(v.Path, keep); err != nil {
			v.slots = old
			return "", err
		}
	}
	if err = v.Save(c); err != nil {
		v.slots = old
		return kept, err
	}
	return kept, nil
}

// AddRecoveryKey creates a recovery key and adds its slot. It returns the key text, to be shown once and never
// stored. If a recovery key already exists it is refused unless replace is set; replacing keeps the previous
// file under a new name (it stays readable with the previous recovery key).
func (v *Vault) AddRecoveryKey(c *Content, replace bool) ([]byte, error) {
	if v.ver != 2 {
		return nil, errors.New("vault: format v1 has no key slots (consigne migrate-v2)")
	}
	if v.key == nil {
		return nil, errors.New("vault locked")
	}
	had := v.HasRecovery()
	if had && !replace {
		return nil, ErrRecoveryExists
	}
	rk := make([]byte, 32)
	rand.Read(rk)
	defer secmem.Zero(rk)
	s, err := newRecoverySlot(v.key.Bytes(), rk)
	if err != nil {
		return nil, err
	}
	slots := []slot{s}
	for _, o := range v.slots {
		if o.Type != slotRecovery {
			slots = append(slots, o)
		}
	}
	keep := ""
	if had {
		keep = "prev"
	}
	if _, err := v.commit(c, slots, keep); err != nil {
		return nil, err
	}
	return FormatRecoveryKey(rk), nil
}

// ChangePassphrase replaces the passphrase slot(s) of a v2 vault. The credential is the current passphrase, or
// the recovery key (recovery=true) when the passphrase is lost. The master key does not change. The previous file
// is kept under "<vault>.prev-<time>" (it still opens with the OLD passphrase: delete it once you are sure).
// Nothing else is touched; the live file is replaced atomically.
func ChangePassphrase(path string, cred []byte, recovery bool, newPass []byte) (kept string, err error) {
	if n, err := FileVersion(path); err != nil {
		return "", err
	} else if n != 2 {
		return "", errors.New("vault: format v1: run consigne migrate-v2 first")
	}
	v, c, err := open(path, cred, recovery)
	if err != nil {
		return "", err
	}
	defer v.Lock()
	defer c.Wipe()
	ns, err := newPassSlot(v.key.Bytes(), newPass)
	if err != nil {
		return "", err
	}
	slots := []slot{ns}
	for _, o := range v.slots {
		if o.Type != slotPass {
			slots = append(slots, o)
		}
	}
	return v.commit(c, slots, "prev")
}

// testHook lets tests simulate a stop between the steps of a migration (non-nil error = the process dies here).
var testHook func(step string) error

func hook(step string) error {
	if testHook != nil {
		return testHook(step)
	}
	return nil
}

// MigrateV2 converts a v1 vault into a v2 vault with the same passphrase and the same content.
//
// Steps (each leaves a valid vault.sbv): the v2 file is written beside the vault and fsynced; it is opened and
// compared with the v1 content; the v1 file is copied under "<vault>.v1-<time>"; finally the v2 file replaces the
// vault by an atomic rename. The v1 copy is never modified or removed. Returns the name of the v1 copy.
func MigrateV2(path string, pass []byte) (v1Copy string, err error) {
	if n, err := FileVersion(path); err != nil {
		return "", err
	} else if n != 1 {
		return "", errors.New("vault: already in format v2")
	}
	v1, c, err := Open(path, pass)
	if err != nil {
		return "", err
	}
	defer v1.Lock()
	defer c.Wipe()
	v2, err := newV2(path, pass)
	if err != nil {
		return "", err
	}
	defer v2.Lock()
	data, err := v2.encodeV2(c)
	if err != nil {
		return "", err
	}
	tmp := path + ".v2-new"
	os.Remove(tmp) // leftover of an interrupted attempt (our own file)
	if err := writeSynced(tmp, data, false); err != nil {
		return "", err
	}
	if err := hook("tmp-written"); err != nil {
		return "", err
	}
	chk, c2, err := Open(tmp, pass)
	if err != nil {
		return "", errors.New("vault: migrated file does not verify: " + err.Error())
	}
	same := len(c2.Damaged) == 0 && sameContent(c, c2)
	chk.Lock()
	c2.Wipe()
	if !same {
		os.Remove(tmp)
		return "", errors.New("vault: migrated content differs from the original; nothing was changed")
	}
	if err := hook("verified"); err != nil {
		return "", err
	}
	kept, err := keepCopy(path, "v1")
	if err != nil {
		return "", err
	}
	if err := hook("v1-kept"); err != nil {
		return kept, err
	}
	if err := os.Rename(tmp, path); err != nil {
		return kept, err
	}
	syncDir(dirOf(path))
	return kept, nil
}

func dirOf(p string) string { return filepath.Dir(p) }

func sameContent(a, b *Content) bool {
	if len(a.Values) != len(b.Values) || len(a.Meta.Secrets) != len(b.Meta.Secrets) || a.Meta.CACertPEM != b.Meta.CACertPEM || a.Meta.FakeKey != b.Meta.FakeKey {
		return false
	}
	for n, v := range a.Values {
		w, ok := b.Values[n]
		if !ok || string(v.Bytes()) != string(w.Bytes()) {
			return false
		}
	}
	eq := func(x, y *secmem.Buf) bool {
		if x == nil || y == nil {
			return x == y
		}
		return string(x.Bytes()) == string(y.Bytes())
	}
	if !eq(a.CAKey, b.CAKey) || !eq(a.SealKey, b.SealKey) {
		return false
	}
	ja, jb := metaJSON(a.Meta.Secrets), metaJSON(b.Meta.Secrets)
	return ja == jb
}

func metaJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
