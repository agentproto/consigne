package vault

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/agentproto/consigne/internal/secmem"
)

// Alphabet without I, O, 0, 1 (easy to confuse when typed).
var b32 = base32.NewEncoding("ABCDEFGHJKLMNPQRSTUVWXYZ23456789").WithPadding(base32.NoPadding)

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

// commit writes the vault with the slots built by build (from the master key in force). With rotate, a NEW master
// key and NEW data keys are generated first (every section is re-encrypted by the write), so that the old
// master key, and any older file or backup that can be opened with an old credential, no longer opens the vault
// written here. keep, if not empty, preserves the file being replaced under a new name first. On failure
// everything is put back.
func (v *Vault) commit(c *Content, rotate bool, build func(master []byte) ([]slot, error), keep string) (string, error) {
	oldKey, oldSlots, oldDKs := v.key, v.slots, v.dks
	newKey := oldKey
	if rotate {
		if len(v.damaged) > 0 {
			return "", errors.New("vault: damaged space(s): restore them from a backup before changing the keys")
		}
		m := make([]byte, 32)
		rand.Read(m)
		newKey = secmem.FromBytes(m)
		secmem.Zero(m)
	}
	slots, err := build(newKey.Bytes())
	if err != nil {
		if rotate {
			newKey.Wipe()
		}
		return "", err
	}
	undo := func() {
		if rotate {
			newKey.Wipe()
			for _, k := range v.dks {
				k.Wipe()
			}
		}
		v.key, v.slots, v.dks = oldKey, oldSlots, oldDKs
	}
	v.key, v.slots = newKey, slots
	if rotate {
		v.dks = map[string]*secmem.Buf{}
	}
	kept := ""
	if keep != "" {
		if kept, err = keepCopy(v.Path, keep); err != nil {
			undo()
			return "", err
		}
	}
	if err = v.Save(c); err != nil {
		undo()
		return kept, err
	}
	if rotate {
		oldKey.Wipe()
		for _, k := range oldDKs {
			k.Wipe()
		}
	}
	return kept, nil
}

// AddRecoveryKey creates a recovery key and returns its text, to be shown once and never stored.
//
// First key: its slot is added; nothing else changes. With replace (a key already exists): the passphrase is
// required to re-wrap, the master key and every data key are ROTATED, the old recovery slot is gone, and the
// previous file is kept under a new name — that file, and every older backup, still open with the previous
// recovery key and with the passphrase.
func (v *Vault) AddRecoveryKey(c *Content, replace bool, pass []byte) ([]byte, error) {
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
	if !had {
		s, err := newRecoverySlot(v.key.Bytes(), rk)
		if err != nil {
			return nil, err
		}
		slots := append(append([]slot(nil), v.slots...), s)
		if _, err := v.commit(c, false, func([]byte) ([]slot, error) { return slots, nil }, ""); err != nil {
			return nil, err
		}
		return FormatRecoveryKey(rk), nil
	}
	m, err := unwrapMaster(v.slots, pass, false)
	if err != nil {
		return nil, err // wrong passphrase
	}
	same := subtle.ConstantTimeCompare(m.Bytes(), v.key.Bytes()) == 1
	m.Wipe()
	if !same {
		return nil, ErrBadPassphrase
	}
	build := func(master []byte) ([]slot, error) {
		ps, err := newPassSlot(master, pass)
		if err != nil {
			return nil, err
		}
		rs, err := newRecoverySlot(master, rk)
		if err != nil {
			return nil, err
		}
		return []slot{ps, rs}, nil
	}
	if _, err := v.commit(c, true, build, "prev"); err != nil {
		return nil, err
	}
	return FormatRecoveryKey(rk), nil
}

// ChangePassphrase sets a new passphrase on a v2 vault. The credential is the current passphrase or, if it is
// lost, the recovery key (recovery=true). The master key and every data key are ROTATED and all sections
// re-encrypted. With the passphrase as credential the recovery slot cannot be re-wrapped (the recovery key is
// unknown here): it is removed and recoveryDropped is true: create a new recovery key. With the recovery key
// as credential the same recovery key keeps working.
//
// The previous file is kept as "<vault>.prev-<time>": it, and every older backup, still open with the OLD
// passphrase (and old recovery key). The live file is replaced atomically.
func ChangePassphrase(path string, cred []byte, recovery bool, newPass []byte) (kept string, recoveryDropped bool, err error) {
	if n, err := FileVersion(path); err != nil {
		return "", false, err
	} else if n != FormatKeySlots {
		return "", false, errors.New("vault: older single-blob format: run consigne migrate-v2 first")
	}
	v, c, err := open(path, cred, recovery)
	if err != nil {
		return "", false, err
	}
	defer v.Lock()
	defer c.Wipe()
	hadRecovery := v.HasRecovery()
	var rk []byte
	if recovery {
		if rk, err = ParseRecoveryKey(cred); err != nil {
			return "", false, err
		}
		defer secmem.Zero(rk)
	}
	build := func(master []byte) ([]slot, error) {
		ps, err := newPassSlot(master, newPass)
		if err != nil {
			return nil, err
		}
		out := []slot{ps}
		if rk != nil {
			rs, err := newRecoverySlot(master, rk)
			if err != nil {
				return nil, err
			}
			out = append(out, rs)
		}
		return out, nil
	}
	kept, err = v.commit(c, true, build, "prev")
	return kept, err == nil && hadRecovery && !recovery, err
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
	} else if n == FormatKeySlots {
		return "", errors.New("vault: already in format v2 (key slots)")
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
	if !reflect.DeepEqual(a.Meta.Spaces, b.Meta.Spaces) || len(a.Values) != len(b.Values) || len(a.Meta.Secrets) != len(b.Meta.Secrets) || a.Meta.CACertPEM != b.Meta.CACertPEM || a.Meta.FakeKey != b.Meta.FakeKey {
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
