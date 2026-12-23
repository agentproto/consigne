package vault

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"

	"github.com/agentproto/consigne/internal/model"
	"github.com/agentproto/consigne/internal/secmem"
)

// Format v2 (see docs/vault-format.md).
//
//	slots   wrap the master key (AES-256-GCM): one per passphrase (PBKDF2), one per recovery key
//	core    sealed by the master key: CA key, sealing key, CA certificate, fake-token key, manifest of spaces
//	spaces  one section per space: its data key (wrapped by the master key) and its content (sealed by the data key)

var (
	ErrBadRecoveryKey = errors.New("vault: wrong recovery key or altered file")
	ErrRecoveryExists = errors.New("vault: a recovery key already exists (use replace to issue a new one)")
	errCorruptCore    = errors.New("vault: corrupted file (core section failed authentication)")
)

const (
	slotPass     = "passphrase"
	slotRecovery = "recovery"
)

type slot struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	KDF   string `json:"kdf,omitempty"`
	Iter  int    `json:"iter,omitempty"`
	Salt  string `json:"salt,omitempty"`
	Nonce string `json:"nonce"`
	CT    string `json:"ct"`
}

func (s slot) aad() []byte {
	return []byte("consigne-v2|slot|" + s.ID + "|" + s.Type + "|" + s.KDF + "|" + strconv.Itoa(s.Iter) + "|" + s.Salt)
}

type sealed struct {
	Nonce string `json:"nonce"`
	CT    string `json:"ct"`
}

type spaceSection struct {
	WK    sealed `json:"wk"` // data key wrapped by the master key
	Nonce string `json:"nonce"`
	CT    string `json:"ct"`
}

type fileV2 struct {
	V      int                        `json:"v"`
	Slots  []slot                     `json:"slots"`
	Core   sealed                     `json:"core"`
	Spaces map[string]json.RawMessage `json:"spaces"`
}

type coreMeta struct {
	Meta
	Sections []string `json:"sections"`        // manifest: every space that must have a section
	Order    []string `json:"order,omitempty"` // secret names, in the order of the list
	Gen      uint64   `json:"gen"`             // write generation: bound into every section (older sections do not authenticate)
}

// sectionID: opaque key of a space section in the file, so that project/environment names are not readable
// without a key.
func sectionID(master []byte, space string) string {
	m := hmac.New(sha256.New, master)
	m.Write([]byte("consigne-v2 section|" + space))
	return hex.EncodeToString(m.Sum(nil)[:16])
}

// coreAAD binds the core section to the exact list of key slots: a slot list put back from an older file
// (re-enabling a revoked passphrase or recovery key) makes the core fail to authenticate.
func coreAAD(slots []slot) string {
	j, _ := json.Marshal(slots)
	h := sha256.Sum256(j)
	return "consigne-v2|core|" + hex.EncodeToString(h[:])
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
func unb64(s string) []byte {
	b, _ := base64.StdEncoding.DecodeString(s)
	return b
}

func sealWith(key []byte, aad string, pt []byte) (sealed, error) {
	g, err := newGCM(key)
	if err != nil {
		return sealed{}, err
	}
	n := make([]byte, g.NonceSize())
	rand.Read(n)
	return sealed{Nonce: b64(n), CT: b64(g.Seal(nil, n, pt, []byte(aad)))}, nil
}

// openSealed decrypts into a protected buffer.
func openSealed(key []byte, aad string, s sealed) (*secmem.Buf, error) {
	g, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	n, ct := unb64(s.Nonce), unb64(s.CT)
	if len(n) != g.NonceSize() {
		return nil, errors.New("bad nonce")
	}
	plain := secmem.New(len(ct))
	pt, err := g.Open(plain.Bytes()[:0], n, ct, []byte(aad))
	if err != nil {
		plain.Wipe()
		return nil, err
	}
	out := secmem.FromBytes(pt)
	secmem.Zero(pt)
	plain.Wipe()
	return out, nil
}

func recoveryKEK(rk []byte) []byte {
	m := hmac.New(sha256.New, rk)
	m.Write([]byte("consigne-v2 recovery slot"))
	return m.Sum(nil)
}

func newPassSlot(master, pass []byte) (slot, error) {
	salt := make([]byte, 16)
	rand.Read(salt)
	s := slot{ID: "pass-" + b64(salt[:4]), Type: slotPass, KDF: "pbkdf2-hmac-sha256", Iter: Iterations, Salt: b64(salt)}
	kek, err := derive(pass, salt, Iterations)
	if err != nil {
		return slot{}, err
	}
	defer kek.Wipe()
	w, err := sealWith(kek.Bytes(), string(s.aad()), master)
	if err != nil {
		return slot{}, err
	}
	s.Nonce, s.CT = w.Nonce, w.CT
	return s, nil
}

func newRecoverySlot(master, rk []byte) (slot, error) {
	id := make([]byte, 6)
	rand.Read(id)
	s := slot{ID: "recovery-" + b64(id), Type: slotRecovery}
	kek := recoveryKEK(rk)
	defer secmem.Zero(kek)
	w, err := sealWith(kek, string(s.aad()), master)
	if err != nil {
		return slot{}, err
	}
	s.Nonce, s.CT = w.Nonce, w.CT
	return s, nil
}

// newV2 builds an unlocked, not yet written v2 vault with a fresh master key and one passphrase slot.
func newV2(path string, pass []byte) (*Vault, error) {
	master := make([]byte, 32)
	rand.Read(master)
	defer secmem.Zero(master)
	s, err := newPassSlot(master, pass)
	if err != nil {
		return nil, err
	}
	return &Vault{Path: path, key: secmem.FromBytes(master), ver: 2, slots: []slot{s}, dks: map[string]*secmem.Buf{}}, nil
}

func openV2(path string, raw []byte, cred []byte, recovery bool) (*Vault, *Content, error) {
	var f fileV2
	if err := json.Unmarshal(raw, &f); err != nil || f.V != FormatKeySlots {
		return nil, nil, errors.New("vault: unknown format")
	}
	master, err := unwrapMaster(f.Slots, cred, recovery)
	if err != nil {
		return nil, nil, err
	}
	v := &Vault{Path: path, key: master, ver: 2, slots: f.Slots, dks: map[string]*secmem.Buf{}, damaged: map[string]json.RawMessage{}}
	fail := func(err error) (*Vault, *Content, error) { v.Lock(); return nil, nil, err }

	cp, err := openSealed(master.Bytes(), coreAAD(f.Slots), f.Core)
	if err != nil {
		return fail(errCorruptCore)
	}
	var cm coreMeta
	core, err := decodePlainMeta(cp.Bytes(), &cm)
	cp.Wipe()
	if err != nil {
		return fail(errCorruptCore)
	}
	v.gen = cm.Gen
	c := &Content{Meta: metaNoSecrets(cm.Meta), Values: map[string]*secmem.Buf{}, CAKey: core.CAKey, SealKey: core.SealKey}
	for _, name := range cm.Sections {
		sec, ok := f.Spaces[sectionID(master.Bytes(), name)]
		if !ok {
			c.Damaged = append(c.Damaged, name)
			v.damaged[name] = nil
			continue
		}
		part, dk, err := openSection(master.Bytes(), name, cm.Gen, sec)
		if err != nil {
			c.Damaged = append(c.Damaged, name)
			v.damaged[name] = sec
			continue
		}
		v.dks[name] = dk
		c.Meta.Secrets = append(c.Meta.Secrets, part.Meta.Secrets...)
		for n, val := range part.Values {
			c.Values[n] = val
		}
	}
	// keep the original order of the list
	pos := func(n string) int {
		for i, o := range cm.Order {
			if o == n {
				return i
			}
		}
		return len(cm.Order)
	}
	sort.SliceStable(c.Meta.Secrets, func(i, j int) bool { return pos(c.Meta.Secrets[i].Name) < pos(c.Meta.Secrets[j].Name) })
	return v, c, nil
}

// openSection decrypts one space section. Any failure means "damaged": the caller isolates the space.
func openSection(master []byte, name string, gen uint64, raw json.RawMessage) (*Content, *secmem.Buf, error) {
	var s spaceSection
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, nil, err
	}
	dk, err := openSealed(master, "consigne-v2|dk|"+name, s.WK)
	if err != nil {
		return nil, nil, err
	}
	pt, err := openSealed(dk.Bytes(), spaceAAD(name, gen), sealed{s.Nonce, s.CT})
	if err != nil {
		dk.Wipe()
		return nil, nil, err
	}
	c, err := decodePlain(pt.Bytes())
	pt.Wipe()
	if err != nil {
		dk.Wipe()
		return nil, nil, err
	}
	return c, dk, nil
}

// metaNoSecrets: everything of Meta that lives in the core (CA certificate, fake-token key, per-space settings and
// any later non-secret field); the secrets' metadata live in their space section.
func metaNoSecrets(m Meta) Meta {
	m.Secrets = nil
	return m
}

func spaceAAD(name string, gen uint64) string {
	return "consigne-v2|space|" + name + "|" + strconv.FormatUint(gen, 10)
}

func (v *Vault) encodeV2(c *Content) ([]byte, error) {
	master := v.key.Bytes()
	gen := v.gen + 1
	v.gen = gen // Save puts it back if the write fails
	groups := map[string]*Content{}
	grp := func(sp string) *Content {
		g := groups[sp]
		if g == nil {
			g = &Content{Values: map[string]*secmem.Buf{}}
			groups[sp] = g
		}
		return g
	}
	var order []string
	for _, s := range c.Meta.Secrets {
		g := grp(model.SpaceOf(s.Name))
		g.Meta.Secrets = append(g.Meta.Secrets, s)
		order = append(order, s.Name)
	}
	for n, val := range c.Values {
		grp(model.SpaceOf(n)).Values[n] = val
	}
	for sp := range groups {
		if _, bad := v.damaged[sp]; bad {
			return nil, fmt.Errorf("vault: space %q is damaged (restore it from a backup before writing to it)", sp)
		}
	}
	f := fileV2{V: FormatKeySlots, Slots: v.slots, Spaces: map[string]json.RawMessage{}}
	var names []string
	for sp, g := range groups {
		dk := v.dks[sp]
		if dk == nil {
			k := make([]byte, 32)
			rand.Read(k)
			dk = secmem.FromBytes(k)
			secmem.Zero(k)
			v.dks[sp] = dk
		}
		plain, err := encodePlain(g)
		if err != nil {
			return nil, err
		}
		body, err := sealWith(dk.Bytes(), spaceAAD(sp, gen), plain.Bytes())
		plain.Wipe()
		if err != nil {
			return nil, err
		}
		wk, err := sealWith(master, "consigne-v2|dk|"+sp, dk.Bytes())
		if err != nil {
			return nil, err
		}
		raw, _ := json.Marshal(spaceSection{WK: wk, Nonce: body.Nonce, CT: body.CT})
		f.Spaces[sectionID(master, sp)] = raw
		names = append(names, sp)
	}
	for sp := range v.dks { // a space that became empty loses its key
		if _, ok := groups[sp]; !ok {
			v.dks[sp].Wipe()
			delete(v.dks, sp)
		}
	}
	for sp, raw := range v.damaged { // kept as found, and still listed in the manifest
		if raw != nil {
			f.Spaces[sectionID(master, sp)] = raw
		}
		names = append(names, sp)
	}
	sort.Strings(names)
	cc := &Content{CAKey: c.CAKey, SealKey: c.SealKey, Values: map[string]*secmem.Buf{}}
	cp, err := encodePlainMeta(coreMeta{Meta: metaNoSecrets(c.Meta), Sections: names, Order: order, Gen: gen}, cc)
	if err != nil {
		return nil, err
	}
	f.Core, err = sealWith(master, coreAAD(v.slots), cp.Bytes())
	cp.Wipe()
	if err != nil {
		return nil, err
	}
	return json.Marshal(f)
}

// slotsOf reads the key slots of a v2 vault file (backups carry a copy of them).
func slotsOf(raw []byte) ([]slot, error) {
	var f fileV2
	if err := json.Unmarshal(raw, &f); err != nil || f.V != FormatKeySlots {
		return nil, errors.New("vault: not a v2 file")
	}
	return f.Slots, nil
}

// FileVersion reports the header version of a vault file without any key: 1 or FormatSpaces (single-blob layout),
// or FormatKeySlots (key slots). Any other version is refused.
func FileVersion(path string) (int, error) {
	raw, err := readFile(path)
	if err != nil {
		return 0, err
	}
	var h struct {
		V int `json:"v"`
	}
	if json.Unmarshal(raw, &h) != nil || (h.V != 1 && h.V != FormatSpaces && h.V != FormatKeySlots) {
		return 0, errors.New("vault: unknown format")
	}
	return h.V, nil
}
