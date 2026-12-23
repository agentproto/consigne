// Package vault: encrypted vault on disk (AES-256-GCM). Two formats:
//   - v1: one blob, key derived from the passphrase by PBKDF2-HMAC-SHA256 (still readable and writable as is);
//   - v2: a random master key wrapped by key slots (passphrase, recovery key), one data key per space wrapped by the
//     master key, one encrypted section per space (see docs/vault-format.md).
//
// The plaintext (metadata + values) only lives in secmem buffers, wiped after use.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"github.com/agentproto/consigne/internal/model"
	"github.com/agentproto/consigne/internal/secmem"
	"os"
)

const (
	Iterations = 600_000
	magic      = "SBV1"
	// FormatSpaces: file version written when the metadata holds per-space settings (policies, allowed hosts).
	// Binaries that predate them accept only version 1 and refuse to open the file, so they can neither ignore
	// the policies nor save over them. A vault without settings stays at version 1.
	FormatSpaces = 2
	// FormatKeySlots: header version of the key-slot layout (master key, key slots, one section per space; the
	// "format v2" of docs/vault-format.md). Versions 1 and FormatSpaces are the older single-blob layout.
	FormatKeySlots = 3
)

var ErrBadPassphrase = errors.New("vault: wrong passphrase or altered file")

type header struct {
	V     int    `json:"v"`
	KDF   string `json:"kdf"`
	Iter  int    `json:"iter"`
	Salt  string `json:"salt"`
	Nonce string `json:"nonce"`
	CT    string `json:"ct"`
}

// Meta: non-secret part of the content.
type Meta struct {
	Secrets   []model.SecretMeta `json:"secrets"`
	CACertPEM string             `json:"ca_cert_pem,omitempty"`
	// Spaces: optional per-space settings (policy, allowed hosts), keyed by "project/env" or "legacy". Absent = open.
	Spaces  map[string]model.SpaceSettings `json:"spaces,omitempty"`
	FakeKey string                         `json:"fake_key,omitempty"` // HMAC key for deriving fake tokens (not secret for the agent: it does not reveal the real values)
}

// Content: decrypted content. Values are in secmem buffers.
type Content struct {
	// Damaged lists the spaces of a v2 vault whose section failed authentication (tampered, truncated or missing).
	// The other spaces are opened normally; a damaged section is kept byte for byte on write.
	Damaged []string
	Meta    Meta
	Values  map[string]*secmem.Buf // name -> value
	CAKey   *secmem.Buf            // CA private key (PKCS#8)
	SealKey *secmem.Buf            // X25519 sealing private key (PKCS#8): receives sealed secrets
}

func (c *Content) Wipe() {
	for _, v := range c.Values {
		v.Wipe()
	}
	c.CAKey.Wipe()
	c.SealKey.Wipe()
	c.Values, c.CAKey, c.SealKey = nil, nil, nil
}

// Vault: file + master key (in protected memory while unlocked).
type Vault struct {
	Path string
	key  *secmem.Buf // v1: key derived from the passphrase; v2: master key
	salt []byte      // v1 only
	iter int         // v1 only
	// OnSave, if set, is called after every successful write of the vault file (must not block).
	OnSave func()

	ver     int                        // 1 or 2
	gen     uint64                     // v2: write generation
	slots   []slot                     // v2
	dks     map[string]*secmem.Buf     // v2: data key per healthy space
	damaged map[string]json.RawMessage // v2: sections kept as found (nil value: section missing)
}

// Version returns the on-disk format of this vault (1 or 2).
func (v *Vault) Version() int { return v.ver }

func (v *Vault) Unlocked() bool { return v.key != nil }

// Lock wipes the master key.
func (v *Vault) Lock() {
	v.key.Wipe()
	v.key = nil
	for _, k := range v.dks {
		k.Wipe()
	}
	v.dks = nil
}

func derive(pass []byte, salt []byte, iter int) (*secmem.Buf, error) {
	k, err := pbkdf2.Key(sha256.New, string(pass), salt, iter, 32) // the passphrase is copied into a string by the standard API
	if err != nil {
		return nil, err
	}
	b := secmem.FromBytes(k)
	secmem.Zero(k)
	return b, nil
}

// Create initializes a new empty vault (format v2).
func Create(path string, pass []byte, meta Meta) (*Vault, error) {
	if _, err := os.Stat(path); err == nil {
		return nil, errors.New("the vault already exists: " + path)
	}
	v, err := newV2(path, pass)
	if err != nil {
		return nil, err
	}
	if err := v.Save(&Content{Meta: meta, Values: map[string]*secmem.Buf{}}); err != nil {
		v.Lock()
		return nil, err
	}
	return v, nil
}

// createV1 initializes a new empty v1 vault (reference format, kept for tests of the migration).
func createV1(path string, pass []byte, meta Meta) (*Vault, error) {
	if _, err := os.Stat(path); err == nil {
		return nil, errors.New("the vault already exists: " + path)
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	key, err := derive(pass, salt, Iterations)
	if err != nil {
		return nil, err
	}
	v := &Vault{Path: path, key: key, salt: salt, iter: Iterations, ver: 1}
	c := &Content{Meta: meta, Values: map[string]*secmem.Buf{}}
	if err := v.Save(c); err != nil {
		v.Lock()
		return nil, err
	}
	return v, nil
}

// Open decrypts the vault (v1 or v2) with the passphrase.
func Open(path string, pass []byte) (*Vault, *Content, error) {
	return open(path, pass, false)
}

// OpenRecovery decrypts a v2 vault with its recovery key alone (the text printed by recovery-key create).
func OpenRecovery(path string, recoveryKey []byte) (*Vault, *Content, error) {
	return open(path, recoveryKey, true)
}

func open(path string, cred []byte, recovery bool) (*Vault, *Content, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var h header
	if err := json.Unmarshal(raw, &h); err != nil {
		return nil, nil, errors.New("vault: unknown format")
	}
	if h.V == FormatKeySlots {
		return openV2(path, raw, cred, recovery)
	}
	if (h.V != 1 && h.V != FormatSpaces) || h.Iter < 1 || h.Iter > maxIter {
		return nil, nil, errors.New("vault: unknown format")
	}
	if recovery {
		return nil, nil, errors.New("vault: format v1 has no recovery key (consigne migrate-v2)")
	}
	pass := cred
	salt, _ := base64.StdEncoding.DecodeString(h.Salt)
	nonce, _ := base64.StdEncoding.DecodeString(h.Nonce)
	ct, _ := base64.StdEncoding.DecodeString(h.CT)
	key, err := derive(pass, salt, h.Iter)
	if err != nil {
		return nil, nil, err
	}
	g, err := newGCM(key.Bytes())
	if err != nil {
		key.Wipe()
		return nil, nil, err
	}
	plain := secmem.New(len(ct))
	pt, err := g.Open(plain.Bytes()[:0], nonce, ct, aad(h))
	if err != nil {
		plain.Wipe()
		key.Wipe()
		return nil, nil, ErrBadPassphrase
	}
	c, err := decodePlain(pt)
	secmem.Zero(pt)
	plain.Wipe()
	if err != nil {
		key.Wipe()
		return nil, nil, err
	}
	return &Vault{Path: path, key: key, salt: salt, iter: h.Iter, ver: 1}, c, nil
}

func newGCM(k []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}
func aad(h header) []byte { return []byte(magic + "|" + h.KDF + "|" + h.Salt) }

// Plaintext: [4 B meta length][JSON meta][4 B blob count]{[2 B name length][name][4 B length][bytes]}
func encodePlain(c *Content) (*secmem.Buf, error) { return encodePlainMeta(c.Meta, c) }

// encodePlainMeta: like encodePlain, with an explicit metadata value (v2 sections carry their own).
func encodePlainMeta(metaVal any, c *Content) (*secmem.Buf, error) {
	meta, err := json.Marshal(metaVal)
	if err != nil {
		return nil, err
	}
	type blob struct {
		name string
		b    []byte
	}
	var blobs []blob
	for n, v := range c.Values {
		blobs = append(blobs, blob{"s:" + n, v.Bytes()})
	}
	if c.CAKey != nil {
		blobs = append(blobs, blob{"ca-key", c.CAKey.Bytes()})
	}
	if c.SealKey != nil {
		blobs = append(blobs, blob{"seal-key", c.SealKey.Bytes()})
	}
	size := 4 + len(meta) + 4
	for _, b := range blobs {
		size += 2 + len(b.name) + 4 + len(b.b)
	}
	buf := secmem.New(size)
	p := buf.Bytes()
	binary.BigEndian.PutUint32(p, uint32(len(meta)))
	n := 4 + copy(p[4:], meta)
	binary.BigEndian.PutUint32(p[n:], uint32(len(blobs)))
	n += 4
	for _, b := range blobs {
		binary.BigEndian.PutUint16(p[n:], uint16(len(b.name)))
		n += 2 + copy(p[n+2:], b.name)
		binary.BigEndian.PutUint32(p[n:], uint32(len(b.b)))
		n += 4 + copy(p[n+4:], b.b)
	}
	return buf, nil
}

func decodePlain(p []byte) (*Content, error) {
	c, err := decodePlainMeta(p, nil)
	return c, err
}

// decodePlainMeta: metaOut receives the metadata (default: Content.Meta).
func decodePlainMeta(p []byte, metaOut any) (*Content, error) {
	bad := errors.New("vault: corrupted content")
	if len(p) < 8 {
		return nil, bad
	}
	ml := int(binary.BigEndian.Uint32(p))
	if 4+ml+4 > len(p) {
		return nil, bad
	}
	c := &Content{Values: map[string]*secmem.Buf{}}
	if metaOut == nil {
		metaOut = &c.Meta
	}
	if err := json.Unmarshal(p[4:4+ml], metaOut); err != nil {
		return nil, bad
	}
	n := 4 + ml
	cnt := int(binary.BigEndian.Uint32(p[n:]))
	n += 4
	for i := 0; i < cnt; i++ {
		if n+2 > len(p) {
			return nil, bad
		}
		nl := int(binary.BigEndian.Uint16(p[n:]))
		n += 2
		if n+nl+4 > len(p) {
			return nil, bad
		}
		name := string(p[n : n+nl])
		n += nl
		bl := int(binary.BigEndian.Uint32(p[n:]))
		n += 4
		if n+bl > len(p) {
			return nil, bad
		}
		b := secmem.FromBytes(p[n : n+bl])
		n += bl
		if name == "ca-key" {
			c.CAKey = b
		} else if name == "seal-key" {
			c.SealKey = b
		} else {
			c.Values[name[2:]] = b
		}
	}
	return c, nil
}

// Save re-encrypts the whole content (fresh nonce on every write) and replaces the file atomically (0600, fsync).
func (v *Vault) Save(c *Content) error {
	if v.key == nil {
		return errors.New("vault locked")
	}
	var out []byte
	var err error
	prevGen := v.gen
	if v.ver == 2 {
		out, err = v.encodeV2(c)
	} else {
		out, err = v.encodeV1(c)
	}
	if err != nil {
		v.gen = prevGen
		return err
	}
	if err := writeFileAtomic(v.Path, out); err != nil {
		v.gen = prevGen
		return err
	}
	if v.OnSave != nil {
		v.OnSave()
	}
	return nil
}

func (v *Vault) encodeV1(c *Content) ([]byte, error) {
	plain, err := encodePlain(c)
	if err != nil {
		return nil, err
	}
	defer plain.Wipe()
	g, err := newGCM(v.key.Bytes())
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, g.NonceSize())
	rand.Read(nonce)
	ver := 1
	if len(c.Meta.Spaces) > 0 {
		ver = FormatSpaces
	}
	h := header{V: ver, KDF: "pbkdf2-hmac-sha256", Iter: v.iter, Salt: base64.StdEncoding.EncodeToString(v.salt), Nonce: base64.StdEncoding.EncodeToString(nonce)}
	ct := g.Seal(nil, nonce, plain.Bytes(), aad(h))
	h.CT = base64.StdEncoding.EncodeToString(ct)
	return json.Marshal(h)
}
