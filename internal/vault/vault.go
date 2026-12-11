// Package vault : coffre chiffré sur disque (AES-256-GCM, clé dérivée par PBKDF2-HMAC-SHA256 de la phrase de passe).
// Le texte clair (métadonnées + valeurs) ne vit que dans des tampons secmem, effacés après usage.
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
	"path/filepath"
)

const (
	Iterations = 600_000
	magic      = "SBV1"
)

var ErrBadPassphrase = errors.New("coffre : phrase de passe incorrecte ou fichier altéré")

type header struct {
	V     int    `json:"v"`
	KDF   string `json:"kdf"`
	Iter  int    `json:"iter"`
	Salt  string `json:"salt"`
	Nonce string `json:"nonce"`
	CT    string `json:"ct"`
}

// Meta : partie non secrète du contenu.
type Meta struct {
	Secrets   []model.SecretMeta `json:"secrets"`
	CACertPEM string             `json:"ca_cert_pem,omitempty"`
	FakeKey   string             `json:"fake_key,omitempty"` // clé HMAC de dérivation des faux jetons (non secrète pour l'agent : elle ne révèle pas les vraies valeurs)
}

// Content : contenu déchiffré. Les valeurs sont dans des tampons secmem.
type Content struct {
	Meta    Meta
	Values  map[string]*secmem.Buf // nom -> valeur
	CAKey   *secmem.Buf            // clé privée de l'AC (PKCS#8)
	SealKey *secmem.Buf            // clé privée X25519 de scellement (PKCS#8) : reçoit les secrets scellés
}

func (c *Content) Wipe() {
	for _, v := range c.Values {
		v.Wipe()
	}
	c.CAKey.Wipe()
	c.SealKey.Wipe()
	c.Values, c.CAKey, c.SealKey = nil, nil, nil
}

// Vault : fichier + clé maîtresse (en mémoire protégée tant que déverrouillé).
type Vault struct {
	Path string
	key  *secmem.Buf
	salt []byte
	iter int
}

func (v *Vault) Unlocked() bool { return v.key != nil }

// Lock efface la clé maîtresse.
func (v *Vault) Lock() { v.key.Wipe(); v.key = nil }

func derive(pass []byte, salt []byte, iter int) (*secmem.Buf, error) {
	k, err := pbkdf2.Key(sha256.New, string(pass), salt, iter, 32) // la phrase est copiée en chaîne par l'API standard
	if err != nil {
		return nil, err
	}
	b := secmem.FromBytes(k)
	secmem.Zero(k)
	return b, nil
}

// Create initialise un nouveau coffre vide.
func Create(path string, pass []byte, meta Meta) (*Vault, error) {
	if _, err := os.Stat(path); err == nil {
		return nil, errors.New("le coffre existe déjà : " + path)
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	key, err := derive(pass, salt, Iterations)
	if err != nil {
		return nil, err
	}
	v := &Vault{Path: path, key: key, salt: salt, iter: Iterations}
	c := &Content{Meta: meta, Values: map[string]*secmem.Buf{}}
	if err := v.Save(c); err != nil {
		v.Lock()
		return nil, err
	}
	return v, nil
}

// Open déchiffre le coffre avec la phrase de passe.
func Open(path string, pass []byte) (*Vault, *Content, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var h header
	if err := json.Unmarshal(raw, &h); err != nil || h.V != 1 {
		return nil, nil, errors.New("coffre : format inconnu")
	}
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
	return &Vault{Path: path, key: key, salt: salt, iter: h.Iter}, c, nil
}

func newGCM(k []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}
func aad(h header) []byte { return []byte(magic + "|" + h.KDF + "|" + h.Salt) }

// Plaintext : [4 o longueur méta][méta JSON][4 o nb blobs]{[2 o long nom][nom][4 o long][octets]}
func encodePlain(c *Content) (*secmem.Buf, error) {
	meta, err := json.Marshal(c.Meta)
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
	bad := errors.New("coffre : contenu corrompu")
	if len(p) < 8 {
		return nil, bad
	}
	ml := int(binary.BigEndian.Uint32(p))
	if 4+ml+4 > len(p) {
		return nil, bad
	}
	c := &Content{Values: map[string]*secmem.Buf{}}
	if err := json.Unmarshal(p[4:4+ml], &c.Meta); err != nil {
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

// Save rechiffre tout le contenu (nonce neuf à chaque écriture) et remplace le fichier de façon atomique (0600).
func (v *Vault) Save(c *Content) error {
	if v.key == nil {
		return errors.New("coffre verrouillé")
	}
	plain, err := encodePlain(c)
	if err != nil {
		return err
	}
	defer plain.Wipe()
	g, err := newGCM(v.key.Bytes())
	if err != nil {
		return err
	}
	nonce := make([]byte, g.NonceSize())
	rand.Read(nonce)
	h := header{V: 1, KDF: "pbkdf2-hmac-sha256", Iter: v.iter, Salt: base64.StdEncoding.EncodeToString(v.salt), Nonce: base64.StdEncoding.EncodeToString(nonce)}
	ct := g.Seal(nil, nonce, plain.Bytes(), aad(h))
	h.CT = base64.StdEncoding.EncodeToString(ct)
	out, _ := json.Marshal(h)
	tmp := v.Path + ".tmp"
	if err := os.MkdirAll(filepath.Dir(v.Path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, v.Path)
}
