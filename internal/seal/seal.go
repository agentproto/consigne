// Package seal : boîte scellée compatible avec @agentproto/secrets (seal/core.ts, format v1).
// X25519 (éphémère -> destinataire) + HKDF-SHA256 + AES-256-GCM, bibliothèque standard seule.
//
//	clé  = HKDF-SHA256(secret = X25519(eph, rpk), salt = epkDER || rpkDER, info = "agentproto/secrets/seal v1", 32 octets)
//	pli  = base64( JSON{v:1, alg:"x25519-hkdf-sha256-aes256gcm", epk, iv, ct, tag} )  (clés DER SPKI/PKCS#8 en base64)
package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/agentproto/consigne/internal/secmem"
)

const (
	Alg     = "x25519-hkdf-sha256-aes256gcm"
	Version = 1
	info    = "agentproto/secrets/seal v1"
	ivLen   = 12
	tagLen  = 16
)

var ErrSeal = errors.New("seal : enveloppe invalide, mauvaise clé ou contenu altéré")

type KeyPair struct {
	Public  string `json:"publicKey"`  // base64 DER SPKI
	Private string `json:"privateKey"` // base64 DER PKCS#8
}

type envelope struct {
	V   int    `json:"v"`
	Alg string `json:"alg"`
	Epk string `json:"epk"`
	IV  string `json:"iv"`
	CT  string `json:"ct"`
	Tag string `json:"tag"`
}

func GenerateKeyPair() (KeyPair, error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return KeyPair{}, err
	}
	pub, _ := x509.MarshalPKIXPublicKey(k.PublicKey())
	priv, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return KeyPair{}, err
	}
	return KeyPair{Public: base64.StdEncoding.EncodeToString(pub), Private: base64.StdEncoding.EncodeToString(priv)}, nil
}

// PrivateFromDER lit une clé privée X25519 PKCS#8 (DER brut).
func PrivateFromDER(der []byte) (*ecdh.PrivateKey, error) {
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, ErrSeal
	}
	x, ok := k.(*ecdh.PrivateKey)
	if !ok || x.Curve() != ecdh.X25519() {
		return nil, ErrSeal
	}
	return x, nil
}

func publicFromDER(der []byte) (*ecdh.PublicKey, error) {
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, ErrSeal
	}
	x, ok := k.(*ecdh.PublicKey)
	if !ok || x.Curve() != ecdh.X25519() {
		return nil, ErrSeal
	}
	return x, nil
}

// PublicDER : SPKI DER de la clé publique d'une clé privée.
func PublicDER(priv *ecdh.PrivateKey) []byte {
	d, _ := x509.MarshalPKIXPublicKey(priv.PublicKey())
	return d
}

// KeyID : 16 premiers hex de sha256(DER de la clé publique).
func KeyID(pubDER []byte) string { s := sha256.Sum256(pubDER); return hex.EncodeToString(s[:])[:16] }

func derive(shared, epkDER, rpkDER []byte) (*secmem.Buf, error) {
	salt := append(append([]byte{}, epkDER...), rpkDER...)
	k, err := hkdf.Key(sha256.New, shared, salt, info, 32)
	if err != nil {
		return nil, err
	}
	b := secmem.FromBytes(k)
	secmem.Zero(k)
	return b, nil
}

// Seal scelle plaintext pour la clé publique (base64 SPKI) du destinataire.
func Seal(plaintext []byte, recipientPub string) (string, error) {
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	iv := make([]byte, ivLen)
	rand.Read(iv)
	return sealWith(plaintext, recipientPub, eph, iv)
}

func sealWith(plaintext []byte, recipientPub string, eph *ecdh.PrivateKey, iv []byte) (string, error) {
	rpkDER, err := base64.StdEncoding.DecodeString(recipientPub)
	if err != nil {
		return "", ErrSeal
	}
	rpk, err := publicFromDER(rpkDER)
	if err != nil {
		return "", errors.New("seal : clé publique du destinataire invalide")
	}
	shared, err := eph.ECDH(rpk)
	if err != nil {
		return "", err
	}
	epkDER := PublicDER(eph)
	key, err := derive(shared, epkDER, rpkDER)
	secmem.Zero(shared)
	if err != nil {
		return "", err
	}
	defer key.Wipe()
	g, err := gcm(key.Bytes())
	if err != nil {
		return "", err
	}
	out := g.Seal(nil, iv, plaintext, nil)
	env := envelope{V: Version, Alg: Alg,
		Epk: base64.StdEncoding.EncodeToString(epkDER), IV: base64.StdEncoding.EncodeToString(iv),
		CT: base64.StdEncoding.EncodeToString(out[:len(out)-tagLen]), Tag: base64.StdEncoding.EncodeToString(out[len(out)-tagLen:])}
	j, _ := json.Marshal(env)
	return base64.StdEncoding.EncodeToString(j), nil
}

func gcm(k []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// Unseal ouvre une enveloppe avec la clé privée ; le texte clair est rendu dans un tampon secmem (à effacer).
func Unseal(sealed string, priv *ecdh.PrivateKey) (*secmem.Buf, error) {
	raw, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil {
		return nil, ErrSeal
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil || env.V != Version || env.Alg != Alg {
		return nil, ErrSeal
	}
	epkDER, e1 := base64.StdEncoding.DecodeString(env.Epk)
	iv, e2 := base64.StdEncoding.DecodeString(env.IV)
	ct, e3 := base64.StdEncoding.DecodeString(env.CT)
	tag, e4 := base64.StdEncoding.DecodeString(env.Tag)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || len(iv) != ivLen || len(tag) != tagLen {
		return nil, ErrSeal
	}
	epk, err := publicFromDER(epkDER)
	if err != nil {
		return nil, err
	}
	shared, err := priv.ECDH(epk)
	if err != nil {
		return nil, ErrSeal
	}
	key, err := derive(shared, epkDER, PublicDER(priv)) // salt : epk de l'enveloppe telle que reçue
	secmem.Zero(shared)
	if err != nil {
		return nil, err
	}
	defer key.Wipe()
	g, err := gcm(key.Bytes())
	if err != nil {
		return nil, err
	}
	buf := secmem.New(len(ct) + tagLen)
	pt, err := g.Open(buf.Bytes()[:0], iv, append(ct, tag...), nil)
	if err != nil {
		buf.Wipe()
		return nil, ErrSeal
	}
	out := secmem.FromBytes(pt)
	buf.Wipe()
	return out, nil
}
