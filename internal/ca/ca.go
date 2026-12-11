// Package ca : autorité de certification locale pour l'interception TLS.
// Extensions exigées par Python >= 3.13 (X.509 strict) : SKI/AKI, basicConstraints critique, keyUsage keyCertSign, SAN.
package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"sync"
	"time"
)

type CA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	CertPEM []byte
	mu      sync.Mutex
	cache   map[string]*tls.Certificate
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	return n.Add(n, big.NewInt(1))
}

func ski(pub *ecdsa.PublicKey) []byte {
	b := elliptic.Marshal(pub.Curve, pub.X, pub.Y)
	s := sha1.Sum(b)
	return s[:]
}

// New crée une AC (clé EC P-256, 1 an).
func New() (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: "Secret Broker Local CA", Organization: []string{"consigne (local, ne pas approuver ailleurs)"}},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(1, 0, 0),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: ski(&key.PublicKey),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return fromDER(der, key)
}

func fromDER(der []byte, key *ecdsa.PrivateKey) (*CA, error) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{cert: c, key: key, CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), cache: map[string]*tls.Certificate{}}, nil
}

// Marshal exporte la clé privée (PKCS#8 DER) pour le coffre.
func (c *CA) MarshalKey() ([]byte, error) { return x509.MarshalPKCS8PrivateKey(c.key) }

// Load reconstruit l'AC depuis le PEM du certificat et la clé PKCS#8.
func Load(certPEM, keyDER []byte) (*CA, error) {
	blk, _ := pem.Decode(certPEM)
	if blk == nil {
		return nil, errors.New("certificat AC illisible")
	}
	k, err := x509.ParsePKCS8PrivateKey(keyDER)
	if err != nil {
		return nil, err
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("clé AC non EC")
	}
	return fromDER(blk.Bytes, ek)
}

// Leaf émet (et met en cache) un certificat serveur pour host (nom DNS ou IP).
func (c *CA) Leaf(host string) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if l, ok := c.cache[host]; ok && time.Now().Before(l.Leaf.NotAfter.Add(-time.Hour)) {
		return l, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: host},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, SubjectKeyId: ski(&key.PublicKey), AuthorityKeyId: c.cert.SubjectKeyId,
	}
	if ip := net.ParseIP(host); ip != nil {
		tpl.IPAddresses = []net.IP{ip}
	} else {
		tpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return nil, err
	}
	leaf, _ := x509.ParseCertificate(der)
	out := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	c.cache[host] = out
	return out, nil
}

// Wipe efface au mieux la clé privée.
func (c *CA) Wipe() {
	if c == nil || c.key == nil {
		return
	}
	for i := range c.key.D.Bits() {
		c.key.D.Bits()[i] = 0
	}
	c.key, c.cache = nil, map[string]*tls.Certificate{}
}
