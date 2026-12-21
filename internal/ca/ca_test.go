package ca

import (
	"crypto/x509"
	"net"
	"testing"
)

// Extensions required by Python >= 3.13 (strict X.509) and the rest of the specification.
func TestCAExtensions(t *testing.T) {
	a, err := New()
	if err != nil {
		t.Fatal(err)
	}
	c := a.cert
	if !c.IsCA || !c.BasicConstraintsValid || len(c.SubjectKeyId) == 0 || c.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Fatal("CA: basicConstraints/SKI/keyUsage missing")
	}
	crit := false
	for _, e := range c.Extensions {
		if e.Id.String() == "2.5.29.19" {
			crit = e.Critical
		}
	}
	if !crit {
		t.Fatal("basicConstraints non critique")
	}
	for _, host := range []string{"api.example.test", "127.0.0.1"} {
		l, err := a.Leaf(host)
		if err != nil {
			t.Fatal(err)
		}
		lf := l.Leaf
		if len(lf.AuthorityKeyId) == 0 || len(lf.SubjectKeyId) == 0 || lf.IsCA {
			t.Fatal("feuille : AKI/SKI/CA")
		}
		if ip := net.ParseIP(host); ip != nil && len(lf.IPAddresses) != 1 || ip == nil && len(lf.DNSNames) != 1 {
			t.Fatal("SAN missing for " + host)
		}
		pool := x509.NewCertPool()
		pool.AddCert(c)
		if _, err := lf.Verify(x509.VerifyOptions{Roots: pool, DNSName: host}); err != nil {
			t.Fatal(err)
		}
	}
	// vault round trip
	kd, _ := a.MarshalKey()
	b, err := Load(a.CertPEM, kd)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Leaf("x.test"); err != nil {
		t.Fatal(err)
	}
}
