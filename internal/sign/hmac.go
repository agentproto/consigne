// Package sign : re-signature cryptographique (AWS SigV4, OVH « $1$ »). Les clés réelles ne vivent que dans des tampons secmem
// (hors tas) : HMAC-SHA256 et SHA-1 sont écrits ici pour que ni la clé, ni ses blocs de bourrage, ni le message contenant le
// secret ne soient copiés dans le tas Go par les bibliothèques standard (qui conservent le dernier bloc partiel dans le tas).
package sign

import (
	"crypto/sha256"
	"github.com/agentproto/consigne/internal/secmem"
)

// hmacSHA256 calcule HMAC-SHA256(key, data...) ; le résultat (32 o) est un tampon secmem à effacer par l'appelant.
// SHA-256 est celui de sha256sec.go (état, bloc et échéancier dans secmem) : aucun état dérivé de la clé ne reste dans le tas.
func hmacSHA256(key []byte, data ...[]byte) *secmem.Buf {
	const bs = 64
	pads := secmem.New(2 * bs)
	defer pads.Wipe()
	ip, op := pads.Bytes()[:bs], pads.Bytes()[bs:]
	for i := range ip {
		ip[i], op[i] = 0x36, 0x5c
	}
	k := key
	if len(key) > bs { // clé plus longue qu'un bloc : on la condense (cas hors AWS)
		sum := sha256.Sum256(key)
		k = sum[:]
		defer secmem.Zero(sum[:])
	}
	for i, b := range k {
		ip[i] ^= b
		op[i] ^= b
	}
	inner := newSecSHA256()
	inner.Write(ip)
	for _, d := range data {
		inner.Write(d)
	}
	mid := secmem.New(32)
	defer mid.Wipe()
	inner.Sum(mid.Bytes())
	outer := newSecSHA256()
	outer.Write(op)
	outer.Write(mid.Bytes())
	out := secmem.New(32)
	outer.Sum(out.Bytes())
	return out
}
