package sign

import (
	"encoding/binary"
	"encoding/hex"
	"github.com/agentproto/consigne/internal/secmem"
	"math/bits"
)

// sha1Hex calcule SHA-1 de la concaténation des morceaux. Le message (qui contient les secrets OVH), son bourrage et
// l'échéancier W vivent dans des tampons secmem, effacés à la fin ; seul le condensé (public) sort. SHA-1 est imposé
// par le protocole OVH (« $1$ ») ; ce n'est pas un choix de ce projet.
func sha1Hex(parts ...[]byte) string {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	total := ((n+8)/64 + 1) * 64
	msg := secmem.New(total)
	defer msg.Wipe()
	m := msg.Bytes()
	off := 0
	for _, p := range parts {
		off += copy(m[off:], p)
	}
	m[n] = 0x80
	binary.BigEndian.PutUint64(m[total-8:], uint64(n)*8)
	wb := secmem.New(80 * 4)
	defer wb.Wipe()
	w := wb.Bytes()
	h0, h1, h2, h3, h4 := uint32(0x67452301), uint32(0xEFCDAB89), uint32(0x98BADCFE), uint32(0x10325476), uint32(0xC3D2E1F0)
	rd := func(i int) uint32 { return binary.BigEndian.Uint32(w[i*4:]) }
	for blk := 0; blk < total; blk += 64 {
		copy(w[:64], m[blk:blk+64])
		for t := 16; t < 80; t++ {
			binary.BigEndian.PutUint32(w[t*4:], bits.RotateLeft32(rd(t-3)^rd(t-8)^rd(t-14)^rd(t-16), 1))
		}
		a, b, c, d, e := h0, h1, h2, h3, h4
		for t := 0; t < 80; t++ {
			var f, k uint32
			switch {
			case t < 20:
				f, k = (b&c)|(^b&d), 0x5A827999
			case t < 40:
				f, k = b^c^d, 0x6ED9EBA1
			case t < 60:
				f, k = (b&c)|(b&d)|(c&d), 0x8F1BBCDC
			default:
				f, k = b^c^d, 0xCA62C1D6
			}
			tmp := bits.RotateLeft32(a, 5) + f + e + k + rd(t)
			e, d, c, b, a = d, c, bits.RotateLeft32(b, 30), a, tmp
		}
		h0, h1, h2, h3, h4 = h0+a, h1+b, h2+c, h3+d, h4+e
	}
	var out [20]byte
	for i, h := range []uint32{h0, h1, h2, h3, h4} {
		binary.BigEndian.PutUint32(out[i*4:], h)
	}
	return hex.EncodeToString(out[:])
}
