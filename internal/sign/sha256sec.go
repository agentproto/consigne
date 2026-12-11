package sign

import (
	"encoding/binary"
	"github.com/agentproto/consigne/internal/secmem"
	"math"
	"math/bits"
)

// SHA-256 dont l'état, le bloc en cours et l'échéancier vivent dans des tampons secmem. La bibliothèque standard garde
// l'état interne (qui, après le bloc de clé d'un HMAC, permettrait de calculer des HMAC avec cette clé) dans le tas Go.
// Constantes : racines carrées/cubiques des premiers nombres premiers, calculées à l'init (le test les recoupe avec crypto/sha256).
var k256, iv256 = func() ([64]uint32, [8]uint32) {
	var primes []int
	for n := 2; len(primes) < 64; n++ {
		p := true
		for _, q := range primes {
			if n%q == 0 {
				p = false
				break
			}
		}
		if p {
			primes = append(primes, n)
		}
	}
	var k [64]uint32
	var iv [8]uint32
	for i, p := range primes {
		c := math.Cbrt(float64(p))
		k[i] = uint32((c - math.Floor(c)) * (1 << 32))
		if i < 8 {
			s := math.Sqrt(float64(p))
			iv[i] = uint32((s - math.Floor(s)) * (1 << 32))
		}
	}
	return k, iv
}()

type secSHA256 struct {
	st, blk, w *secmem.Buf
	n          int    // octets dans blk
	total      uint64 // octets absorbés
}

func newSecSHA256() *secSHA256 {
	d := &secSHA256{st: secmem.New(32), blk: secmem.New(64), w: secmem.New(256)}
	for i, v := range iv256 {
		binary.BigEndian.PutUint32(d.st.Bytes()[i*4:], v)
	}
	return d
}

func (d *secSHA256) Write(p []byte) {
	d.total += uint64(len(p))
	for len(p) > 0 {
		c := copy(d.blk.Bytes()[d.n:], p)
		d.n += c
		p = p[c:]
		if d.n == 64 {
			d.compress()
			d.n = 0
		}
	}
}

func (d *secSHA256) compress() {
	w, st := d.w.Bytes(), d.st.Bytes()
	rd := func(i int) uint32 { return binary.BigEndian.Uint32(w[i*4:]) }
	copy(w[:64], d.blk.Bytes())
	for t := 16; t < 64; t++ {
		s0 := bits.RotateLeft32(rd(t-15), -7) ^ bits.RotateLeft32(rd(t-15), -18) ^ (rd(t-15) >> 3)
		s1 := bits.RotateLeft32(rd(t-2), -17) ^ bits.RotateLeft32(rd(t-2), -19) ^ (rd(t-2) >> 10)
		binary.BigEndian.PutUint32(w[t*4:], rd(t-16)+s0+rd(t-7)+s1)
	}
	var v [8]uint32
	for i := range v {
		v[i] = binary.BigEndian.Uint32(st[i*4:])
	}
	a, b, c, dd, e, f, g, h := v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]
	for t := 0; t < 64; t++ {
		t1 := h + (bits.RotateLeft32(e, -6) ^ bits.RotateLeft32(e, -11) ^ bits.RotateLeft32(e, -25)) + ((e & f) ^ (^e & g)) + k256[t] + rd(t)
		t2 := (bits.RotateLeft32(a, -2) ^ bits.RotateLeft32(a, -13) ^ bits.RotateLeft32(a, -22)) + ((a & b) ^ (a & c) ^ (b & c))
		h, g, f, e, dd, c, b, a = g, f, e, dd+t1, c, b, a, t1+t2
	}
	for i, x := range []uint32{a, b, c, dd, e, f, g, h} {
		binary.BigEndian.PutUint32(st[i*4:], v[i]+x)
	}
}

// Sum écrit le condensé (32 o) dans out (tampon secmem) et efface l'état.
func (d *secSHA256) Sum(out []byte) {
	total := d.total
	pad := []byte{0x80}
	d.Write(pad)
	zero := []byte{0}
	for d.n != 56 {
		d.Write(zero)
	}
	var l [8]byte
	binary.BigEndian.PutUint64(l[:], total*8)
	d.Write(l[:])
	copy(out, d.st.Bytes())
	d.st.Wipe()
	d.blk.Wipe()
	d.w.Wipe()
}
