// Package sign: cryptographic re-signing (AWS SigV4, OVH "$1$"). Real keys only live in secmem buffers
// (off-heap): HMAC-SHA256 and SHA-1 are written here so that neither the key, nor its padding blocks, nor the message containing the
// secret are copied into the Go heap by the standard libraries (which keep the last partial block in the heap).
package sign

import (
	"crypto/sha256"
	"github.com/agentproto/consigne/internal/secmem"
)

// hmacSHA256 computes HMAC-SHA256(key, data...); the result (32 B) is a secmem buffer to be wiped by the caller.
// SHA-256 is that of sha256sec.go (state, block and schedule in secmem): no key-derived state stays in the heap.
func hmacSHA256(key []byte, data ...[]byte) *secmem.Buf {
	const bs = 64
	pads := secmem.New(2 * bs)
	defer pads.Wipe()
	ip, op := pads.Bytes()[:bs], pads.Bytes()[bs:]
	for i := range ip {
		ip[i], op[i] = 0x36, 0x5c
	}
	k := key
	if len(key) > bs { // key longer than a block: condense it (non-AWS case)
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
