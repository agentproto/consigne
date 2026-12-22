// Package secmem allocates buffers outside the Go heap (anonymous mmap + best-effort mlock)
// for secret values: the garbage collector does not copy them and Wipe() erases them.
package secmem

import (
	"sync/atomic"
	"syscall"
)

var mlockFailures atomic.Int64

// MlockFailures indicates how many allocations could not be locked in RAM (RLIMIT_MEMLOCK limit).
func MlockFailures() int64 { return mlockFailures.Load() }

// Buf is a secret buffer. Bytes() stays valid until Wipe().
type Buf struct {
	m []byte // mapping complet
	b []byte // vue utile
}

// New allocates n zero bytes.
func New(n int) *Buf {
	size := n
	if size < 1 {
		size = 1
	}
	m, err := syscall.Mmap(-1, 0, size, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE)
	if err != nil { // fallback: Go heap (wipeable but copyable by the GC)
		m = make([]byte, size)
	} else if syscall.Mlock(m) != nil {
		mlockFailures.Add(1)
	}
	return &Buf{m: m, b: m[:n]}
}

// FromBytes copies src; the caller must wipe src itself (Zero).
func FromBytes(src []byte) *Buf {
	b := New(len(src))
	copy(b.b, src)
	return b
}

func (b *Buf) Bytes() []byte {
	if b == nil {
		return nil
	}
	return b.b
}
func (b *Buf) Len() int { return len(b.Bytes()) }

// Zero wipes an arbitrary buffer.
func Zero(p []byte) {
	for i := range p {
		p[i] = 0
	}
}

// Wipe erases then frees. Idempotent.
func (b *Buf) Wipe() {
	if b == nil || b.m == nil {
		return
	}
	Zero(b.m)
	_ = syscall.Munlock(b.m)
	_ = syscall.Munmap(b.m) // no effect if the buffer comes from the heap
	b.m, b.b = nil, nil
}
