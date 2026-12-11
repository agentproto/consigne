// Package secmem alloue des tampons hors du tas Go (mmap anonyme + mlock au mieux)
// pour les valeurs de secrets : le ramasse-miettes ne les copie pas et Wipe() les efface.
package secmem

import (
	"sync/atomic"
	"syscall"
)

var mlockFailures atomic.Int64

// MlockFailures indique combien d'allocations n'ont pas pu être verrouillées en RAM (limite RLIMIT_MEMLOCK).
func MlockFailures() int64 { return mlockFailures.Load() }

// Buf est un tampon de secret. Bytes() reste valide jusqu'à Wipe().
type Buf struct {
	m []byte // mapping complet
	b []byte // vue utile
}

// New alloue n octets zéro.
func New(n int) *Buf {
	size := n
	if size < 1 {
		size = 1
	}
	m, err := syscall.Mmap(-1, 0, size, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE)
	if err != nil { // repli : tas Go (effaçable mais copiable par le GC)
		m = make([]byte, size)
	} else if syscall.Mlock(m) != nil {
		mlockFailures.Add(1)
	}
	return &Buf{m: m, b: m[:n]}
}

// FromBytes copie src ; l'appelant doit effacer src lui-même (Zero).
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

// Zero efface un tampon quelconque.
func Zero(p []byte) {
	for i := range p {
		p[i] = 0
	}
}

// Wipe efface puis libère. Idempotent.
func (b *Buf) Wipe() {
	if b == nil || b.m == nil {
		return
	}
	Zero(b.m)
	_ = syscall.Munlock(b.m)
	_ = syscall.Munmap(b.m) // sans effet si le tampon vient du tas
	b.m, b.b = nil, nil
}
