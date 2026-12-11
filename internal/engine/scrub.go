package engine

import (
	"bytes"
	"io"
)

// scrubReader masque les valeurs connues dans un flux, sans le mettre en tampon complet :
// il retient seulement la queue (taille du plus long motif - 1) pour attraper une valeur coupée entre deux lectures.
type scrubReader struct {
	src     io.Reader
	pats    [][]byte
	keep    int
	pending []byte // données traitées prêtes à sortir
	carry   []byte // queue retenue
	eof     bool
	repl    []byte
}

func (e *Engine) ScrubReader(src io.Reader) io.Reader {
	var pats [][]byte
	keep := 0
	for _, p := range e.Patterns() {
		if len(p) >= 8 {
			pats = append(pats, p)
			if len(p) > keep {
				keep = len(p)
			}
		}
	}
	if len(pats) == 0 {
		return src
	}
	return &scrubReader{src: src, pats: pats, keep: keep - 1, repl: []byte("[REDACTED]")}
}

func (s *scrubReader) Read(p []byte) (int, error) {
	for len(s.pending) == 0 {
		if s.eof {
			return 0, io.EOF
		}
		buf := make([]byte, 32*1024)
		n, err := s.src.Read(buf)
		data := append(s.carry, buf[:n]...)
		s.carry = nil
		for _, pat := range s.pats {
			if bytes.Contains(data, pat) {
				data = bytes.ReplaceAll(data, pat, s.repl)
			}
		}
		if err != nil {
			s.eof = true
			s.pending = data
			if err != io.EOF {
				if len(data) == 0 {
					return 0, err
				}
				// on rend d'abord les octets traités, l'erreur au tour suivant
				s.eof = false
				s.src = errReader{err}
			}
		} else if len(data) > s.keep {
			cut := len(data) - s.keep
			s.pending = data[:cut]
			s.carry = append([]byte(nil), data[cut:]...)
		} else {
			s.carry = data
		}
	}
	n := copy(p, s.pending)
	s.pending = s.pending[n:]
	return n, nil
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }
