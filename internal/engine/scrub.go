package engine

import (
	"bytes"
	"io"
)

// scrubReader masks the known values in a stream, without buffering it entirely:
// it only retains the tail (size of the longest pattern - 1) to catch a value split between two reads.
type scrubReader struct {
	src     io.Reader
	pats    [][]byte
	keep    int
	pending []byte // processed data ready to go out
	carry   []byte // queue retenue
	eof     bool
	repl    []byte
}

// Scrubber is what ScrubReader returns: a reader that may hold back up to the longest pattern minus one
// byte, with a flush for a caller that knows the source is idle right now (an SSE event boundary).
type Scrubber interface {
	io.Reader
	ScrubFlush() []byte
}

func (e *Engine) ScrubReader(src io.Reader) io.Reader {
	if s, ok := e.Scrubber(src); ok {
		return s
	}
	return src
}

// Scrubber is ScrubReader with the flush exposed (nil, false when there is nothing to mask: the source is
// returned as is, so nothing is ever held back).
func (e *Engine) Scrubber(src io.Reader) (Scrubber, bool) {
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
		return nil, false
	}
	return &scrubReader{src: src, pats: pats, keep: keep - 1, repl: []byte("[REDACTED]")}, true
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
				// we return the processed bytes first, the error on the next turn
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

// ScrubFlush releases the bytes the scrubber still holds (at most the longest pattern minus one). It is for
// a streaming caller that knows the source is idle at this instant: an SSE event boundary. Those bytes were
// being withheld until the next read, which stalled a live event stream when the next one was slow to come.
// The caller must only call it when the upstream has nothing more to send right now.
func (s *scrubReader) ScrubFlush() []byte {
	out := s.carry
	s.carry = nil
	return out
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }
