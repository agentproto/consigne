package proxy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// maxWSMessage bounds a single WebSocket message (and frame) buffered for frame-aware scrubbing.
const maxWSMessage = 16 << 20

// wsFrame is one decoded RFC 6455 frame. payload is kept unmasked; masked/mask remember how it arrived so
// the relayed frame keeps the same masking convention. Re-encoding recalculates the payload length.
type wsFrame struct {
	fin     bool
	rsv     byte
	opcode  byte
	masked  bool
	mask    [4]byte
	payload []byte
}

func readWSFrame(r io.Reader, max int) (*wsFrame, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	f := &wsFrame{fin: hdr[0]&0x80 != 0, rsv: hdr[0] & 0x70, opcode: hdr[0] & 0x0f, masked: hdr[1]&0x80 != 0}
	l := uint64(hdr[1] & 0x7f)
	switch l {
	case 126:
		var b [2]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return nil, err
		}
		l = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return nil, err
		}
		l = binary.BigEndian.Uint64(b[:])
		if l>>63 != 0 {
			return nil, errors.New("websocket: invalid payload length")
		}
	}
	if l > uint64(max) {
		return nil, fmt.Errorf("websocket: frame payload %d exceeds limit", l)
	}
	if f.masked {
		if _, err := io.ReadFull(r, f.mask[:]); err != nil {
			return nil, err
		}
	}
	f.payload = make([]byte, int(l))
	if _, err := io.ReadFull(r, f.payload); err != nil {
		return nil, err
	}
	if f.masked {
		for i := range f.payload {
			f.payload[i] ^= f.mask[i&3]
		}
	}
	return f, nil
}

// bytes re-encodes the frame with its current payload and a recalculated length (7-bit, 16-bit or 64-bit).
func (f *wsFrame) bytes() []byte {
	n := len(f.payload)
	out := make([]byte, 0, 2+8+4+n)
	b0 := f.opcode | f.rsv
	if f.fin {
		b0 |= 0x80
	}
	out = append(out, b0)
	var mk byte
	if f.masked {
		mk = 0x80
	}
	switch {
	case n < 126:
		out = append(out, mk|byte(n))
	case n <= 0xffff:
		out = append(out, mk|126, byte(n>>8), byte(n))
	default:
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(n))
		out = append(out, mk|127)
		out = append(out, b[:]...)
	}
	if f.masked {
		out = append(out, f.mask[:]...)
		for i, c := range f.payload {
			out = append(out, c^f.mask[i&3])
		}
	} else {
		out = append(out, f.payload...)
	}
	return out
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

// wsRelayUpstream relays one WebSocket from the upstream to the agent, scrubbing every message. A data
// frame is scrubbed as a whole and written immediately (no carry across frames, so a short frame is never
// held back waiting for the next one). A fragmented message (FIN=0, then continuation frames) is reassembled
// before scrubbing, so a value split between two fragments is still caught, then emitted as one final frame.
// Interleaved control frames (ping/pong/close) are scrubbed and forwarded at once.
func (h *Handler) wsRelayUpstream(dst io.Writer, src io.Reader) error {
	for {
		f, err := readWSFrame(src, maxWSMessage)
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		if f.rsv != 0 {
			// No extension is negotiated (extensions are stripped from the handshake): RSV bits must be 0.
			// Anything else (e.g. permessage-deflate bytes) is opaque and must not be relayed unscrubbed.
			return errors.New("websocket: reserved bits set (extensions are not supported)")
		}
		if f.opcode >= 8 { // control frame: forward now, scrubbed
			f.payload = []byte(h.E.ScrubString(string(f.payload)))
			if err := writeAll(dst, f.bytes()); err != nil {
				return err
			}
			continue
		}
		if f.fin {
			f.payload = []byte(h.E.ScrubString(string(f.payload)))
			if err := writeAll(dst, f.bytes()); err != nil {
				return err
			}
			continue
		}
		// Fragmented data message: collect continuation frames (control frames pass through immediately).
		first := f
		msg := append([]byte(nil), f.payload...)
		for {
			nf, err := readWSFrame(src, maxWSMessage)
			if err != nil {
				return err
			}
			if nf.rsv != 0 {
				return errors.New("websocket: reserved bits set (extensions are not supported)")
			}
			if nf.opcode >= 8 {
				nf.payload = []byte(h.E.ScrubString(string(nf.payload)))
				if err := writeAll(dst, nf.bytes()); err != nil {
					return err
				}
				continue
			}
			if len(msg)+len(nf.payload) > maxWSMessage {
				return errors.New("websocket: fragmented message exceeds limit")
			}
			msg = append(msg, nf.payload...)
			if nf.fin {
				first.fin = true
				first.payload = []byte(h.E.ScrubString(string(msg)))
				if err := writeAll(dst, first.bytes()); err != nil {
					return err
				}
				break // keep the pump alive for the next message on the same connection
			}
		}
	}
}
