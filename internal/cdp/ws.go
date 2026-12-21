// Package cdp: minimal client of the Chrome DevTools protocol (WebSocket RFC 6455, stdlib only) and guaranteed filling
// of a password field. Loopback only.
package cdp

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"time"
)

const maxMsg = 4 << 20

// Conn : connexion WebSocket (client).
type Conn struct {
	c    net.Conn
	r    *bufio.Reader
	next int
}

// IsLoopbackHost: localhost, 127.0.0.0/8 or ::1 (hostname without port).
func IsLoopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(strings.Trim(h, "[]"))
	return ip != nil && ip.IsLoopback()
}

// Dial opens ws://host:port/path; refuses any non-loopback host.
func Dial(wsURL string, timeout time.Duration) (*Conn, error) {
	u, err := url.Parse(wsURL)
	if err != nil || u.Scheme != "ws" || !IsLoopbackHost(u.Hostname()) {
		return nil, errors.New("cdp: ws://127.0.0.1:PORT/… expected (loopback only)")
	}
	nc, err := net.DialTimeout("tcp", u.Host, timeout)
	if err != nil {
		return nil, err
	}
	key := make([]byte, 16)
	rand.Read(key)
	k := base64.StdEncoding.EncodeToString(key)
	nc.SetDeadline(time.Now().Add(timeout))
	fmt.Fprintf(nc, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", u.RequestURI(), u.Host, k)
	br := bufio.NewReaderSize(nc, 4096)
	readLine := func() (string, error) { // bounded line: a fake server cannot grow the daemon's memory
		l, err := br.ReadSlice('\n')
		if err != nil {
			return "", errors.New("cdp: handshake header too long or truncated")
		}
		return string(l), nil
	}
	status, err := readLine()
	if err != nil || !strings.Contains(status, " 101 ") {
		nc.Close()
		return nil, errors.New("cdp: WebSocket handshake refused")
	}
	sum := sha1.Sum([]byte(k + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	want := base64.StdEncoding.EncodeToString(sum[:])
	ok := false
	for n := 0; ; n++ {
		l, err := readLine()
		if err != nil || n > 64 {
			nc.Close()
			return nil, errors.New("cdp: invalid handshake (headers)")
		}
		if l = strings.TrimRight(l, "\r\n"); l == "" {
			break
		}
		if n, v, _ := strings.Cut(l, ":"); strings.EqualFold(n, "sec-websocket-accept") && strings.TrimSpace(v) == want {
			ok = true
		}
	}
	if !ok {
		nc.Close()
		return nil, errors.New("cdp : Sec-WebSocket-Accept incorrect")
	}
	return &Conn{c: nc, r: br}, nil
}

func (c *Conn) Close() error { return c.c.Close() }

func (c *Conn) writeFrame(op byte, p []byte) error {
	h := []byte{0x80 | op}
	switch n := len(p); {
	case n < 126:
		h = append(h, 0x80|byte(n))
	case n < 1<<16:
		h = append(h, 0x80|126, byte(n>>8), byte(n))
	default:
		h = append(h, 0x80|127)
		h = binary.BigEndian.AppendUint64(h, uint64(n))
	}
	mask := make([]byte, 4)
	rand.Read(mask)
	h = append(h, mask...)
	b := make([]byte, len(p))
	for i := range p {
		b[i] = p[i] ^ mask[i%4]
	}
	_, err := c.c.Write(append(h, b...))
	return err
}

// readMessage reads a complete (text) message, answers pings, fails on close.
func (c *Conn) readMessage() ([]byte, error) {
	var msg []byte
	started := false // a fragmented message is in progress
	for {
		var hd [2]byte
		if _, err := io.ReadFull(c.r, hd[:]); err != nil {
			return nil, err
		}
		fin, op, masked := hd[0]&0x80 != 0, hd[0]&0x0f, hd[1]&0x80 != 0
		if masked || hd[0]&0x70 != 0 {
			return nil, errors.New("cdp: invalid server frame (masked or reserved bits)")
		}
		n := uint64(hd[1] & 0x7f)
		if op >= 0x8 && (!fin || n > 125) {
			return nil, errors.New("cdp: invalid control frame")
		}
		switch n {
		case 126:
			var e [2]byte
			if _, err := io.ReadFull(c.r, e[:]); err != nil {
				return nil, err
			}
			n = uint64(binary.BigEndian.Uint16(e[:]))
		case 127:
			var e [8]byte
			if _, err := io.ReadFull(c.r, e[:]); err != nil {
				return nil, err
			}
			n = binary.BigEndian.Uint64(e[:])
		}
		if n > maxMsg || uint64(len(msg))+n > maxMsg {
			return nil, errors.New("cdp: message too large")
		}
		p := make([]byte, n)
		if _, err := io.ReadFull(c.r, p); err != nil {
			return nil, err
		}
		switch op {
		case 0x8:
			return nil, errors.New("cdp: connection closed")
		case 0x9:
			c.writeFrame(0xA, p)
			continue
		case 0xA:
			continue
		}
		switch {
		case op == 0 && !started:
			return nil, errors.New("cdp: continuation without an initial frame")
		case op != 0 && started:
			return nil, errors.New("cdp: new data frame in the middle of a fragmented message")
		case op != 0 && op != 1 && op != 2:
			return nil, errors.New("cdp: unknown opcode")
		}
		started = true
		msg = append(msg, p...)
		if fin {
			return msg, nil
		}
	}
}

// Call sends a CDP command and waits for its response (events are ignored). result is the raw JSON.
func (c *Conn) Call(method string, params any, timeout time.Duration) (json.RawMessage, error) {
	c.next++
	id := c.next
	b, _ := json.Marshal(map[string]any{"id": id, "method": method, "params": params})
	c.c.SetDeadline(time.Now().Add(timeout))
	if err := c.writeFrame(0x1, b); err != nil {
		return nil, err
	}
	for {
		m, err := c.readMessage()
		if err != nil {
			return nil, err
		}
		var r struct {
			ID     int             `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  *struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(m, &r) != nil || r.ID != id {
			continue
		}
		if r.Error != nil {
			return nil, fmt.Errorf("cdp : %s (code %d)", clip(r.Error.Message, 120), r.Error.Code)
		}
		return r.Result, nil
	}
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
