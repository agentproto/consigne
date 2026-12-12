// Package cdp : client minimal du protocole Chrome DevTools (WebSocket RFC 6455, stdlib seule) et remplissage garanti
// de champ mot de passe. Boucle locale uniquement.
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

// IsLoopbackHost : localhost, 127.0.0.0/8 ou ::1 (nom d'hôte sans port).
func IsLoopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(strings.Trim(h, "[]"))
	return ip != nil && ip.IsLoopback()
}

// Dial ouvre ws://hôte:port/chemin ; refuse tout hôte hors boucle locale.
func Dial(wsURL string, timeout time.Duration) (*Conn, error) {
	u, err := url.Parse(wsURL)
	if err != nil || u.Scheme != "ws" || !IsLoopbackHost(u.Hostname()) {
		return nil, errors.New("cdp : ws://127.0.0.1:PORT/… attendu (boucle locale seulement)")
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
	readLine := func() (string, error) { // ligne bornée : un faux serveur ne fait pas grossir la mémoire du démon
		l, err := br.ReadSlice('\n')
		if err != nil {
			return "", errors.New("cdp : en-tête de poignée de main trop long ou tronqué")
		}
		return string(l), nil
	}
	status, err := readLine()
	if err != nil || !strings.Contains(status, " 101 ") {
		nc.Close()
		return nil, errors.New("cdp : poignée de main WebSocket refusée")
	}
	sum := sha1.Sum([]byte(k + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	want := base64.StdEncoding.EncodeToString(sum[:])
	ok := false
	for n := 0; ; n++ {
		l, err := readLine()
		if err != nil || n > 64 {
			nc.Close()
			return nil, errors.New("cdp : poignée de main invalide (en-têtes)")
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

// readMessage lit un message complet (texte), répond aux ping, échoue sur close.
func (c *Conn) readMessage() ([]byte, error) {
	var msg []byte
	started := false // un message fragmenté est en cours
	for {
		var hd [2]byte
		if _, err := io.ReadFull(c.r, hd[:]); err != nil {
			return nil, err
		}
		fin, op, masked := hd[0]&0x80 != 0, hd[0]&0x0f, hd[1]&0x80 != 0
		if masked || hd[0]&0x70 != 0 {
			return nil, errors.New("cdp : trame serveur invalide (masquée ou bits réservés)")
		}
		n := uint64(hd[1] & 0x7f)
		if op >= 0x8 && (!fin || n > 125) {
			return nil, errors.New("cdp : trame de contrôle invalide")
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
			return nil, errors.New("cdp : message trop grand")
		}
		p := make([]byte, n)
		if _, err := io.ReadFull(c.r, p); err != nil {
			return nil, err
		}
		switch op {
		case 0x8:
			return nil, errors.New("cdp : connexion fermée")
		case 0x9:
			c.writeFrame(0xA, p)
			continue
		case 0xA:
			continue
		}
		switch {
		case op == 0 && !started:
			return nil, errors.New("cdp : continuation sans trame initiale")
		case op != 0 && started:
			return nil, errors.New("cdp : nouvelle trame de données au milieu d'un message fragmenté")
		case op != 0 && op != 1 && op != 2:
			return nil, errors.New("cdp : opcode inconnu")
		}
		started = true
		msg = append(msg, p...)
		if fin {
			return msg, nil
		}
	}
}

// Call envoie une commande CDP et attend sa réponse (les événements sont ignorés). result est le JSON brut.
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
