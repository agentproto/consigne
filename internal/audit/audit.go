// Package audit : journal d'audit chaîné par empreinte, sans valeur de secret ni corps ni chemin.
package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"sync"
	"time"
)

// Event : une ligne par décision.
type Event struct {
	Time    string `json:"t"`
	Session string `json:"session,omitempty"`
	Secret  string `json:"secret,omitempty"`
	Host    string `json:"host,omitempty"`
	Method  string `json:"method,omitempty"`
	Result  string `json:"result"` // allow | deny | lock | unlock | admin ...
	Reason  string `json:"reason,omitempty"`
	Via     string `json:"via,omitempty"`  // voie d'appel : « agent » (agent.sock) ; vide = administration
	Peer    string `json:"peer,omitempty"` // pair du socket (uid=N pid=N) quand il est connu
}

type Log struct {
	mu    sync.Mutex
	w     io.Writer
	prev  string
	Guard func(line []byte) bool // renvoie true si la ligne contient une valeur interdite
}

func New(w io.Writer) *Log { return &Log{w: w, prev: hex.EncodeToString(make([]byte, 32))} }

// SetPrev reprend la chaîne d'un journal existant.
func (l *Log) SetPrev(h string) { l.mu.Lock(); l.prev = h; l.mu.Unlock() }

type line struct {
	Event
	Prev string `json:"prev"`
	Hash string `json:"hash"`
}

func (l *Log) Record(e Event) {
	if l == nil || l.w == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if e.Session != "" { // l'identifiant de session est un authentifiant du proxy : jamais en clair au journal
		h := sha256.Sum256([]byte(e.Session))
		e.Session = "h:" + hex.EncodeToString(h[:])[:12]
	}
	if e.Time == "" {
		e.Time = time.Now().UTC().Format(time.RFC3339Nano)
	}
	ln := line{Event: e, Prev: l.prev}
	raw, _ := json.Marshal(ln)
	if l.Guard != nil && l.Guard(raw) {
		ln = line{Event: Event{Time: e.Time, Result: "audit-guard", Reason: "valeur interdite détectée, ligne remplacée"}, Prev: l.prev}
	}
	ln.Hash = ""
	body, _ := json.Marshal(ln)
	sum := sha256.Sum256(append([]byte(l.prev), body...))
	ln.Hash = hex.EncodeToString(sum[:])
	out, _ := json.Marshal(ln)
	l.prev = ln.Hash
	l.w.Write(append(out, '\n'))
}

// Verify vérifie la chaîne d'un journal et renvoie le nombre de lignes valides.
func Verify(data []byte) (int, error) {
	prev := hex.EncodeToString(make([]byte, 32))
	n := 0
	for _, raw := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
		if len(raw) == 0 {
			continue
		}
		var ln line
		if err := json.Unmarshal(raw, &ln); err != nil {
			return n, err
		}
		if ln.Prev != prev {
			return n, io.ErrUnexpectedEOF
		}
		h := ln.Hash
		ln.Hash = ""
		body, _ := json.Marshal(ln)
		sum := sha256.Sum256(append([]byte(prev), body...))
		if hex.EncodeToString(sum[:]) != h {
			return n, io.ErrUnexpectedEOF
		}
		prev = h
		n++
	}
	return n, nil
}
