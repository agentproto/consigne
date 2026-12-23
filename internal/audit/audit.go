// Package audit: fingerprint-chained audit log, without secret value, body or path.
package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/agentproto/consigne/internal/model"
	"io"
	"sync"
	"time"
)

// Event: one line per decision.
type Event struct {
	Time         string `json:"t"`
	Session      string `json:"session,omitempty"`
	Secret       string `json:"secret,omitempty"`
	SessionSpace string `json:"session_space,omitempty"` // space(s) the requesting session is limited to (cross-space refusals)
	Space        string `json:"space,omitempty"`         // space(s) of the secret(s) concerned (project/env, or legacy); filled from Secret when empty
	Host         string `json:"host,omitempty"`
	Method       string `json:"method,omitempty"`
	Result       string `json:"result"` // allow | deny | lock | unlock | admin ...
	Reason       string `json:"reason,omitempty"`
	Via          string `json:"via,omitempty"`  // call path: "agent" (agent.sock); empty = administration
	Peer         string `json:"peer,omitempty"` // socket peer (uid=N pid=N) when known
}

type Log struct {
	mu    sync.Mutex
	w     io.Writer
	prev  string
	Guard func(line []byte) bool // returns true if the line contains a forbidden value
}

func New(w io.Writer) *Log { return &Log{w: w, prev: hex.EncodeToString(make([]byte, 32))} }

// SetPrev resumes the chain of an existing log.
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
	if e.Session != "" { // the session identifier is a proxy credential: never in clear in the log
		h := sha256.Sum256([]byte(e.Session))
		e.Session = "h:" + hex.EncodeToString(h[:])[:12]
	}
	if e.Space == "" && e.Secret != "" {
		e.Space = model.SpacesOfList(e.Secret)
	}
	if e.Time == "" {
		e.Time = time.Now().UTC().Format(time.RFC3339Nano)
	}
	ln := line{Event: e, Prev: l.prev}
	raw, _ := json.Marshal(ln)
	if l.Guard != nil && l.Guard(raw) {
		ln = line{Event: Event{Time: e.Time, Result: "audit-guard", Reason: "forbidden value detected, line replaced"}, Prev: l.prev}
	}
	ln.Hash = ""
	body, _ := json.Marshal(ln)
	sum := sha256.Sum256(append([]byte(l.prev), body...))
	ln.Hash = hex.EncodeToString(sum[:])
	out, _ := json.Marshal(ln)
	l.prev = ln.Hash
	l.w.Write(append(out, '\n'))
}

// Verify checks a log's chain and returns the number of valid lines.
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
