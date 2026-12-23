// Package audit: fingerprint-chained audit log, without secret value, body or path.
package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/agentproto/consigne/internal/model"
	"io"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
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
	// Label: label the caller gave when opening the session (caller-supplied text, sanitized and bounded here).
	// Optional: logs written before this field existed verify unchanged.
	Label string `json:"label,omitempty"`
}

type Log struct {
	mu    sync.Mutex
	w     io.Writer
	prev  string
	Guard func(line []byte) bool // returns true if the line contains a forbidden value
	// LabelGuard returns true if a label contains a secret value or fake token; the label is then replaced.
	LabelGuard func(text string) bool
	// Labeler returns the label of a session identifier ("" if unknown); used when an event names a session
	// without carrying its label. Called before the identifier is hashed.
	Labeler func(session string) string
}

// MaxLabel bounds the label field (runes).
const MaxLabel = 64

// CleanLabel strips control and format characters, collapses whitespace and bounds the length.
func CleanLabel(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.IsSpace(r) {
			r = ' '
		}
		b.WriteRune(r)
		if n++; n >= MaxLabel {
			break
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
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
	// Lock order: l.mu, then e.mu (read) through Labeler/LabelGuard/Guard. Never call Record under e.mu.
	if e.Label == "" && e.Session != "" && l.Labeler != nil {
		e.Label = l.Labeler(e.Session)
	}
	if e.Label != "" {
		// Guard first, on the whole text: a value longer than MaxLabel must not survive as a truncated prefix.
		// Lock order: l.mu is held here and Labeler/LabelGuard/Guard take the engine lock (e.mu, read); the engine
		// must therefore never call Record while holding e.mu.
		if l.LabelGuard != nil && l.LabelGuard(e.Label) {
			e.Label = "[redacted]"
		}
		e.Label = CleanLabel(e.Label)
		if l.LabelGuard != nil && l.LabelGuard(e.Label) {
			e.Label = "[redacted]"
		}
	}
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
