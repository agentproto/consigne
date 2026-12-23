package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"github.com/agentproto/consigne/internal/audit"
	"github.com/agentproto/consigne/internal/faketoken"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

type check struct {
	Name   string `json:"name"`
	Level  string `json:"level"` // ok | warn | fail
	Detail string `json:"detail,omitempty"`
}

type doctorRep struct{ checks []check }

func (d *doctorRep) add(level, name, detail string) {
	d.checks = append(d.checks, check{name, level, detail})
}
func (d *doctorRep) ok(n, det string)   { d.add("ok", n, det) }
func (d *doctorRep) warn(n, det string) { d.add("warn", n, det) }
func (d *doctorRep) fail(n, det string) { d.add("fail", n, det) }

func perm(fi os.FileInfo) os.FileMode { return fi.Mode().Perm() }

func (d *doctorRep) file(path, name string, want os.FileMode, required bool) os.FileInfo {
	fi, err := os.Lstat(path)
	if err != nil {
		if required {
			d.fail(name, "absent : "+path)
		}
		return nil
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		d.fail(name, "symbolic link refused: "+path)
		return fi
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		d.fail(name, fmt.Sprintf("belongs to uid %d, not to you", st.Uid))
	}
	if perm(fi)&^want != 0 {
		d.fail(name, fmt.Sprintf("permissions %04o, expected %04o at most (chmod %o %s)", perm(fi), want, want, path))
	} else {
		d.ok(name, fmt.Sprintf("droits %04o", perm(fi)))
	}
	return fi
}

// runDoctor: local diagnosis; reads no secret value and displays none. Returns 1 if there is a failure.
func runDoctor(dir string, asJSON bool) int {
	d := &doctorRep{}
	// 1. state directory and files
	if fi, err := os.Stat(dir); err != nil {
		d.fail("state directory", "missing: "+dir+" (consigne init --state "+dir+")")
		return finish(d, asJSON)
	} else if !fi.IsDir() {
		d.fail("state directory", "is not a directory")
	}
	d.file(dir, "state directory", 0o700, true) // always 0700: the public socket lives in a neighboring directory
	vfi := d.file(filepath.Join(dir, "vault.sbv"), "vault (vault.sbv)", 0o600, true)
	d.file(filepath.Join(dir, "audit.log"), "log (audit.log)", 0o600, false)
	// 2. vault header (without passphrase)
	if vfi != nil {
		var h struct {
			V     int    `json:"v"`
			KDF   string `json:"kdf"`
			Iter  int    `json:"iter"`
			Slots []struct {
				Type string `json:"type"`
				Iter int    `json:"iter"`
			} `json:"slots"`
		}
		b, _ := os.ReadFile(filepath.Join(dir, "vault.sbv"))
		switch {
		case json.Unmarshal(b, &h) != nil || (h.V != 1 && h.V != 2 && h.V != 3):
			d.fail("vault: format", "header unreadable or unknown version")
		case h.V == 3:
			pass, rec, weak := 0, 0, false
			for _, sl := range h.Slots {
				switch sl.Type {
				case "passphrase":
					pass++
					weak = weak || sl.Iter < 600_000
				case "recovery":
					rec++
				}
			}
			if pass == 0 || weak {
				d.warn("vault: key slots", "no passphrase slot, or fewer than 600,000 rounds")
			} else if rec == 0 {
				d.warn("vault: recovery key", "format v2, no recovery key yet (consigne recovery-key create)")
			} else {
				d.ok("vault: format v2", fmt.Sprintf("%d passphrase slot(s), %d recovery slot(s); %d encrypted bytes", pass, rec, len(b)))
			}
		case h.Iter < 600_000:
			d.warn("vault: key derivation", fmt.Sprintf("%s, %d rounds (< 600,000 recommended)", h.KDF, h.Iter))
		default:
			d.ok("vault: key derivation", fmt.Sprintf("%s, %d rounds; %d encrypted bytes; older single-blob format (consigne migrate-v2)", h.KDF, h.Iter, len(b)))
		}
	}
	if kept := keptFiles(dir); len(kept) > 0 {
		d.warn("vault: kept files", fmt.Sprintf("%d earlier vault file(s) still open with old credentials (consigne kept list / kept remove)", len(kept)))
	}
	// 3. local authority
	if pb, err := os.ReadFile(filepath.Join(dir, "ca.pem")); err != nil {
		d.fail("AC locale", "ca.pem absent")
	} else if blk, _ := pem.Decode(pb); blk == nil {
		d.fail("local CA", "ca.pem unreadable")
	} else if c, err := x509.ParseCertificate(blk.Bytes); err != nil {
		d.fail("AC locale", err.Error())
	} else {
		var bad []string
		if !c.IsCA || !c.BasicConstraintsValid {
			bad = append(bad, "not a CA")
		}
		crit := false
		for _, e := range c.Extensions {
			if e.Id.String() == "2.5.29.19" {
				crit = e.Critical
			}
		}
		if !crit {
			bad = append(bad, "basicConstraints non critique")
		}
		if c.KeyUsage&x509.KeyUsageCertSign == 0 {
			bad = append(bad, "keyUsage without keyCertSign")
		}
		if len(c.SubjectKeyId) == 0 {
			bad = append(bad, "SKI missing (Python ≥ 3.13 would refuse it)")
		}
		if pk, ok := c.PublicKey.(*ecdsa.PublicKey); !ok || pk.Curve != elliptic.P256() {
			bad = append(bad, "key is not EC P-256")
		}
		left := time.Until(c.NotAfter)
		switch {
		case len(bad) > 0:
			d.fail("AC locale", strings.Join(bad, ", "))
		case left < 0:
			d.fail("local CA", "expired since "+c.NotAfter.Format("2006-01-02"))
		case left < 30*24*time.Hour:
			d.warn("local CA", fmt.Sprintf("expires in %d days", int(left.Hours()/24)))
		default:
			d.ok("local CA", fmt.Sprintf("SKI, critical basicConstraints, keyCertSign; expires in %d days", int(left.Hours()/24)))
		}
	}
	// 4. log
	if b, err := os.ReadFile(filepath.Join(dir, "audit.log")); err == nil {
		if n, err := audit.Verify(b); err != nil {
			d.fail("log: fingerprint chain", fmt.Sprintf("broken after %d valid lines", n))
		} else {
			d.ok("log: fingerprint chain", fmt.Sprintf("intact, %d lines", n))
		}
	}
	// 5. daemon
	sock := filepath.Join(dir, "admin.sock")
	if _, err := os.Lstat(sock); err != nil {
		d.warn("daemon", "stopped (no socket): consigne serve --state "+dir)
	} else {
		d.file(sock, "socket d'administration", 0o600, false)
		if _, err := os.Lstat(filepath.Join(dir, "agent.sock")); err == nil {
			d.file(filepath.Join(dir, "agent.sock"), "agent socket (MCP, minimal API)", 0o600, false)
		}
		pub := filepath.Clean(dir) + ".pub"
		if _, err := os.Lstat(filepath.Join(pub, "agent.sock")); err == nil {
			d.file(pub, "agent socket public directory (neighbor of the state)", 0o711, true)
			d.file(filepath.Join(pub, "agent.sock"), "PUBLIC agent socket (run, exec, fill; 0666 intended)", 0o666, false)
			if ents, _ := os.ReadDir(pub); len(ents) != 1 {
				d.fail("agent socket public directory", "must contain only agent.sock")
			}
		}
		if _, err := os.Lstat(filepath.Join(dir, "pub")); err == nil {
			d.fail("old public directory <state>/pub", "leftover: remove it (the public socket is now "+pub+")")
		}
		if st, _ := callQuiet(dir, "GET", "/v1/requests?status=pending"); st == 200 {
			var rs []struct{ ID string }
			_, b := callQuiet(dir, "GET", "/v1/requests?status=pending")
			json.Unmarshal(b, &rs)
			if len(rs) > 0 {
				d.warn("access requests", fmt.Sprintf("%d pending: consigne requests", len(rs)))
			}
		}
		if c, err := net.DialTimeout("unix", sock, 2*time.Second); err != nil {
			d.warn("daemon", "orphan socket (daemon stopped?): "+err.Error())
		} else {
			c.Close()
			var st struct {
				Locked   bool   `json:"locked"`
				Secrets  int    `json:"secrets"`
				Sessions int    `json:"sessions"`
				Listen   string `json:"listen"`
				Unknown  string `json:"unknown_hosts"`
				Mlock    int    `json:"mlock_failures"`
			}
			if code, b := callQuiet(dir, "GET", "/v1/status"); code == 200 && json.Unmarshal(b, &st) == nil {
				if st.Locked {
					d.warn("vault", "locked (consigne unlock)")
				} else {
					d.ok("vault", fmt.Sprintf("unlocked, %d secret(s), %d session(s)", st.Secrets, st.Sessions))
				}
				if h, _, err := net.SplitHostPort(st.Listen); err != nil || (h != "127.0.0.1" && h != "::1" && h != "localhost") {
					d.fail("proxy: listen address", st.Listen+" is not loopback")
				} else if c, err := net.DialTimeout("tcp", st.Listen, 2*time.Second); err != nil {
					d.fail("proxy", "unreachable on "+st.Listen)
				} else {
					c.Close()
					d.ok("proxy", fmt.Sprintf("listening on %s (hosts without a rule: %s)", st.Listen, st.Unknown))
				}
				if st.Mlock > 0 {
					d.warn("memory", fmt.Sprintf("%d allocation(s) not locked in RAM (RLIMIT_MEMLOCK limit): values could be written to swap", st.Mlock))
				} else {
					d.ok("memory", "secret buffers locked in RAM (mlock)")
				}
			} else {
				d.fail("daemon", "local API unreachable or invalid response")
			}
		}
	}
	// 6. current shell environment (names only, never a value)
	var leaked []string
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		if len(v) >= 20 && faketoken.Prefix([]byte(v)) != "" && (strings.Contains(k, "KEY") || strings.Contains(k, "TOKEN") || strings.Contains(k, "SECRET")) {
			leaked = append(leaked, k)
		}
	}
	if len(leaked) > 0 {
		d.warn("shell environment", "variable(s) that look like real keys: "+strings.Join(leaked, ", ")+" — pass them through `add` then `run --` (values not displayed)")
	} else {
		d.ok("shell environment", "no variable looking like a real key")
	}
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		if v := os.Getenv(k); v != "" && !strings.Contains(v, "session:") {
			d.warn("shell environment", k+" is already set (another proxy?); `run --` replaces it for the launched command")
			break
		}
	}
	if h := os.Getenv("CONSIGNE_HOME"); h != "" && h != dir {
		d.warn("shell environment", "CONSIGNE_HOME="+h+" differs from the diagnosed directory")
	}
	d.ok("binary", fmt.Sprintf("consigne %s, %s %s/%s", version, runtime.Version(), runtime.GOOS, runtime.GOARCH))
	return finish(d, asJSON)
}

func finish(d *doctorRep, asJSON bool) int {
	fails, warns := 0, 0
	for _, c := range d.checks {
		switch c.Level {
		case "fail":
			fails++
		case "warn":
			warns++
		}
	}
	if asJSON {
		b, _ := json.MarshalIndent(map[string]any{"checks": d.checks, "fail": fails, "warn": warns}, "", "  ")
		fmt.Println(string(b))
	} else {
		for _, c := range d.checks {
			tag := map[string]string{"ok": "  OK  ", "warn": " WARN ", "fail": " FAIL "}[c.Level]
			fmt.Printf("[%s] %s", tag, c.Name)
			if c.Detail != "" {
				fmt.Printf(" — %s", c.Detail)
			}
			fmt.Println()
		}
		fmt.Printf("\n%d failure(s), %d warning(s)\n", fails, warns)
	}
	if fails > 0 {
		return 1
	}
	return 0
}
