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
		d.fail(name, "lien symbolique refusé : "+path)
		return fi
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		d.fail(name, fmt.Sprintf("appartient à l'uid %d, pas à vous", st.Uid))
	}
	if perm(fi)&^want != 0 {
		d.fail(name, fmt.Sprintf("droits %04o, attendu %04o au plus (chmod %o %s)", perm(fi), want, want, path))
	} else {
		d.ok(name, fmt.Sprintf("droits %04o", perm(fi)))
	}
	return fi
}

// runDoctor : diagnostic local ; ne lit aucune valeur de secret et n'en affiche aucune. Retourne 1 s'il y a un échec.
func runDoctor(dir string, asJSON bool) int {
	d := &doctorRep{}
	// 1. dossier d'état et fichiers
	if fi, err := os.Stat(dir); err != nil {
		d.fail("dossier d'état", "absent : "+dir+" (consigne init --state "+dir+")")
		return finish(d, asJSON)
	} else if !fi.IsDir() {
		d.fail("dossier d'état", "n'est pas un dossier")
	}
	d.file(dir, "dossier d'état", 0o700, true) // toujours 0700 : le socket public vit dans un dossier voisin
	vfi := d.file(filepath.Join(dir, "vault.sbv"), "coffre (vault.sbv)", 0o600, true)
	d.file(filepath.Join(dir, "audit.log"), "journal (audit.log)", 0o600, false)
	// 2. en-tête du coffre (sans phrase de passe)
	if vfi != nil {
		var h struct {
			V    int    `json:"v"`
			KDF  string `json:"kdf"`
			Iter int    `json:"iter"`
		}
		b, _ := os.ReadFile(filepath.Join(dir, "vault.sbv"))
		if json.Unmarshal(b, &h) != nil || h.V != 1 {
			d.fail("coffre : format", "en-tête illisible ou version inconnue")
		} else if h.Iter < 600_000 {
			d.warn("coffre : dérivation de clé", fmt.Sprintf("%s, %d tours (< 600 000 recommandés)", h.KDF, h.Iter))
		} else {
			d.ok("coffre : dérivation de clé", fmt.Sprintf("%s, %d tours ; %d octets chiffrés", h.KDF, h.Iter, len(b)))
		}
	}
	// 3. autorité locale
	if pb, err := os.ReadFile(filepath.Join(dir, "ca.pem")); err != nil {
		d.fail("AC locale", "ca.pem absent")
	} else if blk, _ := pem.Decode(pb); blk == nil {
		d.fail("AC locale", "ca.pem illisible")
	} else if c, err := x509.ParseCertificate(blk.Bytes); err != nil {
		d.fail("AC locale", err.Error())
	} else {
		var bad []string
		if !c.IsCA || !c.BasicConstraintsValid {
			bad = append(bad, "pas une AC")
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
			bad = append(bad, "keyUsage sans keyCertSign")
		}
		if len(c.SubjectKeyId) == 0 {
			bad = append(bad, "SKI absent (Python ≥ 3.13 la refuserait)")
		}
		if pk, ok := c.PublicKey.(*ecdsa.PublicKey); !ok || pk.Curve != elliptic.P256() {
			bad = append(bad, "clé non EC P-256")
		}
		left := time.Until(c.NotAfter)
		switch {
		case len(bad) > 0:
			d.fail("AC locale", strings.Join(bad, ", "))
		case left < 0:
			d.fail("AC locale", "expirée depuis "+c.NotAfter.Format("2006-01-02"))
		case left < 30*24*time.Hour:
			d.warn("AC locale", fmt.Sprintf("expire dans %d jours", int(left.Hours()/24)))
		default:
			d.ok("AC locale", fmt.Sprintf("SKI, basicConstraints critique, keyCertSign ; expire dans %d jours", int(left.Hours()/24)))
		}
	}
	// 4. journal
	if b, err := os.ReadFile(filepath.Join(dir, "audit.log")); err == nil {
		if n, err := audit.Verify(b); err != nil {
			d.fail("journal : chaîne d'empreintes", fmt.Sprintf("rompue après %d lignes valides", n))
		} else {
			d.ok("journal : chaîne d'empreintes", fmt.Sprintf("intacte, %d lignes", n))
		}
	}
	// 5. démon
	sock := filepath.Join(dir, "admin.sock")
	if _, err := os.Lstat(sock); err != nil {
		d.warn("démon", "arrêté (pas de socket) : consigne serve --state "+dir)
	} else {
		d.file(sock, "socket d'administration", 0o600, false)
		if _, err := os.Lstat(filepath.Join(dir, "agent.sock")); err == nil {
			d.file(filepath.Join(dir, "agent.sock"), "socket des agents (MCP, API minimale)", 0o600, false)
		}
		pub := filepath.Clean(dir) + ".pub"
		if _, err := os.Lstat(filepath.Join(pub, "agent.sock")); err == nil {
			d.file(pub, "dossier public du socket agent (voisin de l'état)", 0o711, true)
			d.file(filepath.Join(pub, "agent.sock"), "socket des agents PUBLIC (run, exec, fill ; 0666 voulu)", 0o666, false)
			if ents, _ := os.ReadDir(pub); len(ents) != 1 {
				d.fail("dossier public du socket agent", "doit contenir uniquement agent.sock")
			}
		}
		if _, err := os.Lstat(filepath.Join(dir, "pub")); err == nil {
			d.fail("ancien dossier public <état>/pub", "reliquat : supprimer (le socket public est désormais "+pub+")")
		}
		if st, _ := callQuiet(dir, "GET", "/v1/requests?status=pending"); st == 200 {
			var rs []struct{ ID string }
			_, b := callQuiet(dir, "GET", "/v1/requests?status=pending")
			json.Unmarshal(b, &rs)
			if len(rs) > 0 {
				d.warn("demandes d'accès", fmt.Sprintf("%d en attente : consigne requests", len(rs)))
			}
		}
		if c, err := net.DialTimeout("unix", sock, 2*time.Second); err != nil {
			d.warn("démon", "socket orphelin (démon arrêté ?) : "+err.Error())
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
					d.warn("coffre", "verrouillé (consigne unlock)")
				} else {
					d.ok("coffre", fmt.Sprintf("déverrouillé, %d secret(s), %d session(s)", st.Secrets, st.Sessions))
				}
				if h, _, err := net.SplitHostPort(st.Listen); err != nil || (h != "127.0.0.1" && h != "::1" && h != "localhost") {
					d.fail("proxy : adresse d'écoute", st.Listen+" n'est pas la boucle locale")
				} else if c, err := net.DialTimeout("tcp", st.Listen, 2*time.Second); err != nil {
					d.fail("proxy", "injoignable sur "+st.Listen)
				} else {
					c.Close()
					d.ok("proxy", fmt.Sprintf("écoute sur %s (hôtes sans règle : %s)", st.Listen, st.Unknown))
				}
				if st.Mlock > 0 {
					d.warn("mémoire", fmt.Sprintf("%d allocation(s) non verrouillée(s) en RAM (limite RLIMIT_MEMLOCK) : les valeurs pourraient être écrites en swap", st.Mlock))
				} else {
					d.ok("mémoire", "tampons de secrets verrouillés en RAM (mlock)")
				}
			} else {
				d.fail("démon", "API locale injoignable ou réponse invalide")
			}
		}
	}
	// 6. environnement du shell courant (noms seulement, jamais de valeur)
	var leaked []string
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		if len(v) >= 20 && faketoken.Prefix([]byte(v)) != "" && (strings.Contains(k, "KEY") || strings.Contains(k, "TOKEN") || strings.Contains(k, "SECRET")) {
			leaked = append(leaked, k)
		}
	}
	if len(leaked) > 0 {
		d.warn("environnement du shell", "variable(s) qui ressemblent à de vraies clés : "+strings.Join(leaked, ", ")+" — à passer par `add` puis `run --` (valeurs non affichées)")
	} else {
		d.ok("environnement du shell", "aucune variable ressemblant à une clé réelle")
	}
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		if v := os.Getenv(k); v != "" && !strings.Contains(v, "session:") {
			d.warn("environnement du shell", k+" est déjà défini (un autre proxy ?) ; `run --` le remplace pour la commande lancée")
			break
		}
	}
	if h := os.Getenv("CONSIGNE_HOME"); h != "" && h != dir {
		d.warn("environnement du shell", "CONSIGNE_HOME="+h+" diffère du dossier diagnostiqué")
	}
	d.ok("binaire", fmt.Sprintf("consigne %s, %s %s/%s", version, runtime.Version(), runtime.GOOS, runtime.GOARCH))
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
		fmt.Printf("\n%d échec(s), %d avertissement(s)\n", fails, warns)
	}
	if fails > 0 {
		return 1
	}
	return 0
}
