// consigne: core of the secrets manager (vault, rules, relay, interception, audit log). Go, standard library only.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/agentproto/consigne/internal/admin"
	"github.com/agentproto/consigne/internal/audit"
	"github.com/agentproto/consigne/internal/engine"
	"github.com/agentproto/consigne/internal/mcp"
	"github.com/agentproto/consigne/internal/model"
	"github.com/agentproto/consigne/internal/profiles"
	"github.com/agentproto/consigne/internal/proxy"
	"github.com/agentproto/consigne/internal/seal"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const version = "0.4.0-b8"
const systemState = "/var/db/consigne"

// testAdapter is set by adapter_test_api.go (only under the "testadapter" build tag).
var testAdapter func() bool

const usageText = `consigne ` + version + ` — agents only see fake tokens; the real key exists only in the vault and on the wire to the allowed host.

Getting started
  init     [--state DIR] [--passphrase-file F]     creates the encrypted vault and the local authority
  serve    [--state DIR] [--listen 127.0.0.1:8899] [--listen-remote HOST:PORT] [--unknown open|closed] [--auto-lock 30m] [--passphrase-file F]
           [--agent-sock-public [--agent-sock-dir DIR]]   agent.sock (0666, run/exec/fill routes only) in <state>.pub, a NEIGHBORING directory; the state stays 0700
           [--browser-sock PATH --browser-verify-key F --browser-uid UID]   signed browser access
           [--console-sock PATH --console-uid UID]   read-only console socket (metadata, log, status)
           [--backup-dir DIR [--backup-keep N]]   encrypted backup of the state in DIR (0700) after each vault write (debounced) and once a day (vault v2); keeps the newest 30 (0 = all)
           [--agent-allow-host H,…] [--agent-max-ttl 1h] [--agent-uid N,…] [--agent-require-scope] [--agent-exec off|on]   tunnel hosts, maximum session duration, admitted users, agent-lane exec/fill (default off when an --agent-uid differs from the daemon's UID)
  doctor   [--state DIR] [--json]                  checks permissions, socket, vault, local authority, log, environment

Vault format v2: per-space keys, key slots, recovery key, backups  (nothing takes a passphrase or key as an argument)
  migrate-v2 [--state DIR] [--passphrase-file F]   v1 -> v2, same passphrase; the v1 file is kept under another name (daemon stopped)
  passphrase change [--state DIR] [--recovery] [--passphrase-file F] [--new-passphrase-file F]
                                                   new passphrase (daemon stopped); --recovery: the recovery key replaces the old passphrase
  recovery-key create [--replace [--passphrase-file F]]   prints a recovery key ONCE, on this terminal (daemon unlocked); --replace rotates the keys
  backup   --out DIR [--state DIR] [--passphrase-file F]   encrypted copy of vault, audit log, requests, profiles + SHA-256
  kept     list | remove (--all | FILE…)           the vault files kept by migrate-v2, passphrase change, recovery-key create --replace
  restore  BACKUP --to NEW_DIR [--with-passphrase] opens a backup with the recovery key alone and writes it into NEW_DIR

Secrets  (the value is read from standard input, no echo; never from arguments)
  profiles [--json]                                lists ready-to-use provider profiles
  add      NAME --profile P                         anthropic openai github qonto stripe fireworks ovh aws : origins, rights, location,
                                                   signature and fake token pre-filled (aws/ovh: 2-3 lines on standard input)
  add      NAME --origin URL [--origin URL…] [--env VAR] [--location header:authorization:bearer] [--method M…]
               [--path-prefix P…] [--allow-write] [--read-only] [--allow-private] [--user LOGIN] [--note TEXT]      read-only by default
  add      --browser NAME --account ACCOUNT --site https://host --principal ID --instance NAME --access free|human|agent:ID|deny [--submit post|script]
           stores a password from the masked prompt. Add --system to target the macOS service.
           --submit script accepts a login form that page script sends (default post: a POST form only).
  update --browser NAME --access free|human|agent:ID|deny [--system]
  list | rotate | rm --browser NAME [--system]       metadata, replacement or revocation
  migrate-env FILE.env [--apply] [--out TEMPLATE]   migration plan for a .env (never the values); --apply stores them in the vault
  import   NAME --origin URL … [--sealed-file F]    imports a sealed envelope (@agentproto/secrets format) read from standard input
  list [PREFIX] | rm NAME | seal-key                list stripe/ filters by prefix; seal-key: public key to seal the secrets you send to
  update   NAME [--origin URL…] [--method M…] [--path-prefix P…] [--location …] [--user LOGIN]
               [--allow-write | --read-only] [--allow-private | --deny-private] [--note TEXT | --clear-note]   changes the rule or the note, never the value
  add ... --allow-short                            allows a value shorter than 8 bytes (explicit per secret, visible in list, logged)
  add/update ... --exec-allow CMD[:ARGS|:ARGS {SECRET}] [--exec-pin] [--exec-argv] --fill-allow-host H… [--fill-field-types T…] [--fill-cdp URL | --fill-cdp-any]
                                                   exec and fill guardrails (see below); an update that WIDENS the rule requires --widen (logged)
  rotate   NAME                                     new value on standard input; rule and variable unchanged (the only way to replace a value: add refuses an existing NAME)
  rename   OLD NEW                                  same value, rule and fake token; refuses if NEW exists; logged
  Names follow project/env/[service/]NAME (acme/prod/api/STRIPE_KEY): project, env and service in [a-z0-9_-], NAME in
  [A-Za-z0-9_.@+-]; 128 characters at most. The space of a secret is project/env. Old flat names (one or two segments)
  stay valid and belong to the "legacy" space. Relay: /relay/acme~prod~api~stripe_key/…
  spaces   [--json]                                 lists the spaces with their number of secrets and policy
  space set S [--policy open|approval|deny] [--allowed-host H…] [--clear-allowed-hosts]    per-space policy (default open) and allowed hosts
  space show S [--json]                             policy, allowed hosts, secrets and active grants of a space
  grant S --label L [--ttl 1h] [--uid N]            time-limited grant of the approval space S to sessions labelled L and run by user N (without --uid: the first session under L binds its user; 8h at most; lost on lock)
  grants [--json] | revoke-grant ID | revoke-grant --space S [--label L]     active grants / revocation (cuts open sessions)
  list     --space S [--json]                       only the secrets of space S (repeatable)

User provider profiles  (<state>/profiles.d/NAME.json, 0600; override the built-in catalog entry of the same name)
  profile create NAME --origin https://host… [--method M…] [--path-prefix P…] [--location header:NAME:SCHEME] [--env VAR]
                     [--fake-prefix P…] [--title T] [--note T]
  profile list | show NAME | update NAME … | rm NAME [--force]   (overriding a built-in name: --override-builtin, logged)

Guided input (the value never goes through the agent)
  exec     --secret NAME [--secret …] [--stdin-secret NAME [--stdin-newline]] [--timeout 60s] -- COMMAND ARGS…
           the broker runs the command, replaces {NAME} in the ARGUMENTS (never in the environment), filters the output
           (value, url, base64, hex, shell… → ***) and returns the exit code. Requires --exec-allow on the secret; {NAME} in the
           arguments also requires --exec-argv (value visible in ps during the call): prefer --stdin-secret.
  fill     --secret NAME --cdp http://127.0.0.1:PORT --selector 'input[type=password]' [--page-url-prefix URL]
           writes the secret into a page field (Chrome DevTools) if the page host is in the secret's --fill-allow-host
           and the field has the right type (password by default). Never reads back or displays the value.

Agents
  run      [--label L] [--ttl 1h] [--open] [--allow-host H…] [--space S…] [--secret NAME…] [--env-template FILE] [--quiet] -- COMMAND…
           own session; fake tokens in variables; proxy and local authority in the environment.
           By default the session is CLOSED: hosts without a rule are refused (--allow-host for exceptions, --open to relay everything).
           --env-template FILE: dotenv file whose $$SECRET[NAME]$$ / $$SECRET[NAME.part]$$ references become the session's fake
           tokens in the command's environment (no value, no file written); the session covers the referenced secrets (and --space).
  env-template check FILE                          lists the references of a template and whether each exists (never values)

Agent path (other system user, without administration power)
  run | exec | fill  [--agent]     go through agent.sock (CONSIGNE_AGENT_SOCK, or <state>.pub/agent.sock) when admin.sock is
                                   inaccessible or with --agent. Only these three actions, and only within each secret's rule:
                                   no add/update/rename/rotate/rm, no approve/deny, no profile, no value, no unlock/lock.
                                   run: closed session (no --open), limited to --space S… and/or --secret NAME… (all by default;
                                   nothing at all when serve runs with --agent-require-scope). Hosts of other spaces are refused.

MCP agents and access requests
  mcp      [--state DIR]                           MCP server (stdio): secrets_list, secrets_profiles, secrets_status, secrets_audit_tail,
                                                   secrets_request_access, secrets_request_status. No value, no write. Public lane: lane_unavailable for audit_tail, profiles.
  request-access --space S --label L --reason TEXT [--ttl 1h] [--agent]   asks for a grant of a whole space (also through agent.sock)
  requests [--all] [--json]                        agents' access requests (pending by default)
  approve ID [--note T] | deny ID [--note T]       human decision (extends the secret's rule / refuses)

Status
  status | unlock | lock | log [-n N] | verify-log     --system targets the macOS service; --json for machine output (automatic when the output is not a terminal)
  console list|log|status|spaces|browsers [--space S] --console-sock PATH [--json]   read-only through the console socket (CONSIGNE_CONSOLE_SOCK accepted)

Sealing (interoperable with @agentproto/secrets, no daemon)
  seal-keygen                  new X25519 key pair (JSON)
  seal --to PUBLIC_KEY          seals standard input to this key
  unseal --key-file F          opens an envelope read from standard input with a private key
`

func usage(code int) { fmt.Fprint(os.Stderr, usageText); os.Exit(code) }
func die(err error)  { fmt.Fprintln(os.Stderr, "error:", err); os.Exit(1) }
func isTTY(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// ---------- strict option parsing: an unknown option is an error, not silence ----------

type spec struct{ bools, strs, multis []string }
type parsed struct {
	b      map[string]bool
	s      map[string]string
	m      map[string][]string
	pos    []string
	rem    []string // after "--"
	hasSep bool
}

func has(l []string, x string) bool {
	for _, v := range l {
		if v == x {
			return true
		}
	}
	return false
}

func parse(cmd string, args []string, sp spec) *parsed {
	sp.strs = append(sp.strs, "state")
	sp.bools = append(sp.bools, "agent")
	p := &parsed{b: map[string]bool{}, s: map[string]string{}, m: map[string][]string{}}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			p.rem, p.hasSep = args[i+1:], true
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			p.pos = append(p.pos, a)
			continue
		}
		name, val, hasVal := strings.Cut(strings.TrimLeft(a, "-"), "=")
		switch {
		case has(sp.bools, name):
			p.b[name] = true
		case has(sp.strs, name) || has(sp.multis, name):
			if !hasVal {
				if i+1 >= len(args) {
					die(fmt.Errorf("%s: option --%s expects a value", cmd, name))
				}
				i++
				val = args[i]
			}
			if has(sp.multis, name) {
				p.m[name] = append(p.m[name], val)
			} else {
				p.s[name] = val
			}
		default:
			die(fmt.Errorf("%s: unknown option %q (consigne help)", cmd, a))
		}
	}
	return p
}

func (p *parsed) dir() string {
	if p.b["system"] {
		return systemState
	}
	if d := p.s["state"]; d != "" {
		return d
	}
	if d := os.Getenv("CONSIGNE_HOME"); d != "" {
		return d
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".consigne")
}

func (p *parsed) wantJSON() bool { return p.b["json"] || !isTTY(os.Stdout) }

// readSecret reads a value without echo (terminal) or from standard input (pipe), without passing it through arguments.
func readSecret(prompt string) []byte {
	if isTTY(os.Stdin) {
		fmt.Fprint(os.Stderr, prompt)
		off := exec.Command("/bin/stty", "-echo")
		off.Stdin = os.Stdin
		off.Run()
		defer func() {
			on := exec.Command("/bin/stty", "echo")
			on.Stdin = os.Stdin
			on.Run()
			fmt.Fprintln(os.Stderr)
		}()
	}
	b, _ := bufio.NewReader(os.Stdin).ReadBytes('\n')
	return bytes.TrimRight(b, "\r\n")
}

func passphrase(p *parsed) []byte {
	if f := p.s["passphrase-file"]; f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			die(err)
		}
		return bytes.TrimRight(b, "\r\n")
	}
	return readSecret("Vault passphrase: ")
}

func main() {
	if testAdapter != nil && os.Getenv("BROKER_PORT") != "" {
		if testAdapter() {
			return
		}
	}
	if len(os.Args) < 2 {
		usage(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	switch cmd {
	case "help", "-h", "--help":
		usage(0)
	case "version", "--version":
		fmt.Println("consigne", version, runtime.Version(), runtime.GOOS+"/"+runtime.GOARCH)
	case "init":
		p := parse(cmd, args, spec{strs: []string{"passphrase-file"}})
		pass := passphrase(p)
		if len(pass) < 12 {
			die(errors.New("passphrase: at least 12 characters"))
		}
		defer requireNoDaemon(p.dir(), "init")()
		if err := admin.Init(p.dir(), pass); err != nil {
			die(err)
		}
		fmt.Printf("Vault created in %s\n  local authority: %s\nNext:\n  consigne serve --state %s          (in another terminal)\n  consigne unlock --state %s\n  consigne add NAME --origin https://api.example.com --env NAME_API_KEY   (value on standard input)\n  consigne run --state %s -- your-command\n  consigne doctor --state %s\n",
			p.dir(), filepath.Join(p.dir(), "ca.pem"), p.dir(), p.dir(), p.dir(), p.dir())
	case "serve":
		serve(parse(cmd, args, spec{strs: []string{"listen", "unknown", "auto-lock", "passphrase-file", "agent-sock-dir", "listen-remote", "agent-allow-host", "agent-max-ttl", "agent-uid", "agent-exec", "browser-sock", "browser-verify-key", "browser-uid", "console-sock", "console-uid", "backup-dir", "backup-keep"}, bools: []string{"agent-sock-public", "agent-require-scope"}}))
	case "migrate-v2":
		migrateV2Cmd(args)
	case "passphrase":
		passphraseCmd(args)
	case "recovery-key":
		recoveryKeyCmd(args)
	case "kept":
		keptCmd(args)
	case "backup":
		backupCmd(args)
	case "restore":
		restoreCmd(args)
	case "profiles":
		p := parse(cmd, args, spec{bools: []string{"json"}})
		listProfiles(p.dir(), p.wantJSON())
	case "profile":
		profileCmd(args)
	case "migrate-env":
		migrateEnv(parse(cmd, args, spec{strs: []string{"out"}, bools: []string{"apply", "json"}}))
	case "doctor":
		p := parse(cmd, args, spec{bools: []string{"json"}})
		os.Exit(runDoctor(p.dir(), p.b["json"]))
	case "run":
		run(parse(cmd, args, spec{strs: []string{"label", "ttl", "env-template"}, multis: []string{"allow-host", "secret", "space"}, bools: []string{"open", "quiet"}}))
	case "env-template":
		envTemplateCheck(parse(cmd, args, spec{}))
	case "mcp":
		p := parse(cmd, args, spec{})
		srv := &mcp.Server{Backend: newAgentBackend(p.dir()), Version: version, Log: os.Stderr, StateDir: p.dir()}
		if err := srv.Serve(os.Stdin, os.Stdout); err != nil {
			die(err)
		}
	case "status", "list", "spaces", "lock", "unlock", "log", "verify-log", "rm", "add", "import", "update", "rotate", "rename", "exec", "fill", "seal-key", "requests", "approve", "deny", "space", "grant", "grants", "revoke-grant", "request-access":
		client(cmd, args)
	case "console":
		consoleCmd(args)
	case "seal-keygen":
		parse(cmd, args, spec{})
		kp, err := seal.GenerateKeyPair()
		if err != nil {
			die(err)
		}
		b, _ := json.MarshalIndent(kp, "", "  ")
		fmt.Println(string(b))
	case "seal":
		p := parse(cmd, args, spec{strs: []string{"to"}})
		if p.s["to"] == "" {
			die(errors.New("seal: --to PUBLIC_KEY required"))
		}
		pt, _ := io.ReadAll(os.Stdin)
		pt = bytes.TrimRight(pt, "\n")
		out, err := seal.Seal(pt, p.s["to"])
		for i := range pt {
			pt[i] = 0
		}
		if err != nil {
			die(err)
		}
		fmt.Println(out)
	case "unseal":
		p := parse(cmd, args, spec{strs: []string{"key-file"}})
		kb, err := os.ReadFile(p.s["key-file"])
		if err != nil {
			die(errors.New("unseal: --key-file F required (file containing the base64 PKCS#8 private key, or the seal-keygen JSON)"))
		}
		ks := strings.TrimSpace(string(kb))
		if strings.HasPrefix(ks, "{") {
			var kp seal.KeyPair
			json.Unmarshal(kb, &kp)
			ks = kp.Private
		}
		der, _ := base64.StdEncoding.DecodeString(ks)
		priv, err := seal.PrivateFromDER(der)
		if err != nil {
			die(err)
		}
		in, _ := io.ReadAll(os.Stdin)
		pt, err := seal.Unseal(strings.TrimSpace(string(in)), priv)
		if err != nil {
			die(err)
		}
		os.Stdout.Write(pt.Bytes())
		pt.Wipe()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", cmd)
		usage(2)
	}
}

// ---------- serve ----------

func buildRevision() string {
	if build, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range build.Settings {
			if setting.Key == "vcs.revision" {
				return setting.Value
			}
		}
	}
	return ""
}

func serve(p *parsed) {
	syscall.Umask(0o077) // everything the daemon creates is born private; opening up (0666 of the public socket) is explicit
	dir := p.dir()
	listen := p.s["listen"]
	if listen == "" {
		listen = "127.0.0.1:8899"
	}
	unknown := p.s["unknown"]
	if unknown == "" {
		unknown = "open"
	}
	if unknown != "open" && unknown != "closed" {
		die(errors.New("--unknown: open or closed"))
	}
	if r := p.s["listen-remote"]; r != "" {
		if host, port, err := net.SplitHostPort(r); err != nil || host == "" || port == "" || port == "0" {
			die(errors.New("--listen-remote: HOST:PORT with an explicit port"))
		}
		if r == listen {
			die(errors.New("--listen-remote must differ from --listen"))
		}
	}
	if !strings.HasPrefix(listen, "127.0.0.1:") && !strings.HasPrefix(listen, "[::1]:") && !strings.HasPrefix(listen, "localhost:") {
		die(errors.New("the proxy only listens on loopback"))
	}
	if _, err := os.Stat(filepath.Join(dir, "vault.sbv")); err != nil {
		die(fmt.Errorf("no vault in %s: consigne init --state %s", dir, dir))
	}
	os.MkdirAll(dir, 0o700)
	os.Chmod(dir, 0o700)
	if release, held, err := lockState(dir); err != nil {
		die(err)
	} else if held {
		die(fmt.Errorf("another consigne process (serve or an offline vault command) holds %s", dir))
	} else {
		defer release()
	}
	agentDir := ""
	if p.b["agent-sock-public"] || p.s["agent-sock-dir"] != "" {
		agentDir = p.s["agent-sock-dir"]
		if agentDir == "" {
			// NEXT TO the state (<state>.pub): the state directory stays 0700, only this directory is traversable.
			agentDir = filepath.Clean(dir) + ".pub"
		}
	}
	// Leftovers from a previous run with a public path: <state>/pub (old location) and <state>.pub.
	if agentDir == "" {
		for _, old := range []string{filepath.Join(dir, "pub"), filepath.Clean(dir) + ".pub"} {
			if st, err := os.Lstat(filepath.Join(old, "agent.sock")); err == nil && st.Mode()&os.ModeSocket != 0 {
				os.Remove(filepath.Join(old, "agent.sock"))
				os.Remove(old) // only if empty
			}
		}
	} else if st, err := os.Lstat(filepath.Join(dir, "pub", "agent.sock")); err == nil && st.Mode()&os.ModeSocket != 0 {
		os.Remove(filepath.Join(dir, "pub", "agent.sock"))
		os.Remove(filepath.Join(dir, "pub"))
	}
	af, err := os.OpenFile(filepath.Join(dir, "audit.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		die(err)
	}
	lg := audit.New(af)
	if old, err := os.ReadFile(filepath.Join(dir, "audit.log")); err == nil && len(old) > 0 {
		if n, err := audit.Verify(old); err != nil {
			die(fmt.Errorf("log altered after %d lines: %w", n, err))
		}
		var last struct{ Hash string }
		ls := bytes.Split(bytes.TrimSpace(old), []byte("\n"))
		json.Unmarshal(ls[len(ls)-1], &last)
		lg.SetPrev(last.Hash)
	}
	e := engine.New(lg)
	e.Unknown = unknown
	core := &admin.Core{Dir: dir, E: e, AgentSockDir: agentDir, Version: version, Revision: buildRevision()}
	if h := p.s["agent-allow-host"]; h != "" {
		core.AgentAllowHosts = strings.Split(h, ",")
	}
	core.AgentRequireScope = p.b["agent-require-scope"]
	if t := p.s["agent-max-ttl"]; t != "" {
		d, err := time.ParseDuration(t)
		if err != nil || d <= 0 || d > 8*time.Hour {
			die(errors.New("--agent-max-ttl: duration between 1s and 8h"))
		}
		core.AgentMaxTTL = d
	}
	if u := p.s["agent-uid"]; u != "" {
		for _, f := range strings.Split(u, ",") {
			n, err := strconv.Atoi(strings.TrimSpace(f))
			if err != nil || n < 0 {
				die(errors.New("--agent-uid: comma-separated list of numeric UIDs"))
			}
			core.AgentUIDs = append(core.AgentUIDs, n)
		}
	}
	execOff, execWhy, err := agentExecMode(p.s["agent-exec"], os.Getuid(), core.AgentUIDs, agentDir != "")
	if err != nil {
		die(err)
	}
	core.AgentExecOff = execOff
	fmt.Fprintf(os.Stderr, "consigne: agent-lane exec/fill %s (%s)\n", map[bool]string{true: "OFF", false: "ON"}[execOff], execWhy)
	if al := p.s["auto-lock"]; al != "" {
		d, err := time.ParseDuration(al)
		if err != nil {
			die(fmt.Errorf("--auto-lock : %v", err))
		}
		core.AutoLock = d
	}
	if bd := p.s["backup-dir"]; bd != "" {
		abs, err := filepath.Abs(bd)
		if err != nil {
			die(err)
		}
		if err := os.MkdirAll(abs, 0o700); err != nil {
			die(err)
		}
		if st, err := os.Stat(abs); err != nil || !st.IsDir() || st.Mode().Perm()&0o077 != 0 {
			die(fmt.Errorf("--backup-dir %s must be a directory with mode 0700 (chmod 700 it)", abs))
		}
		core.BackupDir = abs
		if n := p.s["backup-keep"]; n != "" {
			k, err := strconv.Atoi(n)
			if err != nil || k < 0 {
				die(errors.New("--backup-keep: number of backups kept (0 = all)"))
			}
			core.BackupKeep = k
		} else {
			core.BackupKeep = 30
		}
		core.StartBackups()
		defer core.StopBackups()
	}
	if f := p.s["passphrase-file"]; f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			die(err)
		}
		if err := core.Unlock(bytes.TrimRight(b, "\r\n")); err != nil {
			die(err)
		}
	}
	l, err := net.Listen("tcp", listen)
	if err != nil {
		die(err)
	}
	// Bound before anything is written to the state, so that a port that cannot be used leaves nothing behind.
	var rl net.Listener
	if remote := p.s["listen-remote"]; remote != "" {
		if rl, err = net.Listen("tcp", remote); err != nil {
			die(err)
		}
	}
	core.Listen = l.Addr().String()
	os.WriteFile(filepath.Join(dir, "serve.json"), []byte(fmt.Sprintf(`{"listen":%q,"pid":%d}`, core.Listen, os.Getpid())), 0o600)
	sl, err := core.ServeSocket()
	if err != nil {
		die(err)
	}
	al, err := core.ServeAgentSocket()
	if err != nil {
		die(err)
	}
	var pl net.Listener
	if agentDir != "" {
		if pl, err = core.ServePublicAgentSocket(); err != nil {
			die(fmt.Errorf("public socket: %w (choose a directory with --agent-sock-dir)", err))
		}
	}
	bl, err := serveBrowser(core, p)
	if err != nil {
		die(err)
	}
	cl, err := serveConsole(core, p)
	if err != nil {
		die(err)
	}
	local := &proxy.Handler{E: e}
	srv := proxy.NewServer(local)
	// No connection cap here: a CONNECT tunnel holds its connection for as long as it lives.
	go srv.Serve(proxy.PeekListener(l))
	var remote *proxy.Handler
	if rl != nil {
		remote = &proxy.Handler{E: e, RelayOnly: true}
		go proxy.NewServer(remote).Serve(proxy.PeekListener(proxy.Listen(rl)))
		fmt.Fprintf(os.Stderr, "consigne: remote listener %s serves only /relay/<route>/… (a valid session is still required; no TLS here: put it behind a TLS terminator)\n", rl.Addr())
	}
	fmt.Fprintf(os.Stderr, "consigne %s: proxy %s, API %s (%s)\n", version, core.Listen, core.SockPath(), map[bool]string{true: "unlocked", false: "LOCKED — consigne unlock"}[core.Unlocked()])
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	if bl != nil {
		bl.Close()
	}
	if cl != nil {
		cl.Close()
		os.Remove(p.s["console-sock"])
	}
	core.Lock() // wipes the values before exiting
	sl.Close()
	al.Close()
	if pl != nil {
		pl.Close()
		os.Remove(core.PublicSockPath())
	}
	srv.Close()
	local.FlushRefusals()
	if remote != nil {
		remote.FlushRefusals()
	}
	os.Remove(core.SockPath())
	os.Remove(core.AgentSockPath())
	os.Remove(filepath.Join(dir, "serve.json"))
}

// agentExecMode computes the effective serve --agent-exec mode (true = off) and the reason to print at startup.
// flag is the raw option value ("", "on" or "off"); publicSocket is true when the 0666 public socket is enabled.
func agentExecMode(flag string, daemonUID int, agentUIDs []int, publicSocket bool) (bool, string, error) {
	switch flag {
	case "off":
		return true, "--agent-exec off", nil
	case "on":
		return false, "--agent-exec on", nil
	case "":
		if admin.DefaultAgentExecOff(daemonUID, agentUIDs, publicSocket) {
			return true, "default: public socket without --agent-uid, or an --agent-uid differs from the daemon's UID", nil
		}
		return false, "default: single-user setup", nil
	}
	return false, "", errors.New("--agent-exec: off or on")
}

func serveBrowser(core *admin.Core, p *parsed) (net.Listener, error) {
	path, keyPath, uidArg := p.s["browser-sock"], p.s["browser-verify-key"], p.s["browser-uid"]
	if path == "" && keyPath == "" && uidArg == "" {
		return nil, nil
	}
	uid, err := strconv.Atoi(uidArg)
	if err != nil || path == "" || keyPath == "" || uid < 0 {
		return nil, errors.New("options --browser-sock, --browser-verify-key and --browser-uid are required together")
	}
	encoded, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("reading the browser verification key: %w", err)
	}
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil {
		return nil, errors.New("browser verification key unreadable")
	}
	parsedKey, err := x509.ParsePKIXPublicKey(der)
	key, ok := parsedKey.(ed25519.PublicKey)
	if err != nil || !ok {
		return nil, errors.New("Ed25519 browser verification key required")
	}
	return core.ServeBrowserSocket(path, key, uid)
}

func serveConsole(core *admin.Core, p *parsed) (net.Listener, error) {
	path, uidArg := p.s["console-sock"], p.s["console-uid"]
	if path == "" && uidArg == "" {
		return nil, nil
	}
	uid, err := strconv.Atoi(uidArg)
	if err != nil || path == "" || uid < 0 {
		return nil, errors.New("options --console-sock and --console-uid are required together")
	}
	return core.ServeConsoleSocket(path, uid)
}

// ---------- local API client ----------

// agentMode: calls go through agent.sock (agent path: run, exec, fill only) instead of admin.sock.
var agentMode bool
var agentSockPath string

var errNoSock = errors.New("no agent.sock found")

// resolveAgentSock: CONSIGNE_AGENT_SOCK, otherwise <state>/agent.sock (private), otherwise <state>.pub/agent.sock (public). A socket whose
// owner or parent directories are not trusted is NEVER used: error, no fallback. Only the explicit
// option CONSIGNE_TRUST_SOCK=1 (development) skips the check, with a warning.
func resolveAgentSock(dir string) (string, error) {
	trust := os.Getenv("CONSIGNE_TRUST_SOCK") == "1"
	check := func(c string) error {
		if trust {
			fmt.Fprintf(os.Stderr, "consigne: warning, CONSIGNE_TRUST_SOCK=1: socket %s not checked\n", c)
			return nil
		}
		return trustSock(c, dir)
	}
	if s := os.Getenv("CONSIGNE_AGENT_SOCK"); s != "" {
		if err := check(s); err != nil {
			return "", fmt.Errorf("CONSIGNE_AGENT_SOCK refused (%v)", err)
		}
		fmt.Fprintf(os.Stderr, "consigne: warning, agent socket forced by CONSIGNE_AGENT_SOCK=%s\n", s)
		return s, nil
	}
	var why []string
	for _, c := range []string{filepath.Join(dir, "agent.sock"), filepath.Join(filepath.Clean(dir)+".pub", "agent.sock")} {
		if _, err := os.Lstat(c); err != nil {
			continue
		}
		if err := check(c); err != nil {
			why = append(why, fmt.Sprintf("%s discarded (%v)", c, err))
			continue
		}
		return c, nil
	}
	if len(why) > 0 {
		return "", errors.New("no trusted socket: " + strings.Join(why, "; ") + " (development: CONSIGNE_TRUST_SOCK=1)")
	}
	return "", errNoSock
}

// agentSockFor: like resolveAgentSock, fatal if no socket is trusted.
func agentSockFor(dir string) string {
	p, err := resolveAgentSock(dir)
	if err != nil {
		die(err)
	}
	return p
}

// trustSock: the socket is a real socket (not a link), belongs to the calling user, to root or to the owner of the
// state directory (the daemon's user); its parent directories are writable neither by the group nor by others
// (except sticky with a trusted owner) and belong to root, to the caller or to the socket's owner.
func trustSock(path, stateDir string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSocket == 0 {
		return errors.New("not a socket (or symbolic link)")
	}
	owner, ok := ownerOf(st)
	if !ok {
		return errors.New("owner unreadable")
	}
	trusted := map[int]bool{0: true, os.Getuid(): true}
	if u, err := strconv.Atoi(os.Getenv("CONSIGNE_DAEMON_UID")); err == nil {
		trusted[u] = true
	}
	if ds, err := os.Stat(stateDir); err == nil {
		if u, ok := ownerOf(ds); ok {
			trusted[u] = true
		}
	}
	if !trusted[owner] {
		return fmt.Errorf("unexpected owner uid=%d (expected: the daemon's user, root or you; CONSIGNE_DAEMON_UID=N to add one)", owner)
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return err
	}
	for d := parent; ; d = filepath.Dir(d) {
		ds, err := os.Stat(d)
		if err != nil {
			return err
		}
		u, _ := ownerOf(ds)
		if !(u == 0 || u == os.Getuid() || u == owner) {
			return fmt.Errorf("directory %s belongs to uid=%d", d, u)
		}
		if ds.Mode().Perm()&0o022 != 0 && !(ds.Mode()&os.ModeSticky != 0 && (u == 0 || u == owner)) {
			return fmt.Errorf("directory %s writable by others", d)
		}
		if filepath.Dir(d) == d {
			break
		}
	}
	return nil
}

func ownerOf(st os.FileInfo) (int, bool) {
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(s.Uid), true
}

// pickTransport chooses the path: --agent or CONSIGNE_AGENT_SOCK force it; otherwise admin.sock, and agent.sock if
// admin.sock is inaccessible (another user) while agent.sock exists. Administration does not exist on the agent side.
func pickTransport(p *parsed, cmd string) {
	if p.b["system"] {
		return
	}
	dir := p.dir()
	want := p.b["agent"] || cmd == "request-access" || os.Getenv("CONSIGNE_AGENT_SOCK") != "" // requests are made on the agent lane
	if !want {
		c, err := net.DialTimeout("unix", filepath.Join(dir, "admin.sock"), 2*time.Second)
		if err == nil {
			c.Close()
		} else if errors.Is(err, os.ErrPermission) {
			if _, rerr := resolveAgentSock(dir); rerr == nil {
				want = true // admin.sock belongs to another user: take the agent path
			} else if !errors.Is(rerr, errNoSock) {
				die(rerr) // a socket exists but is not trusted: we do not silently take another one
			}
		}
	}
	if !want {
		return
	}
	if cmd != "run" && cmd != "exec" && cmd != "fill" && cmd != "request-access" {
		die(fmt.Errorf("%s: administration command, unavailable through agent.sock (the agent path only allows run, exec, fill and request-access)", cmd))
	}
	agentMode, agentSockPath = true, agentSockFor(dir)
	if os.Getenv("CONSIGNE_AGENT_SOCK") == "" {
		fmt.Fprintf(os.Stderr, "consigne: agent path (%s)\n", agentSockPath)
	}
}

func apiClient(dir string) *http.Client {
	return &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		if agentMode {
			return (&net.Dialer{}).DialContext(ctx, "unix", agentSockPath)
		}
		return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(dir, "admin.sock"))
	}}}
}

// agentBackend: restricted agent API (agent.sock); the MCP server's only access to the daemon.
// The socket is resolved once and reused (so the lane reported and the socket dialed are the same, and the
// CONSIGNE_AGENT_SOCK / CONSIGNE_TRUST_SOCK warning prints once); a failed dial forgets it so a restarted daemon is found.
type agentBackend struct {
	dir  string
	mu   sync.Mutex
	sock string
	lane string
	last string // last resolve error reported on stderr (not repeated)
}

func newAgentBackend(dir string) *agentBackend { return &agentBackend{dir: dir} }

// resolve returns the socket and its lane: "agent" if it is the private socket directly in the state directory, "public"
// otherwise. No socket at all: errNoSock. Any other error (trust check failed...) is returned as is.
func (b *agentBackend) resolve() (string, string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sock != "" {
		return b.sock, b.lane, nil
	}
	p, err := resolveAgentSock(b.dir)
	if err != nil {
		if !errors.Is(err, errNoSock) && err.Error() != b.last {
			b.last = err.Error()
			fmt.Fprintf(os.Stderr, "consigne mcp : agent socket not usable: %v\n", err)
		}
		return "", "", err
	}
	b.last = ""
	b.sock, b.lane = p, mcp.LanePublic
	if filepath.Clean(filepath.Dir(p)) == filepath.Clean(b.dir) {
		b.lane = mcp.LaneAgent
	}
	return b.sock, b.lane, nil
}

// Lane fails closed: only a trusted socket directly in the state directory is the agent lane. A trust failure or any
// other resolve error gives "public"; only "no socket yet" gives "agent" (tools then report "broker unreachable").
func (b *agentBackend) Lane() string {
	_, lane, err := b.resolve()
	switch {
	case err == nil:
		return lane
	case errors.Is(err, errNoSock):
		return mcp.LaneAgent
	}
	return mcp.LanePublic
}

func (b *agentBackend) Do(method, path string, body []byte) (int, []byte, error) {
	sock, _, err := b.resolve()
	if err != nil {
		if errors.Is(err, errNoSock) {
			return 0, nil, err // reported by the tool as "broker unreachable", never fatal
		}
		return 0, nil, fmt.Errorf("%w", mcp.ErrSocketUntrusted)
	}
	cl := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
	req, _ := http.NewRequest(method, "http://consigne"+path, bytes.NewReader(body))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := cl.Do(req)
	if err != nil {
		b.mu.Lock()
		b.sock = "" // forget it: the daemon may have restarted
		b.mu.Unlock()
		return 0, nil, err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, out, nil
}

func callQuiet(dir, method, path string) (int, []byte) {
	return callRaw(dir, method, path, nil, nil, false)
}

func callRaw(dir, method, path string, hdr map[string]string, body []byte, fatal bool) (int, []byte) {
	req, _ := http.NewRequest(method, "http://consigne"+path, bytes.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := apiClient(dir).Do(req)
	if err != nil {
		if fatal {
			if dir == systemState && !agentMode {
				die(fmt.Errorf("system service unreachable: %v; check launchctl print system/dev.agentproto.consigne and run the administration command under the service account", err))
			}
			die(fmt.Errorf("daemon unreachable (consigne serve --state %s ?): %v", dir, err))
		}
		return 0, nil
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func call(dir, method, path string, hdr map[string]string, body []byte) (int, []byte) {
	return callRaw(dir, method, path, hdr, body, true)
}

func apiErr(code int, b []byte) {
	var e struct{ Error string }
	json.Unmarshal(b, &e)
	if e.Error == "" {
		e.Error = strings.TrimSpace(string(b))
	}
	die(fmt.Errorf("%s (HTTP %d)", e.Error, code))
}

// parseLocations: --location header:NAME:bearer|basic|raw|userraw[:user] (repeatable).
func parseLocations(locs []string) []model.Location {
	var out []model.Location
	for _, l := range locs {
		q := strings.Split(l, ":")
		if len(q) < 3 || q[0] != "header" || !has([]string{"bearer", "basic", "raw", "userraw"}, q[2]) {
			die(errors.New("--location header:NAME:bearer|basic|raw|userraw[:user]"))
		}
		loc := model.Location{Type: "header", Name: q[1], Scheme: q[2]}
		if len(q) > 3 {
			loc.User = q[3]
		}
		if err := profiles.ValidLocation(loc); err != nil {
			die(err)
		}
		out = append(out, loc)
	}
	return out
}

func ruleFrom(p *parsed) (model.Rule, *profiles.Profile) {
	var rule model.Rule
	var prof *profiles.Profile
	if name := p.s["profile"]; name != "" {
		pr, ok := profiles.GetIn(p.dir(), name)
		if !ok {
			die(fmt.Errorf("unknown profile %q: %s (consigne profiles)", name, strings.Join(profiles.NamesIn(p.dir()), ", ")))
		}
		prof, rule = &pr, pr.Rule()
	}
	if o := p.m["origin"]; len(o) > 0 {
		rule.AllowedOrigins = o
	}
	if len(rule.AllowedOrigins) == 0 {
		die(errors.New("--origin URL or --profile required (e.g. --profile anthropic, or --origin https://api.example.com)"))
	}
	if locs := p.m["location"]; len(locs) > 0 {
		rule.Locations = parseLocations(locs)
	} else if len(rule.Locations) == 0 && (prof == nil || prof.Sign == "") {
		rule.Locations = []model.Location{{Type: "header", Name: "authorization", Scheme: "bearer"}}
	}
	if u := p.s["user"]; u != "" {
		for i := range rule.Locations {
			if rule.Locations[i].Scheme == "userraw" || rule.Locations[i].Scheme == "basic" {
				rule.Locations[i].User = u
			}
		}
	}
	if v := p.m["path-prefix"]; len(v) > 0 {
		rule.PathPrefixes = v
	}
	switch {
	case len(p.m["method"]) > 0:
		rule.Methods = p.m["method"]
	case p.b["allow-write"]:
		rule.Methods = nil // all methods
	case p.b["read-only"]:
		rule.Methods = []string{"GET", "HEAD"}
	case prof == nil:
		rule.Methods = []string{"GET", "HEAD", "OPTIONS"} // read-only by default
	}
	rule.MaxOccurrences = 1
	rule.AllowPrivate = p.b["allow-private"]
	rule.AllowShort = p.b["allow-short"]
	rule.ExecAllow = normalizeExecAllow(p.m["exec-allow"], p.b["exec-pin"])
	rule.ExecArgv = p.b["exec-argv"]
	rule.FillAllowHosts = p.m["fill-allow-host"]
	rule.FillFieldTypes = p.m["fill-field-types"]
	rule.FillCDP = p.m["fill-cdp"]
	rule.FillCDPAny = p.b["fill-cdp-any"]
	if prof != nil && prof.Source == profiles.SourceUser {
		if _, builtin := profiles.Get(prof.Name); builtin {
			fmt.Fprintf(os.Stderr, "WARNING: profile %q is a user OVERRIDE of the built-in profile (origins: %s)\n", prof.Name, strings.Join(prof.Origins, ", "))
		}
	}
	return rule, prof
}

// readValue reads the value: one line (simple secret) or one line per part (signing profile), without terminal echo.
func readValue(prof *profiles.Profile) []byte {
	if prof == nil || prof.Sign == "" {
		return readSecret("Secret value (not displayed): ")
	}
	var parts []string
	if isTTY(os.Stdin) {
		for _, d := range prof.Parts {
			v := string(readSecret(d.Name + " — " + d.Desc + " (not displayed): "))
			if v == "" && d.Optional {
				break
			}
			parts = append(parts, v)
		}
	} else {
		in, _ := io.ReadAll(io.LimitReader(os.Stdin, 64<<10))
		lines := strings.Split(strings.TrimRight(string(in), "\r\n"), "\n")
		if len(lines) == 1 {
			lines = strings.Split(lines[0], ":") // "a:b:c" on a single line
		}
		for _, l := range lines {
			if l = strings.TrimRight(l, "\r"); l != "" {
				parts = append(parts, l)
			}
		}
	}
	return []byte(strings.Join(parts, ":"))
}

func rightsOf(methods []string) string {
	if len(methods) == 0 {
		return "everything (writes included)"
	}
	for _, m := range methods {
		if !has([]string{"GET", "HEAD", "OPTIONS"}, m) {
			return strings.Join(methods, "+")
		}
	}
	return "lecture seule"
}

func table(rows [][]string) {
	w := make([]int, 8)
	for _, r := range rows {
		for i, c := range r {
			if n := len([]rune(c)); n > w[i] {
				w[i] = n
			}
		}
	}
	for _, r := range rows {
		for i, c := range r {
			fmt.Printf("%-*s  ", w[i], c)
		}
		fmt.Println()
	}
}

func client(cmd string, args []string) {
	addSpec := spec{strs: []string{"env", "sealed-file", "profile", "user", "note"}, multis: []string{"origin", "location", "path-prefix", "method", "exec-allow", "fill-allow-host", "fill-field-types", "fill-cdp"}, bools: []string{"allow-write", "allow-private", "read-only", "allow-short", "exec-argv", "exec-pin", "fill-cdp-any", "json"}}
	var p *parsed
	switch cmd {
	case "add":
		addSpec.strs = append(addSpec.strs, "account", "site", "principal", "instance", "access", "submit")
		p = parse(cmd, args, withBools(addSpec, "browser", "system"))
	case "import":
		p = parse(cmd, args, withBools(addSpec, "system"))
	case "list":
		p = parse(cmd, args, spec{multis: []string{"space"}, bools: []string{"json", "browser", "system"}})
	case "rotate", "rm":
		p = parse(cmd, args, spec{bools: []string{"json", "browser", "system"}})
	case "update":
		p = parse(cmd, args, spec{strs: []string{"user", "access", "note"}, multis: []string{"origin", "location", "path-prefix", "method", "exec-allow", "fill-allow-host", "fill-field-types", "fill-cdp"}, bools: []string{"allow-write", "allow-private", "deny-private", "read-only", "allow-short", "deny-short", "exec-argv", "no-exec-argv", "exec-pin", "fill-cdp-any", "no-fill-cdp-any", "clear-exec-allow", "clear-fill", "clear-note", "widen", "json", "browser", "system"}})
	case "exec":
		p = parse(cmd, args, spec{strs: []string{"stdin-secret", "timeout"}, multis: []string{"secret"}, bools: []string{"stdin-newline", "json"}})
	case "fill":
		p = parse(cmd, args, spec{strs: []string{"secret", "cdp", "selector", "page-url-prefix"}, bools: []string{"json"}})
	case "unlock":
		p = parse(cmd, args, spec{strs: []string{"passphrase-file"}, bools: []string{"system"}})
	case "log":
		p = parse(cmd, args, spec{strs: []string{"n"}, bools: []string{"system"}})
	case "requests":
		p = parse(cmd, args, spec{bools: []string{"all", "json"}, strs: []string{"status"}})
	case "approve", "deny":
		p = parse(cmd, args, spec{strs: []string{"note"}, bools: []string{"json"}})
	case "space":
		p = parse(cmd, args, spec{strs: []string{"policy"}, multis: []string{"allowed-host"}, bools: []string{"clear-allowed-hosts", "json"}})
	case "grant":
		p = parse(cmd, args, spec{strs: []string{"label", "ttl", "uid"}, bools: []string{"json"}})
	case "revoke-grant":
		p = parse(cmd, args, spec{strs: []string{"space", "label"}, bools: []string{"json"}})
	case "request-access":
		p = parse(cmd, args, spec{strs: []string{"space", "label", "reason", "ttl"}, bools: []string{"json"}})
	default:
		p = parse(cmd, args, spec{bools: []string{"json", "system"}})
	}
	if p.b["system"] && (runtime.GOOS != "darwin" || p.s["state"] != "" || p.b["agent"]) {
		die(errors.New("--system targets the macOS service and excludes --state and --agent"))
	}
	if (cmd == "add" || cmd == "update") && !p.b["browser"] {
		for _, key := range []string{"account", "site", "principal", "instance", "access", "submit"} {
			if _, provided := p.s[key]; provided {
				die(fmt.Errorf("--%s requires --browser", key))
			}
		}
	}
	pickTransport(p, cmd)
	dir := p.dir()
	if p.b["browser"] {
		if err := browserCredential(cmd, p, dir); err != nil {
			die(err)
		}
		return
	}
	switch cmd {
	case "status":
		c, b := call(dir, "GET", "/v1/status", nil, nil)
		if c != 200 {
			apiErr(c, b)
		}
		if p.wantJSON() {
			fmt.Print(string(b))
			return
		}
		var st struct {
			Locked   bool   `json:"locked"`
			Secrets  int    `json:"secrets"`
			Sessions int    `json:"sessions"`
			Listen   string `json:"listen"`
			Unknown  string `json:"unknown_hosts"`
			Version  string `json:"version"`
			Revision string `json:"revision"`
		}
		json.Unmarshal(b, &st)
		state := "UNLOCKED"
		if st.Locked {
			state = "LOCKED"
		}
		fmt.Printf("vault: %s\nsecrets: %d   sessions: %d\nproxy: %s   hosts without a rule (global): %s\n", state, st.Secrets, st.Sessions, st.Listen, st.Unknown)
		if st.Version != "" {
			fmt.Printf("service : %s %s\n", st.Version, st.Revision)
		}
	case "list":
		if len(p.pos) > 1 {
			die(errors.New("list [PREFIX]   (e.g. list stripe/)"))
		}
		prefix := ""
		if len(p.pos) == 1 {
			prefix = p.pos[0]
		}
		q := "/v1/secrets?prefix=" + url.QueryEscape(prefix)
		for _, sp := range p.m["space"] {
			q += "&space=" + url.QueryEscape(sp)
		}
		c, b := call(dir, "GET", q, nil, nil)
		if c != 200 {
			apiErr(c, b)
		}
		if p.wantJSON() {
			fmt.Print(string(b))
			return
		}
		var ms []model.SecretMeta
		json.Unmarshal(b, &ms)
		rows := [][]string{{"NAME", "SPACE", "PROFILE", "VARIABLES", "ORIGINS", "RIGHTS"}}
		for _, m := range ms {
			rights := rightsOf(m.Rule.Methods) + extrasOf(m.Rule)
			vars := m.EnvVar
			if len(m.Parts) > 0 {
				vars = ""
				for _, pt := range m.Parts {
					vars += pt.EnvVar + " "
				}
				vars = strings.TrimSpace(vars)
				rights += " · signature " + m.Sign
			}
			prof := m.Profile
			if prof == "" {
				prof = "-"
			}
			rows = append(rows, []string{m.Name, model.SpaceOf(m.Name), prof, vars, strings.Join(m.Rule.AllowedOrigins, ","), rights})
		}
		table(rows)
	case "spaces":
		c, b := call(dir, "GET", "/v1/spaces", nil, nil)
		if c != 200 {
			apiErr(c, b)
		}
		if p.wantJSON() {
			fmt.Print(string(b))
			return
		}
		var sp []struct {
			Space   string `json:"space"`
			Secrets int    `json:"secrets"`
			Policy  string `json:"policy"`
		}
		json.Unmarshal(b, &sp)
		rows := [][]string{{"SPACE", "SECRETS", "POLICY"}}
		for _, x := range sp {
			rows = append(rows, []string{x.Space, strconv.Itoa(x.Secrets), x.Policy})
		}
		table(rows)
	case "requests":
		st := p.s["status"]
		if st == "" && p.b["all"] {
			st = "all"
		} else if st == "" {
			st = "pending"
		}
		c, b := call(dir, "GET", "/v1/requests?status="+url.QueryEscape(st), nil, nil)
		if c != 200 {
			apiErr(c, b)
		}
		if p.wantJSON() {
			fmt.Print(string(b))
			return
		}
		var rs []struct {
			ID, Secret, Space, Label, TTL, Reason, Status, Created, Client string
			Methods, PathPrefixes                                          []string `json:"-"`
		}
		json.Unmarshal(b, &rs)
		var full []map[string]any
		json.Unmarshal(b, &full)
		if len(rs) == 0 {
			fmt.Println("no request", map[string]string{"pending": "pending", "all": ""}[st])
			return
		}
		rows := [][]string{{"ID", "SECRET/SPACE", "REQUEST", "STATUS", "REASON (agent text, untrusted)"}}
		for i, r := range rs {
			var what []string
			for _, k := range []string{"methods", "path_prefixes"} {
				if l, ok := full[i][k].([]any); ok {
					for _, x := range l {
						what = append(what, fmt.Sprint(x))
					}
				}
			}
			reason := r.Reason
			if len([]rune(reason)) > 70 {
				reason = string([]rune(reason)[:70]) + "…"
			}
			target, want := r.Secret, "+"+strings.Join(what, " +")
			if r.Space != "" {
				target, want = r.Space+" (space)", "grant for label "+strconv.Quote(r.Label)+", "+r.TTL
			}
			rows = append(rows, []string{r.ID, target, want, r.Status, reason})
		}
		table(rows)
		fmt.Println("\nconsigne approve ID  |  consigne deny ID")
	case "approve", "deny":
		if len(p.pos) != 1 {
			die(fmt.Errorf("%s ID", cmd))
		}
		c, b := call(dir, "POST", "/v1/requests/"+url.PathEscape(p.pos[0])+"/"+cmd, nil, []byte(p.s["note"]))
		if c != 200 {
			apiErr(c, b)
		}
		if p.wantJSON() {
			fmt.Print(string(b))
			return
		}
		verb := map[string]string{"approve": "approved: the secret's rule is extended, or the space grant issued", "deny": "refused"}[cmd]
		fmt.Printf("request %s %s\n", p.pos[0], verb)
	case "space":
		spaceCmd(p, dir)
	case "grant":
		if len(p.pos) != 1 || p.s["label"] == "" {
			die(errors.New("grant S --label L [--ttl 1h]"))
		}
		ttl := p.s["ttl"]
		if ttl == "" {
			ttl = "1h"
		}
		gb := map[string]any{"space": p.pos[0], "label": p.s["label"], "ttl": ttl}
		if u := p.s["uid"]; u != "" {
			n, err := strconv.Atoi(u)
			if err != nil || n < 0 {
				die(errors.New("--uid: numeric user ID"))
			}
			gb["uid"] = n
		}
		body, _ := json.Marshal(gb)
		c, b := call(dir, "POST", "/v1/grants", map[string]string{"Content-Type": "application/json"}, body)
		if c != 200 {
			apiErr(c, b)
		}
		if p.wantJSON() {
			fmt.Print(string(b))
			return
		}
		var g struct{ ID, Space, Label, Expires string }
		json.Unmarshal(b, &g)
		fmt.Printf("grant %s: space %s, label %q, until %s\n", g.ID, g.Space, g.Label, g.Expires)
	case "grants":
		c, b := call(dir, "GET", "/v1/grants", nil, nil)
		if c != 200 {
			apiErr(c, b)
		}
		if p.wantJSON() {
			fmt.Print(string(b))
			return
		}
		var gs []struct{ ID, Space, Label, Expires, Via string }
		json.Unmarshal(b, &gs)
		if len(gs) == 0 {
			fmt.Println("no active grant")
			return
		}
		rows := [][]string{{"ID", "SPACE", "LABEL", "EXPIRES", "VIA"}}
		for _, g := range gs {
			rows = append(rows, []string{g.ID, g.Space, g.Label, g.Expires, g.Via})
		}
		table(rows)
	case "revoke-grant":
		body := map[string]string{"space": p.s["space"], "label": p.s["label"]}
		if len(p.pos) == 1 {
			body["id"] = p.pos[0]
		} else if len(p.pos) > 1 || p.s["space"] == "" {
			die(errors.New("revoke-grant ID  |  revoke-grant --space S [--label L]"))
		}
		raw, _ := json.Marshal(body)
		c, b := call(dir, "POST", "/v1/grants/revoke", map[string]string{"Content-Type": "application/json"}, raw)
		if c != 200 {
			apiErr(c, b)
		}
		if p.wantJSON() {
			fmt.Print(string(b))
			return
		}
		var r struct{ Revoked int }
		json.Unmarshal(b, &r)
		fmt.Printf("%d grant(s) revoked: sessions already open lose access at their next request\n", r.Revoked)
	case "request-access":
		if p.s["space"] == "" || p.s["label"] == "" || p.s["reason"] == "" {
			die(errors.New("request-access --space S --label L --reason TEXT [--ttl 1h]   (L: the label your session will use)"))
		}
		in := map[string]string{"space": p.s["space"], "label": p.s["label"], "reason": p.s["reason"], "ttl": p.s["ttl"], "client": "cli"}
		if agentMode { // the public socket refuses unknown fields; the peer is recorded by the daemon
			delete(in, "client")
		}
		raw, _ := json.Marshal(in)
		c, b := call(dir, "POST", "/v1/requests", map[string]string{"Content-Type": "application/json"}, raw)
		if c != 200 {
			apiErr(c, b)
		}
		if p.wantJSON() {
			fmt.Print(string(b))
			return
		}
		var r struct{ ID, Space, Label, TTL string }
		json.Unmarshal(b, &r)
		fmt.Printf("request %s pending: grant of %s for label %q during %s; the user decides with: consigne approve %s\n", r.ID, r.Space, r.Label, r.TTL, r.ID)
	case "lock":
		c, b := call(dir, "POST", "/v1/lock", nil, nil)
		if c != 200 {
			apiErr(c, b)
		}
		fmt.Println("vault locked: values wiped from memory")
	case "unlock":
		pass := passphrase(p)
		c, b := call(dir, "POST", "/v1/unlock", nil, pass)
		for i := range pass {
			pass[i] = 0
		}
		if c != 200 {
			apiErr(c, b)
		}
		fmt.Println("vault unlocked")
	case "log":
		n := p.s["n"]
		_, b := call(dir, "GET", "/v1/log?n="+url.QueryEscape(n), nil, nil)
		fmt.Print(string(b))
	case "verify-log":
		b, err := os.ReadFile(filepath.Join(dir, "audit.log"))
		if err != nil {
			die(err)
		}
		n, err := audit.Verify(b)
		if err != nil {
			die(fmt.Errorf("chain broken after %d lines", n))
		}
		fmt.Printf("log intact: %d lines\n", n)
	case "rm":
		if len(p.pos) != 1 {
			die(errors.New("rm NOM"))
		}
		c, b := call(dir, "DELETE", "/v1/secrets/"+url.PathEscape(p.pos[0]), nil, nil)
		if c != 200 {
			apiErr(c, b)
		}
		fmt.Println("secret removed:", p.pos[0])
	case "update":
		updateSecret(p)
	case "exec":
		execSecret(p)
	case "fill":
		fillSecret(p)
	case "rotate":
		rotateSecret(p)
	case "rename":
		if len(p.pos) != 2 {
			die(errors.New("rename OLD NEW"))
		}
		c, b := call(dir, "POST", "/v1/secrets/"+url.PathEscape(p.pos[0])+"/rename?to="+url.QueryEscape(p.pos[1]), nil, nil)
		if c != 200 {
			apiErr(c, b)
		}
		if p.wantJSON() {
			fmt.Print(string(b))
			return
		}
		fmt.Printf("secret renamed: %s -> %s (value, rule and fake token unchanged)\n", p.pos[0], p.pos[1])
	case "seal-key":
		c, b := call(dir, "GET", "/v1/seal-key", nil, nil)
		if c != 200 {
			apiErr(c, b)
		}
		if p.wantJSON() {
			fmt.Print(string(b))
			return
		}
		var k struct{ PublicKey, KeyId, Alg string }
		json.Unmarshal(b, &k)
		fmt.Printf("sealing public key (give it to whoever sends you a secret):\n%s\nidentifier: %s   algorithm: %s\n", k.PublicKey, k.KeyId, k.Alg)
	case "add", "import":
		if len(p.pos) != 1 {
			die(fmt.Errorf("%s NOM --origin URL [options]", cmd))
		}
		name := p.pos[0]
		rule, prof := ruleFrom(p)
		rj, _ := json.Marshal(rule)
		hdr := map[string]string{"X-Rule": base64.StdEncoding.EncodeToString(rj), "X-Env": p.s["env"], "X-Profile": p.s["profile"], "X-Note": base64.StdEncoding.EncodeToString([]byte(p.s["note"]))}
		var c int
		var b []byte
		if cmd == "add" {
			val := readValue(prof)
			c, b = call(dir, "POST", "/v1/secrets/"+url.PathEscape(name), hdr, val)
			for i := range val {
				val[i] = 0
			}
		} else {
			var in []byte
			var err error
			if f := p.s["sealed-file"]; f != "" {
				in, err = os.ReadFile(f)
			} else {
				in, err = io.ReadAll(os.Stdin)
			}
			if err != nil {
				die(err)
			}
			c, b = call(dir, "POST", "/v1/import/"+url.PathEscape(name), hdr, in)
		}
		if c != 200 {
			apiErr(c, b)
		}
		if p.wantJSON() {
			fmt.Print(string(b))
			return
		}
		var r struct {
			Fake  string
			Parts []model.Part
		}
		json.Unmarshal(b, &r)
		access := "lecture seule (" + strings.Join(rule.Methods, ", ") + ")"
		if len(rule.Methods) == 0 {
			access = "all methods, writes included"
		} else if has(rule.Methods, "POST") || has(rule.Methods, "PUT") || has(rule.Methods, "DELETE") {
			access = "methods " + strings.Join(rule.Methods, ", ")
		}
		fmt.Printf("secret %s stored (%s)\n", name, access)
		if len(r.Parts) > 0 {
			for _, pt := range r.Parts {
				fmt.Printf("  fake %-20s %s   -> $%s\n", pt.Name, pt.Fake[:min(len(pt.Fake), 12)]+"…", pt.EnvVar)
			}
			fmt.Printf("  the signature (%s) is recomputed by the broker with the real keys\n", prof.Sign)
		} else {
			fmt.Printf("  fake token: %s\n", r.Fake)
			env := p.s["env"]
			if env == "" && prof != nil {
				env = prof.Env
			}
			if env != "" {
				fmt.Printf("  the agent receives it in $%s under `consigne run -- …`\n", env)
			}
		}
		fmt.Printf("  allowed origins: %s\n", strings.Join(rule.AllowedOrigins, ", "))
	}
}

// ---------- run ----------

func systemRoots() []byte {
	if runtime.GOOS == "darwin" {
		out, err := exec.Command("/usr/bin/security", "find-certificate", "-a", "-p", "/System/Library/Keychains/SystemRootCertificates.keychain").Output()
		if err == nil && len(out) > 0 {
			return out
		}
	}
	for _, p := range []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"} {
		if b, err := os.ReadFile(p); err == nil {
			return b
		}
	}
	return nil
}

func run(p *parsed) {
	pickTransport(p, "run")
	dir := p.dir()
	if !p.hasSep || len(p.rem) == 0 {
		die(errors.New("run: consigne run [options] -- COMMAND [arguments…]"))
	}
	if len(p.pos) > 0 {
		die(fmt.Errorf("run: unexpected argument %q before \"--\"", p.pos[0]))
	}
	ttl := p.s["ttl"]
	if ttl == "" {
		ttl = "1h"
	}
	cmdline := p.rem
	label := p.s["label"]
	if label == "" {
		label = filepath.Base(cmdline[0])
	}
	closed := !p.b["open"] // closed by default: every host without a rule is refused
	var tmpl []tmplEntry
	var refs []string
	if f, given := p.s["env-template"]; given {
		if f == "" {
			die(errors.New("run: --env-template expects a file name"))
		}
		tmpl = loadTemplate(f)
		refs = templateRefs(tmpl)
	}
	tokens := map[string]string{} // reference -> FAKE token
	secrets := append([]string(nil), p.m["secret"]...)
	var sess struct {
		ID string `json:"session_id"`
	}
	var st struct {
		Locked bool   `json:"locked"`
		Listen string `json:"listen"`
	}
	var capem []byte
	var pairs [][2]string // fake-token variables
	endSession := func() { call(dir, "DELETE", "/v1/sessions/"+sess.ID, nil, nil) }
	bundle := filepath.Join(dir, "ca-bundle.pem")
	if agentMode {
		// Agent path: closed session, limited to the requested secrets; nothing is written in the state directory.
		if p.b["open"] {
			die(errors.New("--open: reserved for administration (not available through agent.sock)"))
		}
		body, _ := json.Marshal(map[string]any{"label": label, "ttl": ttl, "secrets": p.m["secret"], "spaces": p.m["space"], "allow_hosts": p.m["allow-host"], "refs": refs})
		c, rb := call(dir, "POST", "/v1/run/session", map[string]string{"Content-Type": "application/json"}, body)
		if c != 200 {
			if len(refs) > 0 {
				var e struct{ Error string }
				if json.Unmarshal(rb, &e) == nil && e.Error != "" {
					die(fmt.Errorf("%s (HTTP %d)", locateRefError(e.Error, tmpl, refs), c))
				}
			}
			apiErr(c, rb)
		}
		var rr struct {
			SessionID string `json:"session_id"`
			Listen    string `json:"listen"`
			CAPEM     string `json:"ca_pem"`
			Env       []struct{ Name, Value string }
			Tokens    []struct{ Ref, Fake string }
		}
		json.Unmarshal(rb, &rr)
		// The daemon is trusted only insofar as the socket is; we never run what it sends as-is.
		if err := checkRunReply(rr.Listen, rr.CAPEM); err != nil {
			die(fmt.Errorf("daemon response refused: %v", err))
		}
		sess.ID, st.Listen, capem = rr.SessionID, rr.Listen, []byte(rr.CAPEM)
		for _, t := range rr.Tokens {
			if !validToken(t.Fake) {
				endSession()
				die(errors.New("daemon response refused: invalid fake token"))
			}
			tokens[t.Ref] = t.Fake
		}
		for _, e := range rr.Env {
			if err := checkEnvName(e.Name); err != nil {
				die(fmt.Errorf("daemon response refused: %v", err))
			}
			pairs = append(pairs, [2]string{e.Name, e.Value})
		}
		endSession = func() { call(dir, "DELETE", "/v1/run/session/"+sess.ID, nil, nil) }
		td, err := os.MkdirTemp("", "consigne-run-")
		if err != nil {
			endSession()
			die(err)
		}
		defer os.RemoveAll(td)
		bundle = filepath.Join(td, "ca-bundle.pem")
	} else {
		_, sb := call(dir, "GET", "/v1/status", nil, nil)
		json.Unmarshal(sb, &st)
		if st.Locked {
			die(errors.New("vault locked: consigne unlock --state " + dir))
		}
		var metas []model.SecretMeta
		mc, lb := call(dir, "GET", "/v1/secrets", nil, nil)
		if mc != 200 {
			apiErr(mc, lb)
		}
		json.Unmarshal(lb, &metas)
		for _, r := range refs {
			n, fake, err := model.ResolveRefIn(metas, r, p.m["secret"], p.m["space"])
			if err != nil {
				ln, key := refLoc(tmpl, r)
				die(fmt.Errorf("env-template: line %d (%s): %v", ln, key, err))
			}
			if !validToken(fake) {
				die(errors.New("env-template: daemon returned an invalid fake token"))
			}
			tokens[r] = fake
			secrets = append(secrets, n)
		}
		q := "?label=" + url.QueryEscape(label) + "&ttl=" + url.QueryEscape(ttl)
		if closed {
			q += "&closed=1"
		}
		if al := p.m["allow-host"]; len(al) > 0 {
			q += "&allow=" + url.QueryEscape(strings.Join(al, ","))
		}
		if sc := secrets; len(sc) > 0 {
			q += "&secrets=" + url.QueryEscape(strings.Join(sc, ","))
		}
		for _, sp := range p.m["space"] {
			q += "&space=" + url.QueryEscape(sp)
		}
		c, ss := call(dir, "POST", "/v1/sessions"+q, nil, nil)
		json.Unmarshal(ss, &sess)
		if c != 200 || sess.ID == "" {
			apiErr(c, ss)
		}
		only := map[string]bool{}
		for _, n := range secrets {
			only[n] = true
		}
		onlySp := map[string]bool{}
		for _, sp := range p.m["space"] {
			onlySp[sp] = true
		}
		for _, m := range metas {
			if (len(only) > 0 || len(onlySp) > 0) && !only[m.Name] && !onlySp[model.SpaceOf(m.Name)] {
				continue
			}
			if m.EnvVar != "" {
				pairs = append(pairs, [2]string{m.EnvVar, m.Fake})
			}
			for _, pt := range m.Parts {
				if pt.EnvVar != "" {
					pairs = append(pairs, [2]string{pt.EnvVar, pt.Fake})
				}
			}
		}
		_, capem = call(dir, "GET", "/v1/ca.pem", nil, nil)
	}
	os.WriteFile(bundle, append(append(systemRoots(), '\n'), capem...), 0o644)
	proxyURL := fmt.Sprintf("http://session:%s@%s", sess.ID, st.Listen)
	env := os.Environ()
	set := func(k, v string) { env = append(env, k+"="+v) }
	if len(tmpl) > 0 {
		// Template first: the proxy and authority variables set below win over a template line of the same name.
		kvs, err := renderTemplate(tmpl, tokens)
		if err == nil {
			// A template line may repeat a variable a secret declares only with the same fake token.
			for _, kv := range kvs {
				for _, pr := range pairs {
					if pr[0] == kv[0] && pr[1] != kv[1] {
						err = fmt.Errorf("variable %s is also declared by a secret of the session with another token", kv[0])
					}
				}
			}
		}
		if err != nil {
			endSession()
			if agentMode {
				os.RemoveAll(filepath.Dir(bundle)) // die exits without running the deferred cleanup
			}
			die(fmt.Errorf("env-template: %v", err))
		}
		for _, kv := range kvs {
			set(kv[0], kv[1])
		}
	}
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY"} {
		set(k, proxyURL)
	}
	set("NO_PROXY", "")
	set("no_proxy", "")
	for _, k := range []string{"SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "AWS_CA_BUNDLE", "DENO_CERT", "GIT_SSL_CAINFO"} {
		set(k, bundle)
	}
	set("CONSIGNE_SESSION", sess.ID)
	set("CONSIGNE_RELAY", "http://"+st.Listen+"/relay")
	var exposed []string
	for _, kv := range pairs {
		set(kv[0], kv[1])
		exposed = append(exposed, "$"+kv[0])
	}
	sort.Strings(exposed)
	if !p.b["quiet"] {
		mode := "CLOSED (hosts without a rule refused)"
		if !closed {
			mode = "open (hosts without a rule relayed without decryption)"
		}
		fmt.Fprintf(os.Stderr, "consigne: session %s \"%s\" %s\n", sess.ID, label, mode)
		if len(exposed) > 0 {
			fmt.Fprintf(os.Stderr, "  fake tokens in: %s\n", strings.Join(exposed, " "))
		}
		if al := p.m["allow-host"]; len(al) > 0 {
			fmt.Fprintf(os.Stderr, "  exceptions : %s\n", strings.Join(al, ", "))
		}
	}
	cmd := exec.Command(cmdline[0], cmdline[1:]...)
	cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = env, os.Stdin, os.Stdout, os.Stderr
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	if err := cmd.Start(); err != nil {
		endSession()
		die(err)
	}
	go func() {
		for s := range sig {
			cmd.Process.Signal(s)
		}
	}()
	err := cmd.Wait()
	endSession() // the session dies with the command
	if ee, ok := err.(*exec.ExitError); ok {
		if agentMode {
			os.RemoveAll(filepath.Dir(bundle)) // os.Exit does not run defers; temporary directory created above
		}
		os.Exit(ee.ExitCode())
	}
}

// spaceCmd: space set|show.
func spaceCmd(p *parsed, dir string) {
	if len(p.pos) != 2 || (p.pos[0] != "set" && p.pos[0] != "show") {
		die(errors.New("space set S [--policy open|approval|deny] [--allowed-host H…] [--clear-allowed-hosts]  |  space show S"))
	}
	name := url.QueryEscape(p.pos[1])
	var c int
	var b []byte
	if p.pos[0] == "show" {
		c, b = call(dir, "GET", "/v1/space?name="+name, nil, nil)
	} else {
		in := map[string]any{}
		if v, ok := p.s["policy"]; ok {
			in["policy"] = v
		}
		if hs := p.m["allowed-host"]; len(hs) > 0 {
			if p.b["clear-allowed-hosts"] {
				die(errors.New("--allowed-host and --clear-allowed-hosts exclude each other"))
			}
			in["allowed_hosts"] = hs
		} else if p.b["clear-allowed-hosts"] {
			in["allowed_hosts"] = []string{}
		}
		raw, _ := json.Marshal(in)
		c, b = call(dir, "PUT", "/v1/space?name="+name, map[string]string{"Content-Type": "application/json"}, raw)
	}
	if c != 200 {
		apiErr(c, b)
	}
	if p.wantJSON() {
		fmt.Print(string(b))
		return
	}
	var v struct {
		Space        string
		Policy       string
		AllowedHosts []string `json:"allowed_hosts"`
		Secrets      int
		Grants       []struct{ ID, Label, Expires string }
	}
	json.Unmarshal(b, &v)
	fmt.Printf("space         : %s\npolicy        : %s\nallowed hosts : %s\nsecrets       : %d\n", v.Space, v.Policy, orDash(strings.Join(v.AllowedHosts, ", ")), v.Secrets)
	for _, g := range v.Grants {
		fmt.Printf("grant         : %s label %q until %s\n", g.ID, g.Label, g.Expires)
	}
	if len(v.Grants) == 0 {
		fmt.Println("grants        : -")
	}
}
