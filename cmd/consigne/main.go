// consigne : cœur du gestionnaire de secrets (coffre, règles, relais, interception, journal). Go, bibliothèque standard seule.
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
	"syscall"
	"time"
)

const version = "0.4.0-b8"
const systemState = "/var/db/consigne"

// testAdapter est posé par adapter_test_api.go (étiquette de compilation « testadapter » uniquement).
var testAdapter func() bool

const usageText = `consigne ` + version + ` — les agents ne voient que des faux jetons ; la vraie clé n'existe que dans le coffre et sur le fil vers l'hôte autorisé.

Démarrer
  init     [--state DIR] [--passphrase-file F]     crée le coffre chiffré et l'autorité locale
  serve    [--state DIR] [--listen 127.0.0.1:8899] [--unknown open|closed] [--auto-lock 30m] [--passphrase-file F]
           [--agent-sock-public [--agent-sock-dir DIR]]   agent.sock (0666, routes run/exec/fill seulement) dans <état>.pub, dossier VOISIN ; l'état reste 0700
           [--browser-sock CHEMIN --browser-verify-key F --browser-uid UID]   accès navigateur signé
           [--console-sock CHEMIN --console-uid UID]   socket console lecture seule (métadonnées, journal, état)
           [--agent-allow-host H,…] [--agent-max-ttl 1h] [--agent-uid N,…]   hôtes de tunnel, durée maximale des sessions, utilisateurs admis (fixés par l'humain)
  doctor   [--state DIR] [--json]                  vérifie droits, socket, coffre, autorité locale, journal, environnement

Secrets  (la valeur se lit sur l'entrée standard, sans écho ; jamais dans les arguments)
  profiles [--json]                                liste les profils fournisseurs prêts à l'emploi
  add      NOM --profile P                         anthropic openai github qonto stripe fireworks ovh aws : origines, droits, emplacement,
                                                   signature et faux jeton pré-remplis (aws/ovh : 2-3 lignes sur l'entrée standard)
  add      NOM --origin URL [--origin URL…] [--env VAR] [--location header:authorization:bearer] [--method M…]
               [--path-prefix P…] [--allow-write] [--read-only] [--allow-private] [--user LOGIN] [--note TEXTE]      lecture seule par défaut
  add      --browser NOM --account COMPTE --site https://hôte --principal ID --instance NOM --access free|human|agent:ID|deny
           enregistre un mot de passe à l’invite masquée. Ajouter --system pour viser le service macOS.
  update --browser NOM --access free|human|agent:ID|deny [--system]
  list | rotate | rm --browser NOM [--system]       métadonnées, remplacement ou révocation
  migrate-env FICHIER.env [--apply] [--out MODELE]  plan de migration d'un .env (jamais les valeurs) ; --apply les range dans le coffre
  import   NOM --origin URL … [--sealed-file F]    importe une enveloppe scellée (format @agentproto/secrets) lue sur l'entrée standard
  list [PRÉFIXE] | rm NOM | seal-key               list stripe/ filtre par préfixe ; seal-key : clé publique à laquelle sceller les secrets à envoyer
  update   NOM [--origin URL…] [--method M…] [--path-prefix P…] [--location …] [--user LOGIN]
               [--allow-write | --read-only] [--allow-private | --deny-private] [--note TEXTE | --clear-note]   modifie la règle ou la note, jamais la valeur
  add ... --allow-short                            autorise une valeur de moins de 8 octets (explicite par secret, visible dans list, journalisé)
  add/update ... --exec-allow CMD[:ARGS|:ARGS {SECRET}] [--exec-pin] [--exec-argv] --fill-allow-host H… [--fill-field-types T…] [--fill-cdp URL | --fill-cdp-any]
                                                   garde-fous d'exec et de fill (voir plus bas) ; update qui ÉLARGIT la règle exige --widen (journalisé)
  rotate   NOM                                     nouvelle valeur sur l'entrée standard ; règle et variable inchangées
  rename   ANCIEN NOUVEAU                          même valeur, règle et faux jeton ; refuse si NOUVEAU existe ; journalisé
  Les noms peuvent avoir la forme service/compte/environnement (stripe/acme/test, google/alice@example.com/password) :
  segments en [A-Za-z0-9_.@+-] séparés par « / », 128 caractères au plus ; relais : /relay/stripe~acme~test/…

Profils fournisseurs utilisateur  (<état>/profiles.d/NOM.json, 0600 ; surchargent le catalogue intégré du même nom)
  profile create NOM --origin https://hôte… [--method M…] [--path-prefix P…] [--location header:NOM:SCHÉMA] [--env VAR]
                     [--fake-prefix P…] [--title T] [--note T]
  profile list | show NOM | update NOM … | rm NOM [--force]   (surcharger un nom intégré : --override-builtin, journalisé)

Saisie guidée (la valeur ne passe jamais par l'agent)
  exec     --secret NOM [--secret …] [--stdin-secret NOM [--stdin-newline]] [--timeout 60s] -- COMMANDE ARGS…
           le courtier lance la commande, remplace {NOM} dans les ARGUMENTS (jamais dans l'environnement), filtre la sortie
           (valeur, url, base64, hex, shell… → ***) et renvoie le code de sortie. Exige --exec-allow sur le secret ; {NOM} dans les
           arguments exige aussi --exec-argv (valeur visible dans ps pendant l'appel) : préférer --stdin-secret.
  fill     --secret NOM --cdp http://127.0.0.1:PORT --selector 'input[type=password]' [--page-url-prefix URL]
           écrit le secret dans un champ de la page (Chrome DevTools) si l'hôte de la page est dans --fill-allow-host du secret
           et le champ du bon type (password par défaut). Ne relit ni n'affiche jamais la valeur.

Agents
  run      [--label L] [--ttl 1h] [--open] [--allow-host H…] [--secret NOM…] [--quiet] -- COMMANDE…
           session propre ; faux jetons en variables ; proxy et autorité locale dans l'environnement.
           Par défaut la session est FERMÉE : les hôtes sans règle sont refusés (--allow-host pour des exceptions, --open pour tout relayer).

Voie agent (autre utilisateur système, sans pouvoir administrer)
  run | exec | fill  [--agent]     passent par agent.sock (CONSIGNE_AGENT_SOCK, ou <état>.pub/agent.sock) quand admin.sock est
                                   inaccessible ou avec --agent. Seuls ces trois gestes, et seulement dans la règle de chaque secret :
                                   ni add/update/rename/rotate/rm, ni approve/deny, ni profile, ni valeur, ni unlock/lock.
                                   run : session fermée (pas de --open), limitée à --secret NOM… (tous par défaut).

Agents MCP et demandes d'accès
  mcp      [--state DIR]                           serveur MCP (stdio) : secrets_list, secrets_profiles, secrets_status, secrets_audit_tail,
                                                   secrets_request_access, secrets_request_status. Aucune valeur, aucune écriture.
  requests [--all] [--json]                        demandes d'accès des agents (en attente par défaut)
  approve ID [--note T] | deny ID [--note T]       décision humaine (étend la règle du secret / refuse)

État
  status | unlock | lock | log [-n N] | verify-log     --system vise le service macOS ; --json pour une sortie machine (automatique si la sortie n'est pas un terminal)
  console list|log|status --console-sock CHEMIN [--json]   lecture seule via le socket console (CONSIGNE_CONSOLE_SOCK accepté)

Scellement (interopérable avec @agentproto/secrets, sans démon)
  seal-keygen                  nouvelle paire X25519 (JSON)
  seal --to CLÉ_PUBLIQUE       scelle l'entrée standard vers cette clé
  unseal --key-file F          ouvre une enveloppe lue sur l'entrée standard avec une clé privée
`

func usage(code int) { fmt.Fprint(os.Stderr, usageText); os.Exit(code) }
func die(err error)  { fmt.Fprintln(os.Stderr, "erreur :", err); os.Exit(1) }
func isTTY(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// ---------- analyse stricte des options : une option inconnue est une erreur, pas un silence ----------

type spec struct{ bools, strs, multis []string }
type parsed struct {
	b      map[string]bool
	s      map[string]string
	m      map[string][]string
	pos    []string
	rem    []string // après « -- »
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
					die(fmt.Errorf("%s : l'option --%s attend une valeur", cmd, name))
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
			die(fmt.Errorf("%s : option inconnue %q (consigne help)", cmd, a))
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

// readSecret lit une valeur sans écho (terminal) ou sur l'entrée standard (tube), sans la passer par les arguments.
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
	return readSecret("Phrase de passe du coffre : ")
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
			die(errors.New("phrase de passe : 12 caractères au moins"))
		}
		if err := admin.Init(p.dir(), pass); err != nil {
			die(err)
		}
		fmt.Printf("Coffre créé dans %s\n  autorité locale : %s\nSuite :\n  consigne serve --state %s          (dans un autre terminal)\n  consigne unlock --state %s\n  consigne add NOM --origin https://api.exemple.com --env NOM_API_KEY   (valeur sur l'entrée standard)\n  consigne run --state %s -- votre-commande\n  consigne doctor --state %s\n",
			p.dir(), filepath.Join(p.dir(), "ca.pem"), p.dir(), p.dir(), p.dir(), p.dir())
	case "serve":
		serve(parse(cmd, args, spec{strs: []string{"listen", "unknown", "auto-lock", "passphrase-file", "agent-sock-dir", "agent-allow-host", "agent-max-ttl", "agent-uid", "browser-sock", "browser-verify-key", "browser-uid", "console-sock", "console-uid"}, bools: []string{"agent-sock-public"}}))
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
		run(parse(cmd, args, spec{strs: []string{"label", "ttl"}, multis: []string{"allow-host", "secret"}, bools: []string{"open", "quiet"}}))
	case "mcp":
		p := parse(cmd, args, spec{})
		srv := &mcp.Server{Backend: agentBackend{p.dir()}, Version: version, Log: os.Stderr, StateDir: p.dir()}
		if err := srv.Serve(os.Stdin, os.Stdout); err != nil {
			die(err)
		}
	case "status", "list", "lock", "unlock", "log", "verify-log", "rm", "add", "import", "update", "rotate", "rename", "exec", "fill", "seal-key", "requests", "approve", "deny":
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
			die(errors.New("seal : --to CLÉ_PUBLIQUE requis"))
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
			die(errors.New("unseal : --key-file F requis (fichier contenant la clé privée base64 PKCS#8, ou le JSON de seal-keygen)"))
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
		fmt.Fprintf(os.Stderr, "commande inconnue : %s\n\n", cmd)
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
	syscall.Umask(0o077) // tout ce que le démon crée naît privé ; l'ouverture (0666 du socket public) est explicite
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
		die(errors.New("--unknown : open ou closed"))
	}
	if !strings.HasPrefix(listen, "127.0.0.1:") && !strings.HasPrefix(listen, "[::1]:") && !strings.HasPrefix(listen, "localhost:") {
		die(errors.New("le proxy n'écoute que sur la boucle locale"))
	}
	if _, err := os.Stat(filepath.Join(dir, "vault.sbv")); err != nil {
		die(fmt.Errorf("pas de coffre dans %s : consigne init --state %s", dir, dir))
	}
	os.MkdirAll(dir, 0o700)
	os.Chmod(dir, 0o700)
	agentDir := ""
	if p.b["agent-sock-public"] || p.s["agent-sock-dir"] != "" {
		agentDir = p.s["agent-sock-dir"]
		if agentDir == "" {
			// À CÔTÉ de l'état (<état>.pub) : le dossier d'état reste 0700, seul ce dossier-là est traversable.
			agentDir = filepath.Clean(dir) + ".pub"
		}
	}
	// Reliquats d'une exécution précédente avec voie publique : <état>/pub (ancien emplacement) et <état>.pub.
	if agentDir == "" {
		for _, old := range []string{filepath.Join(dir, "pub"), filepath.Clean(dir) + ".pub"} {
			if st, err := os.Lstat(filepath.Join(old, "agent.sock")); err == nil && st.Mode()&os.ModeSocket != 0 {
				os.Remove(filepath.Join(old, "agent.sock"))
				os.Remove(old) // seulement s'il est vide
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
			die(fmt.Errorf("journal altéré après %d lignes : %w", n, err))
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
	if t := p.s["agent-max-ttl"]; t != "" {
		d, err := time.ParseDuration(t)
		if err != nil || d <= 0 || d > 8*time.Hour {
			die(errors.New("--agent-max-ttl : durée entre 1s et 8h"))
		}
		core.AgentMaxTTL = d
	}
	if u := p.s["agent-uid"]; u != "" {
		for _, f := range strings.Split(u, ",") {
			n, err := strconv.Atoi(strings.TrimSpace(f))
			if err != nil || n < 0 {
				die(errors.New("--agent-uid : liste d'UID numériques séparés par des virgules"))
			}
			core.AgentUIDs = append(core.AgentUIDs, n)
		}
	}
	if al := p.s["auto-lock"]; al != "" {
		d, err := time.ParseDuration(al)
		if err != nil {
			die(fmt.Errorf("--auto-lock : %v", err))
		}
		core.AutoLock = d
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
			die(fmt.Errorf("socket public : %w (choisir un dossier avec --agent-sock-dir)", err))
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
	srv := proxy.NewServer(&proxy.Handler{E: e})
	go srv.Serve(proxy.PeekListener(l))
	fmt.Fprintf(os.Stderr, "consigne %s : proxy %s, API %s (%s)\n", version, core.Listen, core.SockPath(), map[bool]string{true: "déverrouillé", false: "VERROUILLÉ — consigne unlock"}[core.Unlocked()])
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
	core.Lock() // efface les valeurs avant de quitter
	sl.Close()
	al.Close()
	if pl != nil {
		pl.Close()
		os.Remove(core.PublicSockPath())
	}
	srv.Close()
	os.Remove(core.SockPath())
	os.Remove(core.AgentSockPath())
	os.Remove(filepath.Join(dir, "serve.json"))
}

func serveBrowser(core *admin.Core, p *parsed) (net.Listener, error) {
	path, keyPath, uidArg := p.s["browser-sock"], p.s["browser-verify-key"], p.s["browser-uid"]
	if path == "" && keyPath == "" && uidArg == "" {
		return nil, nil
	}
	uid, err := strconv.Atoi(uidArg)
	if err != nil || path == "" || keyPath == "" || uid < 0 {
		return nil, errors.New("options --browser-sock, --browser-verify-key et --browser-uid requises ensemble")
	}
	encoded, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("lecture de la clé de vérification navigateur : %w", err)
	}
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil {
		return nil, errors.New("clé de vérification navigateur illisible")
	}
	parsedKey, err := x509.ParsePKIXPublicKey(der)
	key, ok := parsedKey.(ed25519.PublicKey)
	if err != nil || !ok {
		return nil, errors.New("clé de vérification navigateur Ed25519 requise")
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
		return nil, errors.New("options --console-sock et --console-uid requises ensemble")
	}
	return core.ServeConsoleSocket(path, uid)
}

// ---------- client de l'API locale ----------

// agentMode : les appels passent par agent.sock (voie agent : run, exec, fill seulement) au lieu de admin.sock.
var agentMode bool
var agentSockPath string

var errNoSock = errors.New("aucun agent.sock trouvé")

// resolveAgentSock : CONSIGNE_AGENT_SOCK, sinon <état>/agent.sock (privé), sinon <état>.pub/agent.sock (public). Un socket dont
// le propriétaire ou les dossiers parents ne sont pas de confiance n'est JAMAIS utilisé : erreur, pas de repli. Seule
// l'option explicite CONSIGNE_TRUST_SOCK=1 (développement) saute le contrôle, avec un avertissement.
func resolveAgentSock(dir string) (string, error) {
	trust := os.Getenv("CONSIGNE_TRUST_SOCK") == "1"
	check := func(c string) error {
		if trust {
			fmt.Fprintf(os.Stderr, "consigne : attention, CONSIGNE_TRUST_SOCK=1 : socket %s non contrôlé\n", c)
			return nil
		}
		return trustSock(c, dir)
	}
	if s := os.Getenv("CONSIGNE_AGENT_SOCK"); s != "" {
		if err := check(s); err != nil {
			return "", fmt.Errorf("CONSIGNE_AGENT_SOCK refusé (%v)", err)
		}
		fmt.Fprintf(os.Stderr, "consigne : attention, socket des agents imposé par CONSIGNE_AGENT_SOCK=%s\n", s)
		return s, nil
	}
	var why []string
	for _, c := range []string{filepath.Join(dir, "agent.sock"), filepath.Join(filepath.Clean(dir)+".pub", "agent.sock")} {
		if _, err := os.Lstat(c); err != nil {
			continue
		}
		if err := check(c); err != nil {
			why = append(why, fmt.Sprintf("%s écarté (%v)", c, err))
			continue
		}
		return c, nil
	}
	if len(why) > 0 {
		return "", errors.New("aucun socket de confiance : " + strings.Join(why, " ; ") + " (développement : CONSIGNE_TRUST_SOCK=1)")
	}
	return "", errNoSock
}

// agentSockFor : comme resolveAgentSock, fatal si aucun socket n'est de confiance.
func agentSockFor(dir string) string {
	p, err := resolveAgentSock(dir)
	if err != nil {
		die(err)
	}
	return p
}

// trustSock : le socket est un vrai socket (pas un lien), appartient à l'utilisateur appelant, à root ou au propriétaire du
// dossier d'état (l'utilisateur du démon) ; ses dossiers parents ne sont inscriptibles ni par le groupe ni par les autres
// (sauf sticky d'un propriétaire de confiance) et appartiennent à root, à l'appelant ou au propriétaire du socket.
func trustSock(path, stateDir string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSocket == 0 {
		return errors.New("pas un socket (ou lien symbolique)")
	}
	owner, ok := ownerOf(st)
	if !ok {
		return errors.New("propriétaire illisible")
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
		return fmt.Errorf("propriétaire uid=%d inattendu (attendu : l'utilisateur du démon, root ou vous ; CONSIGNE_DAEMON_UID=N pour en ajouter un)", owner)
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
			return fmt.Errorf("dossier %s appartient à uid=%d", d, u)
		}
		if ds.Mode().Perm()&0o022 != 0 && !(ds.Mode()&os.ModeSticky != 0 && (u == 0 || u == owner)) {
			return fmt.Errorf("dossier %s inscriptible par d'autres", d)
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

// pickTransport choisit la voie : --agent ou CONSIGNE_AGENT_SOCK la forcent ; sinon admin.sock, et agent.sock si
// admin.sock est inaccessible (autre utilisateur) alors que agent.sock existe. L'administration n'existe pas côté agent.
func pickTransport(p *parsed, cmd string) {
	if p.b["system"] {
		return
	}
	dir := p.dir()
	want := p.b["agent"] || os.Getenv("CONSIGNE_AGENT_SOCK") != ""
	if !want {
		c, err := net.DialTimeout("unix", filepath.Join(dir, "admin.sock"), 2*time.Second)
		if err == nil {
			c.Close()
		} else if errors.Is(err, os.ErrPermission) {
			if _, rerr := resolveAgentSock(dir); rerr == nil {
				want = true // admin.sock appartient à un autre utilisateur : on prend la voie agent
			} else if !errors.Is(rerr, errNoSock) {
				die(rerr) // un socket existe mais n'est pas de confiance : on n'en prend pas un autre en silence
			}
		}
	}
	if !want {
		return
	}
	if cmd != "run" && cmd != "exec" && cmd != "fill" {
		die(fmt.Errorf("%s : commande d'administration, indisponible par agent.sock (la voie agent ne permet que run, exec et fill)", cmd))
	}
	agentMode, agentSockPath = true, agentSockFor(dir)
	if os.Getenv("CONSIGNE_AGENT_SOCK") == "" {
		fmt.Fprintf(os.Stderr, "consigne : voie agent (%s)\n", agentSockPath)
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

// agentBackend : API restreinte des agents (agent.sock) ; seul accès du serveur MCP au démon.
type agentBackend struct{ dir string }

func (b agentBackend) Do(method, path string, body []byte) (int, []byte, error) {
	cl := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", agentSockFor(b.dir))
	}}}
	req, _ := http.NewRequest(method, "http://consigne"+path, bytes.NewReader(body))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := cl.Do(req)
	if err != nil {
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
				die(fmt.Errorf("service système injoignable : %v ; contrôlez launchctl print system/dev.agentproto.consigne et exécutez la commande d’administration sous le compte de service", err))
			}
			die(fmt.Errorf("démon injoignable (consigne serve --state %s ?) : %v", dir, err))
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

// parseLocations : --location header:NOM:bearer|basic|raw|userraw[:utilisateur] (répétable).
func parseLocations(locs []string) []model.Location {
	var out []model.Location
	for _, l := range locs {
		q := strings.Split(l, ":")
		if len(q) < 3 || q[0] != "header" || !has([]string{"bearer", "basic", "raw", "userraw"}, q[2]) {
			die(errors.New("--location header:NOM:bearer|basic|raw|userraw[:utilisateur]"))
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
			die(fmt.Errorf("profil inconnu %q : %s (consigne profiles)", name, strings.Join(profiles.NamesIn(p.dir()), ", ")))
		}
		prof, rule = &pr, pr.Rule()
	}
	if o := p.m["origin"]; len(o) > 0 {
		rule.AllowedOrigins = o
	}
	if len(rule.AllowedOrigins) == 0 {
		die(errors.New("--origin URL ou --profile requis (ex. --profile anthropic, ou --origin https://api.exemple.com)"))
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
		rule.Methods = nil // toutes les méthodes
	case p.b["read-only"]:
		rule.Methods = []string{"GET", "HEAD"}
	case prof == nil:
		rule.Methods = []string{"GET", "HEAD", "OPTIONS"} // lecture seule par défaut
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
			fmt.Fprintf(os.Stderr, "ATTENTION : le profil %q est une SURCHARGE utilisateur du profil intégré (origines : %s)\n", prof.Name, strings.Join(prof.Origins, ", "))
		}
	}
	return rule, prof
}

// readValue lit la valeur : une ligne (secret simple) ou une ligne par partie (profil à signature), sans écho au terminal.
func readValue(prof *profiles.Profile) []byte {
	if prof == nil || prof.Sign == "" {
		return readSecret("Valeur du secret (non affichée) : ")
	}
	var parts []string
	if isTTY(os.Stdin) {
		for _, d := range prof.Parts {
			v := string(readSecret(d.Name + " — " + d.Desc + " (non affichée) : "))
			if v == "" && d.Optional {
				break
			}
			parts = append(parts, v)
		}
	} else {
		in, _ := io.ReadAll(io.LimitReader(os.Stdin, 64<<10))
		lines := strings.Split(strings.TrimRight(string(in), "\r\n"), "\n")
		if len(lines) == 1 {
			lines = strings.Split(lines[0], ":") // « a:b:c » sur une seule ligne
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
		return "tout (écriture comprise)"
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
		addSpec.strs = append(addSpec.strs, "account", "site", "principal", "instance", "access")
		p = parse(cmd, args, withBools(addSpec, "browser", "system"))
	case "import":
		p = parse(cmd, args, withBools(addSpec, "system"))
	case "list", "rotate", "rm":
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
	default:
		p = parse(cmd, args, spec{bools: []string{"json", "system"}})
	}
	if p.b["system"] && (runtime.GOOS != "darwin" || p.s["state"] != "" || p.b["agent"]) {
		die(errors.New("--system vise le service macOS et exclut --state et --agent"))
	}
	if (cmd == "add" || cmd == "update") && !p.b["browser"] {
		for _, key := range []string{"account", "site", "principal", "instance", "access"} {
			if _, provided := p.s[key]; provided {
				die(fmt.Errorf("--%s nécessite --browser", key))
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
		state := "DÉVERROUILLÉ"
		if st.Locked {
			state = "VERROUILLÉ"
		}
		fmt.Printf("coffre : %s\nsecrets : %d   sessions : %d\nproxy : %s   hôtes sans règle (global) : %s\n", state, st.Secrets, st.Sessions, st.Listen, st.Unknown)
		if st.Version != "" {
			fmt.Printf("service : %s %s\n", st.Version, st.Revision)
		}
	case "list":
		if len(p.pos) > 1 {
			die(errors.New("list [PRÉFIXE]   (ex. list stripe/)"))
		}
		prefix := ""
		if len(p.pos) == 1 {
			prefix = p.pos[0]
		}
		c, b := call(dir, "GET", "/v1/secrets?prefix="+url.QueryEscape(prefix), nil, nil)
		if c != 200 {
			apiErr(c, b)
		}
		if p.wantJSON() {
			fmt.Print(string(b))
			return
		}
		var ms []model.SecretMeta
		json.Unmarshal(b, &ms)
		rows := [][]string{{"NOM", "PROFIL", "VARIABLES", "ORIGINES", "DROITS"}}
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
			rows = append(rows, []string{m.Name, prof, vars, strings.Join(m.Rule.AllowedOrigins, ","), rights})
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
			ID, Secret, Reason, Status, Created, Client string
			Methods, PathPrefixes                       []string `json:"-"`
		}
		json.Unmarshal(b, &rs)
		var full []map[string]any
		json.Unmarshal(b, &full)
		if len(rs) == 0 {
			fmt.Println("aucune demande", map[string]string{"pending": "en attente", "all": ""}[st])
			return
		}
		rows := [][]string{{"ID", "SECRET", "DEMANDE", "STATUT", "RAISON (texte de l'agent, non fiable)"}}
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
			rows = append(rows, []string{r.ID, r.Secret, "+" + strings.Join(what, " +"), r.Status, reason})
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
		verb := map[string]string{"approve": "approuvée : la règle du secret est étendue", "deny": "refusée"}[cmd]
		fmt.Printf("demande %s %s\n", p.pos[0], verb)
	case "lock":
		c, b := call(dir, "POST", "/v1/lock", nil, nil)
		if c != 200 {
			apiErr(c, b)
		}
		fmt.Println("coffre verrouillé : valeurs effacées de la mémoire")
	case "unlock":
		pass := passphrase(p)
		c, b := call(dir, "POST", "/v1/unlock", nil, pass)
		for i := range pass {
			pass[i] = 0
		}
		if c != 200 {
			apiErr(c, b)
		}
		fmt.Println("coffre déverrouillé")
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
			die(fmt.Errorf("chaîne rompue après %d lignes", n))
		}
		fmt.Printf("journal intact : %d lignes\n", n)
	case "rm":
		if len(p.pos) != 1 {
			die(errors.New("rm NOM"))
		}
		c, b := call(dir, "DELETE", "/v1/secrets/"+url.PathEscape(p.pos[0]), nil, nil)
		if c != 200 {
			apiErr(c, b)
		}
		fmt.Println("secret supprimé :", p.pos[0])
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
			die(errors.New("rename ANCIEN NOUVEAU"))
		}
		c, b := call(dir, "POST", "/v1/secrets/"+url.PathEscape(p.pos[0])+"/rename?to="+url.QueryEscape(p.pos[1]), nil, nil)
		if c != 200 {
			apiErr(c, b)
		}
		if p.wantJSON() {
			fmt.Print(string(b))
			return
		}
		fmt.Printf("secret renommé : %s -> %s (valeur, règle et faux jeton inchangés)\n", p.pos[0], p.pos[1])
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
		fmt.Printf("clé publique de scellement (à donner à qui vous envoie un secret) :\n%s\nidentifiant : %s   algorithme : %s\n", k.PublicKey, k.KeyId, k.Alg)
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
			access = "toutes méthodes, écriture comprise"
		} else if has(rule.Methods, "POST") || has(rule.Methods, "PUT") || has(rule.Methods, "DELETE") {
			access = "méthodes " + strings.Join(rule.Methods, ", ")
		}
		fmt.Printf("secret %s enregistré (%s)\n", name, access)
		if len(r.Parts) > 0 {
			for _, pt := range r.Parts {
				fmt.Printf("  faux %-20s %s   -> $%s\n", pt.Name, pt.Fake[:min(len(pt.Fake), 12)]+"…", pt.EnvVar)
			}
			fmt.Printf("  la signature (%s) est recalculée par le courtier avec les vraies clés\n", prof.Sign)
		} else {
			fmt.Printf("  faux jeton : %s\n", r.Fake)
			env := p.s["env"]
			if env == "" && prof != nil {
				env = prof.Env
			}
			if env != "" {
				fmt.Printf("  l'agent le reçoit dans $%s sous `consigne run -- …`\n", env)
			}
		}
		fmt.Printf("  origines autorisées : %s\n", strings.Join(rule.AllowedOrigins, ", "))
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
		die(errors.New("run : consigne run [options] -- COMMANDE [arguments…]"))
	}
	if len(p.pos) > 0 {
		die(fmt.Errorf("run : argument inattendu %q avant « -- »", p.pos[0]))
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
	closed := !p.b["open"] // fermée par défaut : tout hôte sans règle est refusé
	var sess struct {
		ID string `json:"session_id"`
	}
	var st struct {
		Locked bool   `json:"locked"`
		Listen string `json:"listen"`
	}
	var capem []byte
	var pairs [][2]string // variables de faux jetons
	endSession := func() { call(dir, "DELETE", "/v1/sessions/"+sess.ID, nil, nil) }
	bundle := filepath.Join(dir, "ca-bundle.pem")
	if agentMode {
		// Voie agent : session fermée, limitée aux secrets demandés ; rien n'est écrit dans le dossier d'état.
		if p.b["open"] {
			die(errors.New("--open : réservé à l'administration (pas disponible par agent.sock)"))
		}
		body, _ := json.Marshal(map[string]any{"label": label, "ttl": ttl, "secrets": p.m["secret"], "allow_hosts": p.m["allow-host"]})
		c, rb := call(dir, "POST", "/v1/run/session", map[string]string{"Content-Type": "application/json"}, body)
		if c != 200 {
			apiErr(c, rb)
		}
		var rr struct {
			SessionID string `json:"session_id"`
			Listen    string `json:"listen"`
			CAPEM     string `json:"ca_pem"`
			Env       []struct{ Name, Value string }
		}
		json.Unmarshal(rb, &rr)
		// Le démon est de confiance seulement dans la mesure où le socket l'est ; on ne lance jamais ce qu'il envoie tel quel.
		if err := checkRunReply(rr.Listen, rr.CAPEM); err != nil {
			die(fmt.Errorf("réponse du démon refusée : %v", err))
		}
		sess.ID, st.Listen, capem = rr.SessionID, rr.Listen, []byte(rr.CAPEM)
		for _, e := range rr.Env {
			if err := checkEnvName(e.Name); err != nil {
				die(fmt.Errorf("réponse du démon refusée : %v", err))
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
			die(errors.New("coffre verrouillé : consigne unlock --state " + dir))
		}
		q := "?label=" + url.QueryEscape(label) + "&ttl=" + url.QueryEscape(ttl)
		if closed {
			q += "&closed=1"
		}
		if al := p.m["allow-host"]; len(al) > 0 {
			q += "&allow=" + url.QueryEscape(strings.Join(al, ","))
		}
		if sc := p.m["secret"]; len(sc) > 0 {
			q += "&secrets=" + url.QueryEscape(strings.Join(sc, ","))
		}
		c, ss := call(dir, "POST", "/v1/sessions"+q, nil, nil)
		json.Unmarshal(ss, &sess)
		if c != 200 || sess.ID == "" {
			apiErr(c, ss)
		}
		_, lb := call(dir, "GET", "/v1/secrets", nil, nil)
		var metas []model.SecretMeta
		json.Unmarshal(lb, &metas)
		only := map[string]bool{}
		for _, n := range p.m["secret"] {
			only[n] = true
		}
		for _, m := range metas {
			if len(only) > 0 && !only[m.Name] {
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
		mode := "FERMÉE (hôtes sans règle refusés)"
		if !closed {
			mode = "ouverte (hôtes sans règle relayés sans déchiffrement)"
		}
		fmt.Fprintf(os.Stderr, "consigne : session %s « %s » %s\n", sess.ID, label, mode)
		if len(exposed) > 0 {
			fmt.Fprintf(os.Stderr, "  faux jetons dans : %s\n", strings.Join(exposed, " "))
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
	endSession() // la session meurt avec la commande
	if ee, ok := err.(*exec.ExitError); ok {
		if agentMode {
			os.RemoveAll(filepath.Dir(bundle)) // os.Exit ne lance pas les defer ; dossier temporaire créé plus haut
		}
		os.Exit(ee.ExitCode())
	}
}
