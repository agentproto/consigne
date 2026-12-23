package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/agentproto/consigne/internal/vault"
)

// Vault commands. None takes a passphrase or a key as an argument: terminal prompt without echo, standard input,
// or a file named by an option (--passphrase-file, --new-passphrase-file).

// secretIn reads secrets one line at a time: from the terminal (no echo) or from standard input.
type secretIn struct{ br *bufio.Reader }

func (s *secretIn) read(prompt string) []byte {
	if isTTY(os.Stdin) {
		return readSecret(prompt)
	}
	if s.br == nil {
		s.br = bufio.NewReader(os.Stdin)
	}
	b, _ := s.br.ReadBytes('\n')
	return bytes.TrimRight(b, "\r\n")
}

func fileSecret(path string) []byte {
	b, err := os.ReadFile(path)
	if err != nil {
		die(err)
	}
	return bytes.TrimRight(b, "\r\n")
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// requireNoDaemon: offline operations rewrite the vault file; a running daemon (or another offline command)
// would overwrite it with its own copy at its next write. serve and these commands exclude each other through
// an flock on <state>/.lock (a daemon started by a version without the lock is not detected).
func requireNoDaemon(dir, what string) func() {
	release, held, err := lockState(dir)
	if err != nil {
		die(err)
	}
	if held {
		die(fmt.Errorf("%s: another consigne process (serve or an offline command) holds %s; stop it first, then run this command again", what, dir))
	}
	return release
}

func vaultPath(dir string) string { return filepath.Join(dir, "vault.sbv") }

func migrateV2Cmd(args []string) {
	p := parse("migrate-v2", args, spec{strs: []string{"passphrase-file"}})
	dir := p.dir()
	defer requireNoDaemon(dir, "migrate-v2")()
	var in secretIn
	var pass []byte
	if f := p.s["passphrase-file"]; f != "" {
		pass = fileSecret(f)
	} else {
		pass = in.read("Vault passphrase: ")
	}
	defer wipe(pass)
	kept, err := vault.MigrateV2(vaultPath(dir), pass)
	if err != nil {
		die(err)
	}
	fmt.Printf("Vault migrated to format v2 (same passphrase, same content).\n  v1 file kept intact: %s\n  Next: consigne recovery-key create   (with the daemon unlocked)\nThe v1 copy still opens with the passphrase: delete it once you have checked the new vault.\n", kept)
}

func passphraseCmd(args []string) {
	if len(args) == 0 || args[0] != "change" {
		die(errors.New("usage: consigne passphrase change [--state DIR] [--recovery] [--passphrase-file F] [--new-passphrase-file F]"))
	}
	p := parse("passphrase change", args[1:], spec{strs: []string{"passphrase-file", "new-passphrase-file"}, bools: []string{"recovery"}})
	dir := p.dir()
	defer requireNoDaemon(dir, "passphrase change")()
	var in secretIn
	var cur []byte
	switch {
	case p.s["passphrase-file"] != "":
		cur = fileSecret(p.s["passphrase-file"])
	case p.b["recovery"]:
		cur = in.read("Recovery key: ")
	default:
		cur = in.read("Current vault passphrase: ")
	}
	defer wipe(cur)
	var nw []byte
	if f := p.s["new-passphrase-file"]; f != "" {
		nw = fileSecret(f)
	} else {
		nw = in.read("New vault passphrase: ")
		if isTTY(os.Stdin) {
			again := in.read("New vault passphrase (again): ")
			ok := bytes.Equal(nw, again)
			wipe(again)
			if !ok {
				die(errors.New("the two passphrases differ; nothing changed"))
			}
		}
	}
	defer wipe(nw)
	if len(nw) < 12 {
		die(errors.New("passphrase: at least 12 characters"))
	}
	kept, dropped, err := vault.ChangePassphrase(vaultPath(dir), cur, p.b["recovery"], nw)
	if err != nil {
		die(err)
	}
	fmt.Printf("Passphrase changed; the master key and the space keys were rotated, so the old passphrase no longer opens THIS vault file.\n\nWARNING: the previous file, and every older backup, still open with the OLD passphrase (and the old recovery key):\n  %s\nThey hold the old content. Once you are sure, delete them: consigne kept list / consigne kept remove --all (consigne never deletes them by itself).\n", kept)
	if dropped {
		fmt.Println("\nThe recovery key was removed (it cannot be re-wrapped without being typed). With the daemon unlocked, run: consigne recovery-key create")
	}
}

// recoveryKeyCmd: "recovery-key create [--replace]". The daemon (unlocked) creates the key; it is printed here, once,
// on the terminal of the caller. Refused when standard output is not a terminal (nothing captures the key).
func recoveryKeyCmd(args []string) {
	if len(args) == 0 || args[0] != "create" {
		die(errors.New("usage: consigne recovery-key create [--state DIR] [--replace [--passphrase-file F]]"))
	}
	p := parse("recovery-key create", args[1:], spec{strs: []string{"passphrase-file"}, bools: []string{"replace"}})
	if !isTTY(os.Stdout) {
		die(errors.New("recovery-key create: standard output is not a terminal; the key is shown once, on a terminal only (nothing is created)"))
	}
	pickTransport(p, "recovery-key")
	path := "/v1/recovery-key"
	var pass []byte
	if p.b["replace"] {
		path += "?replace=1"
		// replacing rotates the master key: the passphrase is needed to re-wrap it
		if f := p.s["passphrase-file"]; f != "" {
			pass = fileSecret(f)
		} else {
			var in secretIn
			pass = in.read("Vault passphrase (needed to re-wrap the rotated key): ")
		}
		defer wipe(pass)
	}
	c, b := call(p.dir(), "POST", path, nil, pass)
	if c != 200 {
		apiErr(c, b)
	}
	var r struct {
		Key string `json:"recovery_key"`
	}
	err := json.Unmarshal(b, &r)
	for i := range b {
		b[i] = 0
	}
	if err != nil || len(r.Key) < 40 {
		die(errors.New("recovery-key create: unreadable answer from the daemon; the key may have been created but was not shown: check `consigne doctor`, then run it again with --replace"))
	}
	fmt.Printf("\nRECOVERY KEY (shown once, not stored anywhere):\n\n    %s\n\nWrite it on paper and keep it away from this machine. With it alone, the vault and its backups open\nif the passphrase is lost. Anyone who holds it can open them too.\n\n", r.Key)
	if p.b["replace"] {
		fmt.Println("The previous key is replaced and the master key and space keys were rotated.\nWARNING: the previous vault file (vault.sbv.prev-…) and older backups still open with the PREVIOUS recovery key and the passphrase.\nList and delete them when you are sure: consigne kept list / consigne kept remove --all.")
	}
}

func backupCmd(args []string) {
	p := parse("backup", args, spec{strs: []string{"out", "passphrase-file"}})
	if p.s["out"] == "" {
		die(errors.New("backup: --out DIR required"))
	}
	dir := p.dir()
	var in secretIn
	var pass []byte
	if f := p.s["passphrase-file"]; f != "" {
		pass = fileSecret(f)
	} else {
		pass = in.read("Vault passphrase: ")
	}
	defer wipe(pass)
	v, c, err := vault.Open(vaultPath(dir), pass)
	if err != nil {
		die(err)
	}
	defer v.Lock()
	defer c.Wipe()
	path, sum, err := v.WriteBackup(dir, p.s["out"])
	if err != nil {
		die(err)
	}
	fmt.Printf("Backup written: %s\n  SHA-256: %s  (also in %s.sha256)\n", path, sum, filepath.Base(path))
	if v.HasRecovery() {
		fmt.Println("  Opens with the recovery key alone (consigne restore).")
	} else {
		fmt.Println("  WARNING: this vault has no recovery key yet: the backup opens with the passphrase only (consigne recovery-key create).")
	}
}

func restoreCmd(args []string) {
	p := parse("restore", args, spec{strs: []string{"to"}, bools: []string{"with-passphrase"}})
	if len(p.pos) != 1 || p.s["to"] == "" {
		die(errors.New("usage: consigne restore BACKUP_FILE --to NEW_STATE_DIR [--with-passphrase]   (recovery key read from the terminal or standard input)"))
	}
	var in secretIn
	var cred []byte
	if p.b["with-passphrase"] {
		cred = in.read("Vault passphrase: ")
	} else {
		cred = in.read("Recovery key: ")
	}
	defer wipe(cred)
	names, err := vault.RestoreBackup(p.pos[0], cred, !p.b["with-passphrase"], p.s["to"])
	if err != nil {
		die(err)
	}
	sort.Strings(names)
	fmt.Printf("Restored into %s:\n", p.s["to"])
	for _, n := range names {
		fmt.Println("  " + n)
	}
	fmt.Printf("If the passphrase is lost: consigne passphrase change --recovery --state %s\nThen: consigne serve --state %s, consigne unlock.\n", p.s["to"], p.s["to"])
}

// keptPatterns: the files that migrate-v2, passphrase change and recovery-key create --replace leave beside the
// vault. Each one still opens with the credentials of its time.
var keptPatterns = []string{"vault.sbv.prev-*", "vault.sbv.v1-*", "vault.sbv.v2-new"}

func keptFiles(dir string) []string {
	var out []string
	for _, pat := range keptPatterns {
		m, _ := filepath.Glob(filepath.Join(dir, pat))
		out = append(out, m...)
	}
	sort.Strings(out)
	return out
}

// keptCmd: "kept list" and "kept remove NAME… | --all" (only the files named by keptPatterns, in the state directory).
func keptCmd(args []string) {
	if len(args) == 0 || (args[0] != "list" && args[0] != "remove") {
		die(errors.New("usage: consigne kept list [--state DIR] | consigne kept remove [--state DIR] (--all | FILE…)"))
	}
	p := parse("kept "+args[0], args[1:], spec{bools: []string{"all"}})
	dir := p.dir()
	files := keptFiles(dir)
	if args[0] == "list" {
		if len(files) == 0 {
			fmt.Println("no kept vault files")
		}
		for _, f := range files {
			st, _ := os.Stat(f)
			kind := "previous vault (opens with the old passphrase / recovery key)"
			if strings.Contains(f, ".v1-") {
				kind = "format v1 copy (opens with the passphrase)"
			} else if strings.HasSuffix(f, ".v2-new") {
				kind = "leftover of an interrupted migration"
			}
			fmt.Printf("%s  %s  %s\n", st.ModTime().UTC().Format(time.RFC3339), filepath.Base(f), kind)
		}
		return
	}
	defer requireNoDaemon(dir, "kept remove")()
	var del []string
	if p.b["all"] {
		del = files
	} else {
		for _, n := range p.pos {
			full := filepath.Join(dir, filepath.Base(n))
			if !has(files, full) {
				die(fmt.Errorf("%s is not a kept vault file of %s (consigne kept list)", n, dir))
			}
			del = append(del, full)
		}
	}
	if len(del) == 0 {
		die(errors.New("kept remove: name the files or use --all"))
	}
	for _, f := range del {
		if err := os.Remove(f); err != nil {
			die(err)
		}
		fmt.Println("removed", filepath.Base(f))
	}
}
