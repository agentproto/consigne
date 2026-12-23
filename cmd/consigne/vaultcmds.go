package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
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

// requireNoDaemon: offline operations rewrite the vault file; a running daemon would overwrite them with its
// own copy at its next write.
func requireNoDaemon(dir, what string) {
	c, err := net.DialTimeout("unix", filepath.Join(dir, "admin.sock"), 2*time.Second)
	if err == nil {
		c.Close()
	}
	if err == nil || errors.Is(err, os.ErrPermission) {
		die(fmt.Errorf("%s: a daemon is serving %s; stop it first (consigne serve), then run this command again", what, dir))
	}
}

func vaultPath(dir string) string { return filepath.Join(dir, "vault.sbv") }

func migrateV2Cmd(args []string) {
	p := parse("migrate-v2", args, spec{strs: []string{"passphrase-file"}})
	dir := p.dir()
	requireNoDaemon(dir, "migrate-v2")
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
	requireNoDaemon(dir, "passphrase change")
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
	kept, err := vault.ChangePassphrase(vaultPath(dir), cur, p.b["recovery"], nw)
	if err != nil {
		die(err)
	}
	fmt.Printf("Passphrase changed. The old one no longer opens the vault.\n  previous vault file kept: %s\n  It still opens with the OLD passphrase: delete it once you are sure (consigne never deletes it).\n", kept)
}

// recoveryKeyCmd: "recovery-key create [--replace]". The daemon (unlocked) creates the key; it is printed here, once,
// on the terminal of the caller. Refused when standard output is not a terminal (nothing captures the key).
func recoveryKeyCmd(args []string) {
	if len(args) == 0 || args[0] != "create" {
		die(errors.New("usage: consigne recovery-key create [--state DIR] [--replace]"))
	}
	p := parse("recovery-key create", args[1:], spec{bools: []string{"replace"}})
	if !isTTY(os.Stdout) {
		die(errors.New("recovery-key create: standard output is not a terminal; the key is shown once, on a terminal only (nothing is created)"))
	}
	pickTransport(p, "recovery-key")
	path := "/v1/recovery-key"
	if p.b["replace"] {
		path += "?replace=1"
	}
	c, b := call(p.dir(), "POST", path, nil, nil)
	if c != 200 {
		apiErr(c, b)
	}
	var r struct {
		Key string `json:"recovery_key"`
	}
	json.Unmarshal(b, &r)
	for i := range b {
		b[i] = 0
	}
	fmt.Printf("\nRECOVERY KEY (shown once, not stored anywhere):\n\n    %s\n\nWrite it on paper and keep it away from this machine. With it alone, the vault and its backups open\nif the passphrase is lost. Anyone who holds it can open them too.\n\n", r.Key)
	if p.b["replace"] {
		fmt.Println("The previous key is replaced; the previous vault file was kept under a new name (it still opens with the previous key).")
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
