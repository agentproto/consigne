package vault

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/agentproto/consigne/internal/secmem"
)

// Backup file: "CGBK1\n" | uint32 header length | header JSON | ciphertext.
// The header carries a copy of the vault's key slots (so the recovery key alone opens the backup) and the nonce;
// the ciphertext is AES-256-GCM, under the vault's master key, of a gzip-compressed tar. The header is authenticated
// (additional data). Contents: vault.sbv (itself encrypted), audit.log, requests.json, profiles.d/*.
// Never the passphrase file, never anything else from the state directory.
const backupMagic = "CGBK1\n"

type backupHeader struct {
	V       int    `json:"v"`
	Created string `json:"created"`
	Slots   []slot `json:"slots"`
	Nonce   string `json:"nonce"`
}

var (
	ErrBadBackup = errors.New("backup: unreadable or altered file")
	// BackupFiles: the only state files that enter a backup (profiles.d/* in addition).
	BackupFiles = []string{"vault.sbv", "audit.log", "requests.json", "ca.pem"}
)

func backupAAD(h []byte) []byte { return append([]byte("consigne-backup|"), h...) }

type bfile struct {
	name string
	data []byte
}

func collectState(dir string) ([]bfile, error) {
	var out []bfile
	for _, n := range BackupFiles {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if errors.Is(err, os.ErrNotExist) {
			if n == "vault.sbv" {
				return nil, err
			}
			continue
		}
		if err != nil {
			return nil, err
		}
		if n == "audit.log" { // a line being appended is not part of the snapshot
			if i := bytes.LastIndexByte(b, '\n'); i >= 0 {
				b = b[:i+1]
			} else {
				b = nil
			}
		}
		out = append(out, bfile{n, b})
	}
	ents, err := os.ReadDir(filepath.Join(dir, "profiles.d"))
	if err == nil {
		for _, e := range ents {
			if !e.Type().IsRegular() { // no symbolic links, no subdirectories
				continue
			}
			b, err := os.ReadFile(filepath.Join(dir, "profiles.d", e.Name()))
			if err != nil {
				return nil, err
			}
			out = append(out, bfile{"profiles.d/" + e.Name(), b})
		}
	}
	return out, nil
}

// WriteBackup writes an encrypted backup of the state directory into outDir and returns its path and SHA-256.
// The vault must be an unlocked v2 vault. A file named "<backup>.sha256" ("<hex>  <name>") is written beside it.
func (v *Vault) WriteBackup(stateDir, outDir string) (path, sum string, err error) {
	if v.ver != 2 {
		return "", "", errors.New("backup: needs a v2 vault (consigne migrate-v2)")
	}
	if v.key == nil {
		return "", "", errors.New("vault locked")
	}
	files, err := collectState(stateDir)
	if err != nil {
		return "", "", err
	}
	slots, err := slotsOf(files[0].data) // vault.sbv is first; the slots of the file as backed up
	if err != nil {
		return "", "", err
	}
	var tb bytes.Buffer
	zw := gzip.NewWriter(&tb)
	tw := tar.NewWriter(zw)
	now := time.Now().UTC()
	for _, f := range files {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o600, Size: int64(len(f.data)), ModTime: now, Typeflag: tar.TypeReg}); err != nil {
			return "", "", err
		}
		if _, err := tw.Write(f.data); err != nil {
			return "", "", err
		}
	}
	if err := tw.Close(); err != nil {
		return "", "", err
	}
	if err := zw.Close(); err != nil {
		return "", "", err
	}
	g, err := newGCM(v.key.Bytes())
	if err != nil {
		return "", "", err
	}
	nonce := make([]byte, g.NonceSize())
	rand.Read(nonce)
	hj, _ := json.Marshal(backupHeader{V: 1, Created: now.Format(time.RFC3339), Slots: slots, Nonce: b64(nonce)})
	ct := g.Seal(nil, nonce, tb.Bytes(), backupAAD(hj))
	secmem.Zero(tb.Bytes())
	var out bytes.Buffer
	out.WriteString(backupMagic)
	binary.Write(&out, binary.BigEndian, uint32(len(hj)))
	out.Write(hj)
	out.Write(ct)

	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return "", "", err
	}
	base := "consigne-backup-" + now.Format("20060102T150405.000Z") + ".cgbk"
	final := filepath.Join(outDir, base)
	if _, err := os.Lstat(final); err == nil {
		return "", "", errors.New("backup: " + base + " already exists; nothing overwritten")
	}
	part := final + ".part"
	if err := writeSynced(part, out.Bytes(), false); err != nil {
		return "", "", err
	}
	if err := os.Rename(part, final); err != nil {
		return "", "", err
	}
	h := sha256.Sum256(out.Bytes())
	sum = hex.EncodeToString(h[:])
	if err := writeSynced(final+".sha256", []byte(sum+"  "+base+"\n"), false); err != nil {
		return "", "", err
	}
	syncDir(outDir)
	return final, sum, nil
}

// VerifyBackupSum checks a backup file against its ".sha256" companion (a missing companion is an error).
func VerifyBackupSum(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	want, err := os.ReadFile(path + ".sha256")
	if err != nil {
		return errors.New("backup: companion .sha256 file not found")
	}
	f := strings.Fields(string(want))
	h := sha256.Sum256(b)
	if len(f) == 0 || f[0] != hex.EncodeToString(h[:]) {
		return errors.New("backup: SHA-256 does not match: the file is damaged or altered")
	}
	return nil
}

// OpenBackup decrypts a backup with the passphrase or (recovery=true) the recovery key alone and returns its files.
func OpenBackup(path string, cred []byte, recovery bool) (map[string][]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(raw) < len(backupMagic)+4 || string(raw[:len(backupMagic)]) != backupMagic {
		return nil, ErrBadBackup
	}
	hl := int(binary.BigEndian.Uint32(raw[len(backupMagic):]))
	rest := raw[len(backupMagic)+4:]
	if hl <= 0 || hl > len(rest) {
		return nil, ErrBadBackup
	}
	hj, ct := rest[:hl], rest[hl:]
	var h backupHeader
	if json.Unmarshal(hj, &h) != nil || h.V != 1 {
		return nil, ErrBadBackup
	}
	master, err := unwrapMaster(h.Slots, cred, recovery)
	if err != nil {
		return nil, err
	}
	defer master.Wipe()
	g, err := newGCM(master.Bytes())
	if err != nil {
		return nil, err
	}
	nonce := unb64(h.Nonce)
	if len(nonce) != g.NonceSize() {
		return nil, ErrBadBackup
	}
	pt, err := g.Open(nil, nonce, ct, backupAAD(hj))
	if err != nil {
		return nil, ErrBadBackup
	}
	defer secmem.Zero(pt)
	zr, err := gzip.NewReader(bytes.NewReader(pt))
	if err != nil {
		return nil, ErrBadBackup
	}
	tr := tar.NewReader(zr)
	files := map[string][]byte{}
	for {
		hd, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, ErrBadBackup
		}
		if !allowedBackupName(hd.Name) || hd.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("backup: unexpected entry %q", hd.Name)
		}
		b, err := io.ReadAll(io.LimitReader(tr, 1<<30))
		if err != nil {
			return nil, ErrBadBackup
		}
		files[hd.Name] = b
	}
	return files, nil
}

func allowedBackupName(n string) bool {
	for _, a := range BackupFiles {
		if n == a {
			return true
		}
	}
	if rest, ok := strings.CutPrefix(n, "profiles.d/"); ok {
		return rest != "" && rest != "." && rest != ".." && !strings.ContainsAny(rest, `/\`)
	}
	return false
}

// RestoreBackup decrypts a backup (after checking its SHA-256 companion, when present) and writes its files into
// destDir, which must not exist or be empty: nothing is overwritten.
func RestoreBackup(path string, cred []byte, recovery bool, destDir string) ([]string, error) {
	if _, err := os.Stat(path + ".sha256"); err == nil {
		if err := VerifyBackupSum(path); err != nil {
			return nil, err
		}
	}
	files, err := OpenBackup(path, cred, recovery)
	if err != nil {
		return nil, err
	}
	if ents, err := os.ReadDir(destDir); err == nil && len(ents) > 0 {
		return nil, errors.New("restore: " + destDir + " is not empty; nothing overwritten")
	}
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return nil, err
	}
	var names []string
	for n, b := range files {
		dst := filepath.Join(destDir, filepath.FromSlash(n))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return nil, err
		}
		if err := writeSynced(dst, b, false); err != nil {
			return nil, err
		}
		names = append(names, n)
	}
	return names, nil
}

// unwrapMaster opens the master key from a set of slots (shared by vault files and backups).
func unwrapMaster(slots []slot, cred []byte, recovery bool) (*secmem.Buf, error) {
	if recovery {
		rk, err := ParseRecoveryKey(cred)
		if err != nil {
			return nil, err
		}
		kek := recoveryKEK(rk)
		secmem.Zero(rk)
		defer secmem.Zero(kek)
		for _, s := range slots {
			if s.Type == slotRecovery {
				if m, err := openSealed(kek, string(s.aad()), sealed{s.Nonce, s.CT}); err == nil {
					return m, nil
				}
			}
		}
		return nil, ErrBadRecoveryKey
	}
	for _, s := range slots {
		if s.Type != slotPass || s.Iter < 1 {
			continue
		}
		kek, err := derive(cred, unb64(s.Salt), s.Iter)
		if err != nil {
			return nil, err
		}
		m, err := openSealed(kek.Bytes(), string(s.aad()), sealed{s.Nonce, s.CT})
		kek.Wipe()
		if err == nil {
			return m, nil
		}
	}
	return nil, ErrBadPassphrase
}
