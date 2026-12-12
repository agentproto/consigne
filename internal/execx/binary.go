package execx

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// CheckBinary refuse un binaire (fichier ou dossier parent) qu'un autre utilisateur que root ou le propriétaire courant
// peut modifier : droit d'écriture pour le groupe ou pour tous (hors dossier « sticky » appartenant à root), ou
// propriétaire tiers. Le contrôle suit les liens (chemin déjà résolu par l'appelant). Une empreinte (@sha256=) remplace
// ce contrôle.
func CheckBinary(path string) error {
	uid := uint32(os.Getuid())
	for p := path; ; p = filepath.Dir(p) {
		fi, err := os.Stat(p)
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return errors.New("droits illisibles")
		}
		if st.Uid != 0 && st.Uid != uid {
			return fmt.Errorf("%s appartient à l'uid %d", p, st.Uid)
		}
		if fi.Mode().Perm()&0o022 != 0 && !(fi.IsDir() && fi.Mode()&os.ModeSticky != 0 && st.Uid == 0) {
			return fmt.Errorf("%s est modifiable par le groupe ou tous (%04o)", p, fi.Mode().Perm())
		}
		if p == "/" || filepath.Dir(p) == p {
			return nil
		}
	}
}

// FileSHA256 : empreinte hexadécimale d'un fichier.
func FileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
