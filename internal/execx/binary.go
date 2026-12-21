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

// CheckBinary refuses a binary (file or parent directory) that a user other than root or the current owner
// can modify: write permission for the group or for everyone (except a "sticky" directory owned by root), or
// third-party owner. The check follows links (path already resolved by the caller). A fingerprint (@sha256=) replaces
// this check.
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
			return fmt.Errorf("%s belongs to uid %d", p, st.Uid)
		}
		if fi.Mode().Perm()&0o022 != 0 && !(fi.IsDir() && fi.Mode()&os.ModeSticky != 0 && st.Uid == 0) {
			return fmt.Errorf("%s is writable by the group or everyone (%04o)", p, fi.Mode().Perm())
		}
		if p == "/" || filepath.Dir(p) == p {
			return nil
		}
	}
}

// FileSHA256: hexadecimal fingerprint of a file.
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
