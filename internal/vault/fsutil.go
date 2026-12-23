package vault

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"
)

// writeFileAtomic replaces path with data: temporary file in the same directory, fsync, rename, fsync of the
// directory. A crash leaves either the old file or the new one, never a mix. Mode 0600.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := writeSynced(tmp, data, true); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	syncDir(dir)
	return nil
}

// writeSynced writes data to path (0600) and fsyncs it. With trunc, an existing file (our own leftover) is
// truncated; otherwise the file must not exist (O_EXCL): an existing file is never overwritten.
func writeSynced(path string, data []byte, trunc bool) error {
	flags := os.O_WRONLY | os.O_CREATE
	if trunc {
		flags |= os.O_TRUNC
	} else {
		flags |= os.O_EXCL
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
}

// copyExcl copies src to dst (0600, fsync). dst must not exist.
func copyExcl(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	syncDir(filepath.Dir(dst))
	return nil
}

// keepCopy preserves the current file under a new name "<path>.<label>-<UTC time>" and returns that name.
// It never overwrites an existing file.
func keepCopy(path, label string) (string, error) {
	ts := time.Now().UTC().Format("20060102T150405.000Z")
	name := path + "." + label + "-" + ts
	for i := 0; i < 100; i++ {
		cand := name
		if i > 0 {
			cand = name + "-" + string(rune('a'+i%26)) + string(rune('0'+i/26))
		}
		err := copyExcl(path, cand)
		if err == nil {
			return cand, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return "", err
		}
	}
	return "", errors.New("vault: cannot find a free name to keep the previous file")
}

func readFile(path string) ([]byte, error) { return os.ReadFile(path) }
