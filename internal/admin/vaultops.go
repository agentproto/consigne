package admin

import (
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"time"

	"github.com/agentproto/consigne/internal/audit"
	"github.com/agentproto/consigne/internal/vault"
)

type backupState struct {
	mu    sync.Mutex
	timer *time.Timer // debounce
	daily *time.Timer
	stop  bool
}

// RecoveryKeyCreate adds a recovery key to the unlocked vault and returns its text. The caller shows it once
// (the admin CLI prints it on the terminal of the caller); it is not stored and not logged. With replace, an
// existing key is replaced: the passphrase is required, the master key and data keys are rotated, and the
// previous vault file is kept under another name (it still opens with the previous credentials).
func (k *Core) RecoveryKeyCreate(replace bool, pass []byte) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.v == nil || !k.v.Unlocked() {
		return nil, errors.New("vault locked")
	}
	rk, err := k.v.AddRecoveryKey(k.c, replace, pass)
	if err != nil {
		return nil, err
	}
	reason := "created"
	if replace {
		reason = "replaced, master key rotated (previous vault file kept)"
	}
	k.E.Audit.Record(audit.Event{Result: "recovery-key", Reason: reason})
	return rk, nil
}

// BackupNow writes an encrypted backup into BackupDir.
func (k *Core) BackupNow() (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.BackupDir == "" {
		return "", errors.New("no backup directory (serve --backup-dir)")
	}
	if k.v == nil || !k.v.Unlocked() {
		return "", errors.New("vault locked: a backup needs the unlocked vault")
	}
	path, _, err := k.v.WriteBackup(k.Dir, k.BackupDir)
	if err != nil {
		k.E.Audit.Record(audit.Event{Result: "backup-failed", Reason: cleanText(err.Error(), 200)})
		return "", err
	}
	k.E.Audit.Record(audit.Event{Result: "backup", Reason: filepath.Base(path)})
	if k.BackupKeep > 0 {
		if n, _ := vault.PruneBackups(k.BackupDir, k.BackupKeep); n > 0 {
			k.E.Audit.Record(audit.Event{Result: "backup-pruned", Reason: fmt.Sprintf("%d old backup file(s) removed (keeping %d)", n, k.BackupKeep)})
		}
	}
	return path, nil
}

// scheduleBackup is called after every vault write (with the Core lock held: it must not take it).
func (k *Core) scheduleBackup() {
	if k.BackupDir == "" {
		return
	}
	d := k.BackupDebounce
	if d <= 0 {
		d = 30 * time.Second
	}
	k.bk.mu.Lock()
	defer k.bk.mu.Unlock()
	if k.bk.stop {
		return
	}
	if k.bk.timer != nil {
		k.bk.timer.Stop()
	}
	k.bk.timer = time.AfterFunc(d, func() { k.BackupNow() })
}

// StartBackups arms the daily backup (a backup attempted while locked is retried a minute later).
func (k *Core) StartBackups() {
	if k.BackupDir == "" {
		return
	}
	every := k.BackupDaily
	if every <= 0 {
		every = 24 * time.Hour
	}
	retry := time.Minute
	if every < retry {
		retry = every
	}
	var fire func()
	fire = func() {
		next := every
		if _, err := k.BackupNow(); err != nil && !k.Unlocked() {
			next = retry
		}
		k.bk.mu.Lock()
		defer k.bk.mu.Unlock()
		if !k.bk.stop {
			k.bk.daily = time.AfterFunc(next, fire)
		}
	}
	k.bk.mu.Lock()
	k.bk.daily = time.AfterFunc(every, fire)
	k.bk.mu.Unlock()
}

// StopBackups cancels the pending backups.
func (k *Core) StopBackups() {
	k.bk.mu.Lock()
	defer k.bk.mu.Unlock()
	k.bk.stop = true
	if k.bk.timer != nil {
		k.bk.timer.Stop()
	}
	if k.bk.daily != nil {
		k.bk.daily.Stop()
	}
}
