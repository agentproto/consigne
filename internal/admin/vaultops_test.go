package admin

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentproto/consigne/internal/vault"
)

func TestRecoveryKeyThroughCore(t *testing.T) {
	k := newCore(t)
	if _, err := k.AddOpts("acme/prod/api/K", []byte("TEST_CANARY_SECRET_recovery_core"), rule0, AddOpts{}); err != nil {
		t.Fatal(err)
	}
	rk, err := k.RecoveryKeyCreate(false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.RecoveryKeyCreate(false, nil); err == nil {
		t.Fatal("existing recovery key replaced without being asked")
	}
	if bytes.Contains(logBuf.Bytes(), rk) || !strings.Contains(logBuf.String(), `"recovery-key"`) {
		t.Fatalf("audit log: %s", logBuf.String())
	}
	_, c, err := vault.OpenRecovery(k.VaultPath(), rk)
	if err != nil {
		t.Fatal(err)
	}
	if string(c.Values["acme/prod/api/K"].Bytes()) != "TEST_CANARY_SECRET_recovery_core" {
		t.Fatal("value differs")
	}
	if _, err := k.RecoveryKeyCreate(true, []byte("wrong passphrase!!")); err == nil {
		t.Fatal("replace accepted without the passphrase")
	}
	rk2, err := k.RecoveryKeyCreate(true, []byte("test passphrase 123"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := vault.OpenRecovery(k.VaultPath(), rk); err == nil {
		t.Fatal("old recovery key opens the rotated vault")
	}
	if _, _, err := vault.OpenRecovery(k.VaultPath(), rk2); err != nil {
		t.Fatal(err)
	}
	if _, err := k.AddOpts("acme/prod/api/K2", []byte("TEST_CANARY_SECRET_after_rotation"), rule0, AddOpts{}); err != nil { // the daemon keeps working on the new keys
		t.Fatal(err)
	}
	if n, _ := vault.FileVersion(k.VaultPath()); n != vault.FormatKeySlots {
		t.Fatalf("a new vault is v%d", n)
	}
}

func TestBackupAfterWriteDebouncedAndOnDemand(t *testing.T) {
	k := newCore(t)
	k.Lock()
	k.BackupDir = filepath.Join(t.TempDir(), "bk")
	k.BackupDebounce = 100 * time.Millisecond
	if err := k.Unlock([]byte("test passphrase 123")); err != nil {
		t.Fatal(err)
	}
	defer k.StopBackups()
	for i, n := range []string{"acme/prod/api/A", "acme/prod/api/B", "acme/prod/api/C"} { // a burst of writes
		if _, err := k.AddOpts(n, []byte("TEST_CANARY_SECRET_backup_core_"+string(rune('a'+i))), rule0, AddOpts{}); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	var files []string
	for time.Now().Before(deadline) {
		files, _ = filepath.Glob(filepath.Join(k.BackupDir, "*.cgbk"))
		if len(files) > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(files) != 1 {
		t.Fatalf("expected one debounced backup, got %v", files)
	}
	time.Sleep(300 * time.Millisecond)
	if again, _ := filepath.Glob(filepath.Join(k.BackupDir, "*.cgbk")); len(again) != 1 {
		t.Fatalf("burst produced %d backups", len(again))
	}
	raw, _ := os.ReadFile(files[0])
	if bytes.Contains(raw, []byte("TEST_CANARY_SECRET")) {
		t.Fatal("clear text in the backup")
	}
	if err := vault.VerifyBackupSum(files[0]); err != nil {
		t.Fatal(err)
	}
	// the backup opens with the recovery key alone
	rk, _ := k.RecoveryKeyCreate(false, nil)
	p, err := k.BackupNow()
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "restored")
	if _, err := vault.RestoreBackup(p, rk, true, dest); err != nil {
		t.Fatal(err)
	}
	if _, c, err := vault.OpenRecovery(filepath.Join(dest, "vault.sbv"), rk); err != nil || len(c.Meta.Secrets) != 3 {
		t.Fatalf("restored vault: %v", err)
	}
	// locked: no backup possible
	k.Lock()
	if _, err := k.BackupNow(); err == nil {
		t.Fatal("backup while locked")
	}
}

func TestDailyBackup(t *testing.T) {
	k := newCore(t)
	k.BackupDir = filepath.Join(t.TempDir(), "bk")
	k.BackupDaily = 150 * time.Millisecond
	k.StartBackups()
	defer k.StopBackups()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if f, _ := filepath.Glob(filepath.Join(k.BackupDir, "*.cgbk")); len(f) >= 2 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the periodic backup did not repeat")
}
