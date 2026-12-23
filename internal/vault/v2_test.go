package vault

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agentproto/consigne/internal/model"
	"github.com/agentproto/consigne/internal/secmem"
)

// Fixed passphrase and canary: TEST ONLY.
const (
	testPass = "test-only passphrase for the v1 fixture"
	canary   = "TEST_CANARY_SECRET_v2_0123456789"
)

var fixtureNames = []string{"acme/prod/api/STRIPE_KEY", "acme/dev/api/STRIPE_KEY", "beta/prod/DB_URL", "old_flat_name"}

func fixtureContent() *Content {
	c := &Content{
		Meta:    Meta{CACertPEM: "-----CERT (test)-----", FakeKey: "00ff"},
		Values:  map[string]*secmem.Buf{},
		CAKey:   secmem.FromBytes([]byte("test-ca-key-" + canary)),
		SealKey: secmem.FromBytes([]byte("test-seal-key-" + canary)),
	}
	for _, n := range fixtureNames {
		c.Meta.Secrets = append(c.Meta.Secrets, model.SecretMeta{ID: "id-" + n, Name: n, Fake: "fake-" + n, Note: "note " + n})
		c.Values[n] = secmem.FromBytes([]byte(canary + "|" + n))
	}
	return c
}

// makeV1 builds the reference v1 vault of the tests in dir and returns its path.
func makeV1(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "vault.sbv")
	v, err := createV1(p, []byte(testPass), Meta{})
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Save(fixtureContent()); err != nil {
		t.Fatal(err)
	}
	v.Lock()
	return p
}

func assertFixture(t *testing.T, c *Content) {
	t.Helper()
	if len(c.Damaged) != 0 {
		t.Fatalf("damaged: %v", c.Damaged)
	}
	want := fixtureContent()
	if !sameContent(want, c) {
		t.Fatal("content differs from the fixture")
	}
	for i, s := range c.Meta.Secrets {
		if s.Name != fixtureNames[i] {
			t.Fatalf("order changed: %v", c.Meta.Secrets)
		}
	}
}

func TestV1KeepsWorking(t *testing.T) {
	p := makeV1(t, t.TempDir())
	v, c, err := Open(p, []byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	assertFixture(t, c)
	c.Values["old_flat_name"] = secmem.FromBytes([]byte("changed"))
	if err := v.Save(c); err != nil || v.Version() != 1 {
		t.Fatalf("v1 save: %v version %d", err, v.Version())
	}
	if n, _ := FileVersion(p); n != 1 {
		t.Fatalf("file became v%d without migration", n)
	}
	if _, _, err := OpenRecovery(p, []byte("AAAAA")); err == nil {
		t.Fatal("v1 has no recovery key")
	}
}

func TestMigrateSameContentAndKeepsV1(t *testing.T) {
	dir := t.TempDir()
	p := makeV1(t, dir)
	orig, _ := os.ReadFile(p)
	kept, err := MigrateV2(p, []byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(kept); !bytes.Equal(b, orig) || kept == p {
		t.Fatal("the v1 file was not kept intact under another name")
	}
	if n, _ := FileVersion(p); n != 2 {
		t.Fatalf("vault is v%d", n)
	}
	v, c, err := Open(p, []byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	if v.Version() != 2 {
		t.Fatal("not v2")
	}
	assertFixture(t, c)
	if _, err := MigrateV2(p, []byte(testPass)); err == nil {
		t.Fatal("second migration accepted")
	}
	// the kept copy still opens as v1
	if v1, c1, err := Open(kept, []byte(testPass)); err != nil || v1.Version() != 1 {
		t.Fatal("kept v1 does not open", err)
	} else {
		assertFixture(t, c1)
	}
	if _, err := MigrateV2(p, []byte("x")); err == nil {
		t.Fatal("expected failure")
	}
}

func TestMigrateWrongPassphraseChangesNothing(t *testing.T) {
	dir := t.TempDir()
	p := makeV1(t, dir)
	orig, _ := os.ReadFile(p)
	if _, err := MigrateV2(p, []byte("not the passphrase")); err != ErrBadPassphrase {
		t.Fatalf("got %v", err)
	}
	if b, _ := os.ReadFile(p); !bytes.Equal(b, orig) {
		t.Fatal("file changed")
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Fatalf("stray files: %v", ents)
	}
}

func TestMigrateCrashKeepsV1Openable(t *testing.T) {
	for _, step := range []string{"tmp-written", "verified", "v1-kept"} {
		t.Run(step, func(t *testing.T) {
			dir := t.TempDir()
			p := makeV1(t, dir)
			orig, _ := os.ReadFile(p)
			crash := errors.New("simulated stop")
			testHook = func(s string) error {
				if s == step {
					return crash
				}
				return nil
			}
			_, err := MigrateV2(p, []byte(testPass))
			testHook = nil
			if !errors.Is(err, crash) {
				t.Fatalf("got %v", err)
			}
			if b, _ := os.ReadFile(p); !bytes.Equal(b, orig) {
				t.Fatal("the vault changed during an interrupted migration")
			}
			v, c, err := Open(p, []byte(testPass))
			if err != nil || v.Version() != 1 {
				t.Fatal("v1 not openable after the stop", err)
			}
			assertFixture(t, c)
			// a retry completes
			if _, err := MigrateV2(p, []byte(testPass)); err != nil {
				t.Fatal(err)
			}
			_, c2, err := Open(p, []byte(testPass))
			if err != nil {
				t.Fatal(err)
			}
			assertFixture(t, c2)
		})
	}
}

func newV2Fixture(t *testing.T) (string, *Vault, *Content) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "vault.sbv")
	v, err := Create(p, []byte(testPass), Meta{})
	if err != nil {
		t.Fatal(err)
	}
	c := fixtureContent()
	if err := v.Save(c); err != nil {
		t.Fatal(err)
	}
	return p, v, c
}

func TestOpenWithRecoveryKeyAlone(t *testing.T) {
	p, v, c := newV2Fixture(t)
	rk, err := v.AddRecoveryKey(c, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.AddRecoveryKey(c, false); !errors.Is(err, ErrRecoveryExists) {
		t.Fatalf("existing key silently replaced: %v", err)
	}
	v.Lock()
	if raw, _ := os.ReadFile(p); bytes.Contains(raw, rk) {
		t.Fatal("recovery key in the vault file")
	}
	v2, c2, err := OpenRecovery(p, rk)
	if err != nil {
		t.Fatal(err)
	}
	assertFixture(t, c2)
	// the recovery key is also accepted with different case/spacing
	lower := []byte(strings.ToLower(strings.ReplaceAll(string(rk), "-", " ")))
	if _, _, err := OpenRecovery(p, lower); err != nil {
		t.Fatal(err)
	}
	// an unrelated key and a typo are refused
	other := FormatRecoveryKey(bytes.Repeat([]byte{7}, 32))
	if _, _, err := OpenRecovery(p, other); err != ErrBadRecoveryKey {
		t.Fatalf("got %v", err)
	}
	typo := append([]byte(nil), rk...)
	typo[0] ^= 1
	if _, _, err := OpenRecovery(p, typo); err == nil {
		t.Fatal("typo accepted")
	}
	// the passphrase is not a recovery key and vice versa
	if _, _, err := Open(p, rk); err != ErrBadPassphrase {
		t.Fatalf("got %v", err)
	}
	// replacing keeps the previous file, which still opens with the previous key
	rk2, err := v2.AddRecoveryKey(c2, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenRecovery(p, rk); err != ErrBadRecoveryKey {
		t.Fatalf("old recovery key still opens the live vault: %v", err)
	}
	if _, _, err := OpenRecovery(p, rk2); err != nil {
		t.Fatal(err)
	}
	prev, _ := filepath.Glob(p + ".prev-*")
	if len(prev) != 1 {
		t.Fatalf("previous file not kept: %v", prev)
	}
	if _, _, err := OpenRecovery(prev[0], rk); err != nil {
		t.Fatal("kept file does not open with the previous key", err)
	}
}

func TestPassphraseChange(t *testing.T) {
	p, v, c := newV2Fixture(t)
	rk, _ := v.AddRecoveryKey(c, false)
	v.Lock()
	kept, err := ChangePassphrase(p, []byte(testPass), false, []byte("a brand new passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Open(p, []byte(testPass)); err != ErrBadPassphrase {
		t.Fatalf("old passphrase still works: %v", err)
	}
	_, c2, err := Open(p, []byte("a brand new passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	assertFixture(t, c2)
	if _, _, err := OpenRecovery(p, rk); err != nil {
		t.Fatal("recovery key lost by the change", err)
	}
	if _, _, err := Open(kept, []byte(testPass)); err != nil { // kept under another name, never overwritten
		t.Fatal(err)
	}
	if _, err := ChangePassphrase(p, []byte("wrong"), false, []byte("x")); err != ErrBadPassphrase {
		t.Fatalf("got %v", err)
	}
	// lost passphrase: the recovery key sets a new one
	if _, err := ChangePassphrase(p, rk, true, []byte("passphrase after recovery")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Open(p, []byte("a brand new passphrase")); err != ErrBadPassphrase {
		t.Fatal("previous passphrase still works")
	}
	if _, _, err := Open(p, []byte("passphrase after recovery")); err != nil {
		t.Fatal(err)
	}
	// v1 is refused
	p1 := makeV1(t, t.TempDir())
	if _, err := ChangePassphrase(p1, []byte(testPass), false, []byte("x")); err == nil {
		t.Fatal("v1 passphrase change accepted")
	}
}

func rewriteSpace(t *testing.T, path, space string, mut func(m map[string]any)) {
	t.Helper()
	pw, _, err := Open(path, []byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	space = sectionID(pw.key.Bytes(), space)
	pw.Lock()
	raw, _ := os.ReadFile(path)
	var f struct {
		V      int                        `json:"v"`
		Slots  json.RawMessage            `json:"slots"`
		Core   json.RawMessage            `json:"core"`
		Spaces map[string]json.RawMessage `json:"spaces"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if mut == nil {
		delete(f.Spaces, space)
	} else {
		var m map[string]any
		json.Unmarshal(f.Spaces[space], &m)
		mut(m)
		f.Spaces[space], _ = json.Marshal(m)
	}
	out, _ := json.Marshal(f)
	os.WriteFile(path, out, 0o600)
}

func TestTamperedSpaceIsIsolated(t *testing.T) {
	flip := func(m map[string]any) {
		s := m["ct"].(string)
		b := []byte(s)
		b[4] ^= 1
		m["ct"] = string(b)
	}
	flipWK := func(m map[string]any) {
		w := m["wk"].(map[string]any)
		b := []byte(w["ct"].(string))
		b[4] ^= 1
		w["ct"] = string(b)
	}
	cases := map[string]func(map[string]any){"body": flip, "wrapped-key": flipWK, "missing": nil}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			p, v, _ := newV2Fixture(t)
			v.Lock()
			rewriteSpace(t, p, "acme/prod", mut)
			v2, c, err := Open(p, []byte(testPass))
			if err != nil {
				t.Fatalf("a damaged space blocked the opening: %v", err)
			}
			if len(c.Damaged) != 1 || c.Damaged[0] != "acme/prod" {
				t.Fatalf("damaged = %v", c.Damaged)
			}
			for _, n := range fixtureNames {
				_, ok := c.Values[n]
				if ok == (model.SpaceOf(n) == "acme/prod") {
					t.Fatalf("%s: isolation wrong (present=%v)", n, ok)
				}
			}
			if len(c.Meta.Secrets) != 3 || c.CAKey == nil {
				t.Fatal("other spaces or core not loaded")
			}
			// a write keeps the damaged section as found and still flags it
			before, _ := os.ReadFile(p)
			c.Values["old_flat_name"] = secmem.FromBytes([]byte("edited"))
			if err := v2.Save(c); err != nil {
				t.Fatal(err)
			}
			_, c2, err := Open(p, []byte(testPass))
			if err != nil || len(c2.Damaged) != 1 || string(c2.Values["old_flat_name"].Bytes()) != "edited" {
				t.Fatalf("after save: %v %v", err, c2.Damaged)
			}
			if name != "missing" {
				id := sectionID(v2.key.Bytes(), "acme/prod")
				var a, b struct{ Spaces map[string]json.RawMessage }
				after, _ := os.ReadFile(p)
				json.Unmarshal(before, &a)
				json.Unmarshal(after, &b)
				if !bytes.Equal(a.Spaces[id], b.Spaces[id]) {
					t.Fatal("the damaged section was altered by a write")
				}
			}
			// writing INTO the damaged space is refused (no silent replacement)
			c2.Meta.Secrets = append(c2.Meta.Secrets, model.SecretMeta{Name: "acme/prod/api/NEW"})
			c2.Values["acme/prod/api/NEW"] = secmem.FromBytes([]byte("v"))
			if err := v2.Save(c2); err == nil {
				t.Fatal("write into a damaged space accepted")
			}
		})
	}
}

func TestCoreTamperIsFatal(t *testing.T) {
	p, v, _ := newV2Fixture(t)
	v.Lock()
	raw, _ := os.ReadFile(p)
	var f map[string]any
	json.Unmarshal(raw, &f)
	core := f["core"].(map[string]any)
	b := []byte(core["ct"].(string))
	b[3] ^= 1
	core["ct"] = string(b)
	out, _ := json.Marshal(f)
	os.WriteFile(p, out, 0o600)
	if _, _, err := Open(p, []byte(testPass)); err == nil {
		t.Fatal("tampered core accepted")
	}
}

func TestSectionsUseDistinctKeys(t *testing.T) {
	p, v, _ := newV2Fixture(t)
	if len(v.dks) != 3 { // acme/prod, acme/dev, beta/prod, legacy = 4 with the flat name
		if len(v.dks) != 4 {
			t.Fatalf("data keys: %d", len(v.dks))
		}
	}
	seen := map[string]bool{}
	for _, k := range v.dks {
		if seen[string(k.Bytes())] {
			t.Fatal("two spaces share a data key")
		}
		seen[string(k.Bytes())] = true
	}
	if bytes.Equal(v.dks["acme/prod"].Bytes(), v.key.Bytes()) {
		t.Fatal("data key equals master key")
	}
	_ = p
}

func TestBackupRestoreWithRecoveryKey(t *testing.T) {
	state := t.TempDir()
	p := filepath.Join(state, "vault.sbv")
	v, err := Create(p, []byte(testPass), Meta{})
	if err != nil {
		t.Fatal(err)
	}
	c := fixtureContent()
	v.Save(c)
	rk, err := v.AddRecoveryKey(c, false)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(state, "audit.log"), []byte("{\"line\":1}\n{\"line\":2}\n{\"partial"), 0o600)
	os.WriteFile(filepath.Join(state, "requests.json"), []byte(`[{"id":"r1"}]`), 0o600)
	os.MkdirAll(filepath.Join(state, "profiles.d"), 0o700)
	os.WriteFile(filepath.Join(state, "profiles.d", "p.json"), []byte(`{"name":"p"}`), 0o600)
	os.WriteFile(filepath.Join(state, "passphrase"), []byte("PASSPHRASE_FILE_"+canary), 0o600) // must never enter a backup
	os.WriteFile(filepath.Join(state, "other.txt"), []byte("not part of the state to back up"), 0o600)
	out := filepath.Join(t.TempDir(), "bk")

	path, sum, err := v.WriteBackup(state, out)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	for _, bad := range []string{canary, "PASSPHRASE_FILE_", "partial", `"line"`, `[{"id":"r1"}]`, "not part"} {
		if bytes.Contains(raw, []byte(bad)) {
			t.Fatalf("clear text %q in the backup", bad)
		}
	}
	if err := VerifyBackupSum(path); err != nil {
		t.Fatal(err)
	}
	if sc, _ := os.ReadFile(path + ".sha256"); !strings.HasPrefix(string(sc), sum+"  ") {
		t.Fatal("sidecar does not carry the hash")
	}
	// restore with the recovery key ALONE, then open the restored vault with it
	dest := filepath.Join(t.TempDir(), "restored")
	names, err := RestoreBackup(path, rk, true, dest)
	if err != nil || len(names) != 4 {
		t.Fatalf("%v %v", names, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "audit.log")); string(b) != "{\"line\":1}\n{\"line\":2}\n" {
		t.Fatalf("audit log: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "profiles.d", "p.json")); string(b) != `{"name":"p"}` {
		t.Fatal("profile not restored")
	}
	for _, n := range []string{"passphrase", "other.txt"} {
		if _, err := os.Stat(filepath.Join(dest, n)); err == nil {
			t.Fatalf("%s was restored", n)
		}
	}
	_, c2, err := OpenRecovery(filepath.Join(dest, "vault.sbv"), rk)
	if err != nil {
		t.Fatal(err)
	}
	assertFixture(t, c2)
	// the passphrase opens the backup as well
	if _, err := OpenBackup(path, []byte(testPass), false); err != nil {
		t.Fatal(err)
	}
	// wrong key, tampering, non-empty destination
	if _, err := OpenBackup(path, FormatRecoveryKey(bytes.Repeat([]byte{9}, 32)), true); err != ErrBadRecoveryKey {
		t.Fatalf("got %v", err)
	}
	if _, err := RestoreBackup(path, rk, true, dest); err == nil {
		t.Fatal("restore into a non-empty directory accepted")
	}
	raw[len(raw)-5] ^= 1
	os.WriteFile(path, raw, 0o600)
	if VerifyBackupSum(path) == nil {
		t.Fatal("tampered backup passes the SHA-256 check")
	}
	if _, err := OpenBackup(path, rk, true); err == nil {
		t.Fatal("tampered backup decrypts")
	}
	// two backups never collide
	if _, _, err := v.WriteBackup(state, out); err != nil {
		t.Fatal(err)
	}
	// v1 cannot be backed up
	p1 := makeV1(t, t.TempDir())
	v1, _, _ := Open(p1, []byte(testPass))
	if _, _, err := v1.WriteBackup(filepath.Dir(p1), out); err == nil {
		t.Fatal("v1 backup accepted")
	}
}

func TestOnSaveCalled(t *testing.T) {
	_, v, c := newV2Fixture(t)
	n := 0
	v.OnSave = func() { n++ }
	v.Save(c)
	if n != 1 {
		t.Fatalf("OnSave called %d times", n)
	}
}

// TestCanaryNeverInClear: whatever the operation, no file written in the directory holds a secret in clear.
func TestCanaryNeverInClear(t *testing.T) {
	dir := t.TempDir()
	p := makeV1(t, dir)
	if _, err := MigrateV2(p, []byte(testPass)); err != nil {
		t.Fatal(err)
	}
	v, c, err := Open(p, []byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	rk, err := v.AddRecoveryKey(c, false)
	if err != nil {
		t.Fatal(err)
	}
	v.Lock()
	if _, err := ChangePassphrase(p, []byte(testPass), false, []byte("another passphrase here")); err != nil {
		t.Fatal(err)
	}
	v, _, _ = Open(p, []byte("another passphrase here"))
	if _, _, err := v.WriteBackup(dir, filepath.Join(dir, "backups")); err != nil {
		t.Fatal(err)
	}
	if _, err := v.AddRecoveryKey(c, true); err != nil {
		t.Fatal(err)
	}
	n := 0
	filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		n++
		b, _ := os.ReadFile(path)
		for _, bad := range append([]string{canary, "STRIPE_KEY", "acme/prod", testPass, "another passphrase here", string(rk)}, strings.Split(string(rk), "-")[0]+"-") {
			if bytes.Contains(b, []byte(bad)) {
				t.Errorf("%q in clear in %s", bad, filepath.Base(path))
			}
		}
		if st, _ := d.Info(); st.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v", path, st.Mode())
		}
		return nil
	})
	if n < 6 {
		t.Fatalf("only %d files examined", n)
	}
}

func TestRecoveryKeyFormat(t *testing.T) {
	k := bytes.Repeat([]byte{0xAB}, 32)
	s := FormatRecoveryKey(k)
	got, err := ParseRecoveryKey(s)
	if err != nil || !bytes.Equal(got, k) {
		t.Fatal(err)
	}
	if _, err := ParseRecoveryKey(s[:len(s)-6]); err == nil {
		t.Fatal("truncated key accepted")
	}
}
