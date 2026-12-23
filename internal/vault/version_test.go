package vault

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/agentproto/consigne/internal/model"
	"github.com/agentproto/consigne/internal/secmem"
)

// oldBinaryAccepts mirrors the header check of binaries that predate per-space settings: only version 1.
func oldBinaryAccepts(t *testing.T, path string) bool {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var h header
	return json.Unmarshal(raw, &h) == nil && h.V == 1
}

func TestSpacesSettingsRaiseTheFormatVersion(t *testing.T) {
	p := filepath.Join(t.TempDir(), "v.sbv")
	pass := []byte("test passphrase")
	v, err := createV1(p, pass, Meta{}) // legacy single-blob layout (Create now writes the key-slot layout)
	if err != nil {
		t.Fatal(err)
	}
	if !oldBinaryAccepts(t, p) { // fixture: a vault without settings is still a version 1 file
		t.Fatal("a plain vault must stay readable by older binaries")
	}
	c := &Content{Meta: Meta{Spaces: map[string]model.SpaceSettings{"acme/prod": {Policy: model.PolicyDeny}}}, Values: map[string]*secmem.Buf{}}
	if err := v.Save(c); err != nil {
		t.Fatal(err)
	}
	if oldBinaryAccepts(t, p) {
		t.Fatal("an older binary would open (and then rewrite without policies) a vault that holds space policies")
	}
	// this binary reads it back, policies intact
	_, c2, err := Open(p, pass)
	if err != nil || c2.Meta.Spaces["acme/prod"].Policy != model.PolicyDeny {
		t.Fatalf("%v %+v", err, c2)
	}
	// removing every setting returns to version 1
	c2.Meta.Spaces = nil
	v2, _, _ := Open(p, pass)
	if err := v2.Save(c2); err != nil {
		t.Fatal(err)
	}
	if !oldBinaryAccepts(t, p) {
		t.Fatal("version not lowered when no setting remains")
	}
	// an unknown future version is refused, not guessed
	raw, _ := os.ReadFile(p)
	var h map[string]any
	json.Unmarshal(raw, &h)
	h["v"] = FormatKeySlots + 1
	b, _ := json.Marshal(h)
	os.WriteFile(p, b, 0o600)
	if _, _, err := Open(p, pass); err == nil {
		t.Fatal("unknown version opened")
	}
}
