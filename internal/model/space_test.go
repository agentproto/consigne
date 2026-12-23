package model

import "testing"

func TestSpaceOf(t *testing.T) {
	for name, want := range map[string]string{
		"acme/prod/api/STRIPE_KEY":          "acme/prod",
		"acme/prod/STRIPE_KEY":              "acme/prod",
		"keep":                              LegacySpace,
		"svc/a":                             LegacySpace,
		"google/alice@example.com/password": LegacySpace,
		"Acme/prod/KEY":                     LegacySpace,
		"a/b/c/d/e":                         LegacySpace,
		"legacy/prod/KEY":                   LegacySpace,
	} {
		if got := SpaceOf(name); got != want {
			t.Errorf("SpaceOf(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestCheckNewName(t *testing.T) {
	for _, ok := range []string{"acme/prod/api/STRIPE_KEY", "acme/prod/KEY", "flat", "svc/a", "a-b/c_d/e.f@g"} {
		if err := CheckNewName(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"Acme/prod/KEY", "acme/Prod/KEY", "acme/prod/API/KEY", "acme//KEY", "-a/prod/KEY", "legacy/prod/KEY", "a/b/c/d/e", "acme/prod/api/ST RIPE"} {
		if err := CheckNewName(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if !ValidSpace("acme/prod") || !ValidSpace("legacy") || ValidSpace("acme") || ValidSpace("a/b/c") || ValidSpace("Acme/prod") {
		t.Error("ValidSpace")
	}
}
