package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"happy.local/happy/internal/identity"
)

func TestSettingsStartWithDefaultsAndRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	policy, e := identity.BuiltinPolicy()
	if e != nil {
		t.Fatal(e)
	}
	g, e := OpenWithOptions(path, OpenOptions{PasswordPolicy: policy})
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	defaults := g.Settings()
	if defaults != (Settings{InstanceName: "Happy", Appearance: Appearance{Theme: "system", Brand: "jize"}, Language: "zh-Hans", PasswordMinLength: policy.MinimumLength()}) {
		t.Fatalf("wrong defaults: %+v", defaults)
	}
	want := Settings{InstanceName: " Home ", Appearance: Appearance{Theme: "dark", Brand: "molin"}, Language: "en", PasswordMinLength: 20}
	stored, e := g.UpdateSettings(want)
	if e != nil {
		t.Fatal(e)
	}
	want.InstanceName = "Home"
	if stored != want || g.Settings() != want {
		t.Fatalf("stored %+v, want %+v", stored, want)
	}
	info, e := os.Stat(filepath.Join(filepath.Dir(path), settingsName))
	if e != nil || info.Mode().Perm() != 0600 {
		t.Fatal("settings file is not private", e)
	}
	// The shortest password follows the setting from now on.
	passwords := g.accountPolicy.PasswordsFor("alice", "Alice")
	if e = passwords.ValidateAdmission(strings.Repeat("k", 19)); e == nil || e.Error() != "password_invalid" {
		t.Fatal("the configured minimum was not applied", e)
	}
	if e = passwords.ValidateAdmission("amber lantern violet harbor stone"); e != nil {
		t.Fatal(e)
	}
	if _, e = passwords.Hash("qwertyuiopasdfghjklzxcvbnm"); e == nil || e.Error() != "password_blocked" {
		t.Fatal("the weak-password list was lost", e)
	}
	g.Close()
	reopened, e := OpenWithOptions(path, OpenOptions{PasswordPolicy: policy})
	if e != nil {
		t.Fatal("settings did not survive a reopen", e)
	}
	defer reopened.Close()
	if reopened.Settings() != want || reopened.accountPolicy.MinimumLength() != 20 {
		t.Fatalf("reopened settings %+v", reopened.Settings())
	}
}

func TestSettingsMinimumStartsFromThePolicyFile(t *testing.T) {
	declared, e := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"project synthetic fixtures only","license":"CC0 test data","entries":["synthetic blocked passphrase"],"minLength":16}`))
	if e != nil {
		t.Fatal(e)
	}
	g, e := OpenWithOptions(filepath.Join(t.TempDir(), "state.json"), OpenOptions{PasswordPolicy: declared})
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	if g.Settings().PasswordMinLength != 16 || g.accountPolicy.Info().Fingerprint != declared.Info().Fingerprint {
		t.Fatal("a declared minimum was not the starting value", g.Settings().PasswordMinLength)
	}
	if _, e = g.UpdateSettings(Settings{InstanceName: "Happy", Appearance: Appearance{Theme: "system", Brand: "jize"}, Language: "zh-Hans", PasswordMinLength: 12}); e != nil {
		t.Fatal(e)
	}
	if g.accountPolicy.MinimumLength() != 12 || g.accountPolicy.Info().Fingerprint == declared.Info().Fingerprint {
		t.Fatal("the setting did not override the declared minimum")
	}
}

func TestSettingsRejectInvalidValuesAndChangeNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	policy, _ := identity.BuiltinPolicy()
	g, e := OpenWithOptions(path, OpenOptions{PasswordPolicy: policy})
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	before := g.Settings()
	for name, patch := range map[string]func(*Settings){
		"empty name":        func(s *Settings) { s.InstanceName = "  " },
		"long name":         func(s *Settings) { s.InstanceName = strings.Repeat("a", 41) },
		"control character": func(s *Settings) { s.InstanceName = "a\x07b" },
		"unknown theme":     func(s *Settings) { s.Appearance.Theme = "blue" },
		"unknown brand":     func(s *Settings) { s.Appearance.Brand = "" },
		"unknown language":  func(s *Settings) { s.Language = "de" },
		"short minimum":     func(s *Settings) { s.PasswordMinLength = 7 },
		"long minimum":      func(s *Settings) { s.PasswordMinLength = 129 },
	} {
		next := before
		patch(&next)
		if _, e = g.UpdateSettings(next); e == nil || e.Error() != "invalid_input" {
			t.Fatalf("%s accepted: %v", name, e)
		}
	}
	if g.Settings() != before || g.accountPolicy.MinimumLength() != policy.MinimumLength() {
		t.Fatal("a refused update changed the settings")
	}
	if _, e := os.Stat(filepath.Join(filepath.Dir(path), settingsName)); !os.IsNotExist(e) {
		t.Fatal("a refused update wrote the settings file")
	}
}

func TestSettingsFallBackToDefaultsOverAnUnreadableFile(t *testing.T) {
	dir := t.TempDir()
	if e := os.WriteFile(filepath.Join(dir, settingsName), []byte("{not json"), 0600); e != nil {
		t.Fatal(e)
	}
	policy, _ := identity.BuiltinPolicy()
	g, e := OpenWithOptions(filepath.Join(dir, "state.json"), OpenOptions{PasswordPolicy: policy})
	if e != nil {
		t.Fatal("an unreadable settings file stopped the instance", e)
	}
	defer g.Close()
	if g.Settings().InstanceName != "Happy" || g.accountPolicy.MinimumLength() != policy.MinimumLength() {
		t.Fatal("defaults were not used over an unreadable file")
	}
	if _, e = g.UpdateSettings(Settings{InstanceName: "Home", Appearance: Appearance{Theme: "light", Brand: "jize"}, Language: "fr", PasswordMinLength: 12}); e != nil {
		t.Fatal("the unreadable file could not be replaced", e)
	}
	raw, e := os.ReadFile(filepath.Join(dir, settingsName))
	var disk map[string]any
	if e != nil || json.Unmarshal(raw, &disk) != nil || disk["version"] != float64(1) || disk["language"] != "fr" {
		t.Fatalf("settings on disk: %s (%v)", raw, e)
	}
}

func TestSettingsWithoutAPolicyKeepTheValueButAdmitNothing(t *testing.T) {
	g := openTest(t)
	defer g.Close()
	if _, e := g.UpdateSettings(Settings{InstanceName: "Home", Appearance: Appearance{Theme: "system", Brand: "jize"}, Language: "zh-Hans", PasswordMinLength: 12}); e != nil {
		t.Fatal(e)
	}
	if g.accountPolicy != nil || g.Settings().InstanceName != "Home" {
		t.Fatal("a missing policy was invented or the setting was lost")
	}
}
