package core

import (
	"encoding/json"
	"happy.local/happy/internal/identity"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Settings are instance-wide preferences that are not service state. They live
// in their own file next to state.json, so changing one never touches services.
type Settings struct {
	InstanceName      string     `json:"instanceName"`
	Appearance        Appearance `json:"appearance"`
	Language          string     `json:"language"`
	PasswordMinLength int        `json:"passwordMinLength"`
}

// Appearance is the look for browsers that made no choice of their own.
type Appearance struct {
	Theme string `json:"theme"`
	Brand string `json:"brand"`
}

const settingsName = "settings.json"

var (
	settingsThemes    = map[string]bool{"system": true, "light": true, "dark": true}
	settingsBrands    = map[string]bool{"jize": true, "molin": true, "cangqiu": true, "yaolu": true}
	settingsLanguages = map[string]bool{"zh-Hans": true, "zh-Hant": true, "lzh-Hant": true, "en": true, "fr": true, "eo": true}
)

type settingsDisk struct {
	Version           int        `json:"version"`
	InstanceName      string     `json:"instanceName"`
	Appearance        Appearance `json:"appearance"`
	Language          string     `json:"language"`
	PasswordMinLength int        `json:"passwordMinLength"`
}

func defaultSettings(base *identity.PasswordPolicy) Settings {
	minimum := identity.PasswordMinLength
	if base != nil {
		minimum = base.MinimumLength()
	}
	return Settings{InstanceName: "Happy", Appearance: Appearance{Theme: "system", Brand: "jize"}, Language: "zh-Hans", PasswordMinLength: minimum}
}

// loadSettings reads the settings file. A missing or damaged one means the
// defaults: nothing but preferences depends on it, and the next save replaces it.
func loadSettings(directory string, base *identity.PasswordPolicy) Settings {
	raw, e := os.ReadFile(filepath.Join(directory, settingsName))
	if e != nil || len(raw) > 16384 {
		return defaultSettings(base)
	}
	var disk settingsDisk
	if json.Unmarshal(raw, &disk) != nil || disk.Version != 1 {
		return defaultSettings(base)
	}
	loaded, e := (Settings{InstanceName: disk.InstanceName, Appearance: disk.Appearance, Language: disk.Language, PasswordMinLength: disk.PasswordMinLength}).validated()
	if e != nil {
		return defaultSettings(base)
	}
	return loaded
}

func (s Settings) validated() (Settings, error) {
	s.InstanceName = strings.TrimSpace(s.InstanceName)
	if length := utf8.RuneCountInString(s.InstanceName); length < 1 || length > 40 {
		return Settings{}, fail("invalid_input")
	}
	for _, r := range s.InstanceName {
		if !unicode.IsPrint(r) {
			return Settings{}, fail("invalid_input")
		}
	}
	if !settingsThemes[s.Appearance.Theme] || !settingsBrands[s.Appearance.Brand] || !settingsLanguages[s.Language] || s.PasswordMinLength < 8 || s.PasswordMinLength > 128 {
		return Settings{}, fail("invalid_input")
	}
	return s, nil
}

// policyForSettings is the admission policy under the configured minimum: the
// loaded one itself while the minimum is unchanged, otherwise a derivative.
func (g *Gateway) policyForSettings() *identity.PasswordPolicy {
	if g.basePolicy == nil || g.basePolicy.MinimumLength() == g.settings.PasswordMinLength {
		return g.basePolicy
	}
	policy, _ := g.basePolicy.WithMinimum(g.settings.PasswordMinLength)
	return policy
}

func (g *Gateway) Settings() Settings {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.settings
}

// UpdateSettings validates and stores the whole settings object, then applies
// the password minimum. A refused update changes nothing.
func (g *Gateway) UpdateSettings(d Settings) (Settings, error) {
	next, e := d.validated()
	if e != nil {
		return Settings{}, e
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return Settings{}, fail("closed")
	}
	// Without a loaded policy there is nothing to derive from; the minimum is
	// then stored for later and whatever admission policy exists is kept.
	var policy *identity.PasswordPolicy
	if g.basePolicy != nil {
		if policy, e = g.basePolicy.WithMinimum(next.PasswordMinLength); e != nil {
			return Settings{}, fail("invalid_input")
		}
	}
	raw, e := json.Marshal(settingsDisk{Version: 1, InstanceName: next.InstanceName, Appearance: next.Appearance, Language: next.Language, PasswordMinLength: next.PasswordMinLength})
	if e != nil {
		return Settings{}, fail("storage_failed")
	}
	if e = writePrivateFile(filepath.Join(filepath.Dir(g.path), settingsName), raw); e != nil {
		return Settings{}, fail("storage_failed")
	}
	g.settings = next
	if policy != nil {
		g.accountPolicy = policy
	}
	return next, nil
}
