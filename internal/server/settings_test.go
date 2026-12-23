package server

import (
	"net/http"
	"strings"
	"testing"

	"happy.local/happy/internal/identity"
)

const settingsBody = `{"instanceName":"Home","appearance":{"theme":"dark","brand":"molin"},"language":"en","passwordMinLength":20}`

func TestPublicSettingsNeedNoSession(t *testing.T) {
	s := freshSetupServer(t)
	w := request(s, "GET", "/api/settings/public", "", nil)
	// What the setup and sign-in pages need before anyone has signed in.
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"instanceName":"Happy","appearance":{"theme":"system","brand":"jize"},"language":"zh-Hans","passwordMinLength":12}` || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("a fresh instance did not publish its public settings", w.Code, w.Body.String())
	}
	if w = request(s, "POST", "/api/settings/public", `{}`, nil); w.Code != 405 {
		t.Fatal("public settings accepted a write", w.Code)
	}
}

func TestSettingsAreReadableAndWritableByAnUnscopedOwnerOnly(t *testing.T) {
	s := enrolledFixture(t, identity.Account{Username: "fixture-reader", DisplayName: "Synthetic reader", Role: "viewer"})
	if w := request(s, "GET", "/api/settings", "", nil); w.Code != 401 {
		t.Fatal("settings without a session", w.Code)
	}
	owner, status := passwordSignIn(t, s, "}")
	if status != 200 {
		t.Fatal(status)
	}
	w := request(s, "GET", "/api/settings", "", owner)
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"instanceName":"Happy","appearance":{"theme":"system","brand":"jize"},"language":"zh-Hans","passwordMinLength":12}` {
		t.Fatal("default settings", w.Code, w.Body.String())
	}
	w = request(s, "PUT", "/api/settings", settingsBody, owner)
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"instanceName":"Home","appearance":{"theme":"dark","brand":"molin"},"language":"en","passwordMinLength":20}` {
		t.Fatal("settings were not stored", w.Code, w.Body.String())
	}
	if public := request(s, "GET", "/api/settings/public", "", nil); public.Code != 200 || strings.TrimSpace(public.Body.String()) != `{"instanceName":"Home","appearance":{"theme":"dark","brand":"molin"},"language":"en","passwordMinLength":20}` {
		t.Fatal("public settings did not follow", public.Body.String())
	}
	// The new minimum applies to the next password, not to the one already set.
	reader, status := passwordReaderSignIn(t, s)
	if status != 200 {
		t.Fatal(status)
	}
	for _, method := range []string{"GET", "PUT"} {
		body := ""
		if method == "PUT" {
			body = settingsBody
		}
		if w := request(s, method, "/api/settings", body, reader); w.Code != 403 || strings.TrimSpace(w.Body.String()) != `{"code":"forbidden"}` {
			t.Fatal("a viewer reached the settings", method, w.Code, w.Body.String())
		}
	}
	if current := request(s, "GET", "/api/settings", "", owner); strings.TrimSpace(current.Body.String()) != `{"instanceName":"Home","appearance":{"theme":"dark","brand":"molin"},"language":"en","passwordMinLength":20}` {
		t.Fatal("a viewer's write changed the settings")
	}
}

func TestSettingsRejectMalformedAndOutOfRangeInput(t *testing.T) {
	s := enrolledFixture(t)
	owner, status := passwordSignIn(t, s, "}")
	if status != 200 {
		t.Fatal(status)
	}
	for _, body := range []string{
		``, `{}`, `null`, strings.Replace(settingsBody, `"dark"`, `"blue"`, 1), strings.Replace(settingsBody, `"molin"`, `"neon"`, 1),
		strings.Replace(settingsBody, `"en"`, `"de"`, 1), strings.Replace(settingsBody, `20`, `7`, 1), strings.Replace(settingsBody, `"Home"`, `"  "`, 1),
		// Keys must be spelled exactly, at both levels, and each appear once.
		strings.Replace(settingsBody, `"language":"en"`, `"Language":"en"`, 1),
		strings.Replace(settingsBody, `"theme":"dark"`, `"Theme":"dark"`, 1),
		strings.Replace(settingsBody, `"language":"en"`, `"language":"en","language":"fr"`, 1),
		strings.Replace(settingsBody, `"theme":"dark",`, ``, 1),
		strings.Replace(settingsBody, `"passwordMinLength":20`, ``, 1),
		// Nulls, wrong kinds and non-integer numbers are not defaults.
		strings.Replace(settingsBody, `"Home"`, `null`, 1), strings.Replace(settingsBody, `"Home"`, `42`, 1),
		strings.Replace(settingsBody, `20`, `12.5`, 1), strings.Replace(settingsBody, `20`, `12.0`, 1), strings.Replace(settingsBody, `20`, `1.2e1`, 1),
		strings.Replace(settingsBody, `20`, `"20"`, 1), strings.Replace(settingsBody, `20`, `null`, 1),
		strings.Replace(settingsBody, `"appearance":{"theme":"dark","brand":"molin"}`, `"appearance":null`, 1),
		strings.Replace(settingsBody, `"passwordMinLength":20`, `"passwordMinLength":20,"extra":1`, 1),
		settingsBody + `{}`,
	} {
		if w := request(s, "PUT", "/api/settings", body, owner); w.Code != 400 || strings.TrimSpace(w.Body.String()) != `{"code":"invalid_input"}` {
			t.Fatalf("%q: %d %s", body, w.Code, w.Body.String())
		}
	}
	if w := request(s, "POST", "/api/settings", settingsBody, owner); w.Code == 200 {
		t.Fatal("settings accepted an unknown method")
	}
	if current := request(s, "GET", "/api/settings", "", owner); !strings.Contains(current.Body.String(), `"instanceName":"Happy"`) {
		t.Fatal("a refused write changed the settings")
	}
}

func passwordReaderSignIn(t *testing.T, s *Server) (*http.Cookie, int) {
	t.Helper()
	intent := request(s, "GET", "/api/auth/mode", "", nil).Result().Cookies()[0]
	w := request(s, "POST", "/api/login", `{"username":"fixture-reader","password":"synthetic enrolled server fixture"}`, intent)
	if len(w.Result().Cookies()) == 1 {
		return w.Result().Cookies()[0], w.Code
	}
	return nil, w.Code
}
