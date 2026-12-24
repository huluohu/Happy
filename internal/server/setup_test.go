package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

const setupTestPassword = "violet lantern river stone"

func setupBody(extra string) string {
	return `{"username":"alice",` + extra + `"password":"` + setupTestPassword + `","confirm":"` + setupTestPassword + `"}`
}

// freshSetupServer is an instance nobody has set up yet, on plain HTTP.
func freshSetupServer(t *testing.T) *Server {
	t.Helper()
	policy, e := identity.BuiltinPolicy()
	if e != nil {
		t.Fatal(e)
	}
	g, e := core.OpenWithOptions(filepath.Join(t.TempDir(), "state.json"), core.OpenOptions{PasswordPolicy: policy})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(g.Close)
	return New(g, "127.0.0.1:16666", nil)
}

func setupIntent(t *testing.T, s *Server) *http.Cookie {
	t.Helper()
	mode := request(s, "GET", "/api/auth/mode", "", nil)
	if mode.Code != 200 || strings.TrimSpace(mode.Body.String()) != `{"kind":"setup"}` || len(mode.Result().Cookies()) != 1 {
		t.Fatalf("not in setup mode: %d %s", mode.Code, mode.Body.String())
	}
	return mode.Result().Cookies()[0]
}

func TestSetupCreatesOwnerAndSignsInOverPlainHTTP(t *testing.T) {
	s := freshSetupServer(t)
	intent := setupIntent(t, s)
	if w := request(s, "GET", "/api/state", "", nil); w.Code != 401 {
		t.Fatal("an unset instance served private state", w.Code)
	}
	body := setupBody(`"displayName":"Alice",`)
	w := request(s, "POST", "/api/setup", body, intent)
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"ok":true}` || len(w.Result().Cookies()) != 1 {
		t.Fatal("setup did not succeed", w.Code, w.Body.String())
	}
	cookie := w.Result().Cookies()[0]
	if cookie.Name != core.ManagementCookieName || len(cookie.Value) != 64 || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.Secure || cookie.Path != "/" {
		t.Fatalf("unsafe session cookie: %+v", cookie)
	}
	profile := request(s, "GET", "/api/account/me", "", cookie)
	if profile.Code != 200 {
		t.Fatal(profile.Code, profile.Body.String())
	}
	for _, want := range []string{`"username":"alice"`, `"label":"Alice"`, `"role":"owner"`, `"kind":"local-account"`} {
		if !strings.Contains(profile.Body.String(), want) {
			t.Fatalf("profile lacks %s: %s", want, profile.Body.String())
		}
	}
	state := request(s, "GET", "/api/state", "", cookie)
	if state.Code != 200 {
		t.Fatal("the first owner cannot read state", state.Code)
	}
	if mode := request(s, "GET", "/api/auth/mode", "", nil); mode.Code != 200 || strings.TrimSpace(mode.Body.String()) != `{"kind":"local-account"}` {
		t.Fatal("setup stayed open", mode.Code, mode.Body.String())
	}
	if again := request(s, "POST", "/api/setup", body, intent); again.Code != 404 || len(again.Result().Cookies()) != 0 {
		t.Fatal("setup accepted a second owner", again.Code, again.Body.String())
	}
	fresh := request(s, "GET", "/api/auth/mode", "", nil).Result().Cookies()[0]
	if second := request(s, "POST", "/api/setup", strings.ReplaceAll(body, "alice", "mallory"), fresh); second.Code != 404 || len(second.Result().Cookies()) != 0 {
		t.Fatal("setup accepted a second owner with a fresh intent", second.Code)
	}
	for _, raw := range []string{w.Body.String(), profile.Body.String(), state.Body.String()} {
		if strings.Contains(raw, setupTestPassword) || strings.Contains(raw, "$argon2") {
			t.Fatal("a setup response leaked the password")
		}
	}
}

func TestSetupDefaultsTheDisplayNameToTheUsername(t *testing.T) {
	s := freshSetupServer(t)
	intent := setupIntent(t, s)
	w := request(s, "POST", "/api/setup", setupBody(""), intent)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if profile := request(s, "GET", "/api/account/me", "", w.Result().Cookies()[0]); !strings.Contains(profile.Body.String(), `"label":"alice"`) {
		t.Fatal("blank display name was not replaced", profile.Body.String())
	}
}

func TestSetupRefusesBadInputAndStaysOpen(t *testing.T) {
	s := freshSetupServer(t)
	intent := setupIntent(t, s)
	for _, tc := range []struct{ name, body, want string }{
		{"mismatched confirmation", `{"username":"alice","password":"` + setupTestPassword + `","confirm":"` + setupTestPassword + `x"}`, "invalid_input"},
		{"short password", `{"username":"alice","password":"short","confirm":"short"}`, "password_invalid"},
		{"weak password", `{"username":"alice","password":"passwordpassword","confirm":"passwordpassword"}`, "password_blocked"},
		{"password contains username", `{"username":"alice","password":"alice amber lantern stone","confirm":"alice amber lantern stone"}`, "password_blocked"},
		{"upper-case username", `{"username":"Alice","password":"` + setupTestPassword + `","confirm":"` + setupTestPassword + `"}`, "identity_invalid"},
	} {
		w := request(s, "POST", "/api/setup", tc.body, intent)
		if w.Code != 400 || strings.TrimSpace(w.Body.String()) != `{"code":"`+tc.want+`"}` || len(w.Result().Cookies()) != 0 {
			t.Fatalf("%s: %d %q", tc.name, w.Code, w.Body.String())
		}
	}
	setupIntent(t, s)
	for _, name := range []string{"alice", "Alice"} {
		if w := request(s, "POST", "/api/login", `{"username":"`+name+`","password":"`+setupTestPassword+`"}`, intent); w.Code != 401 {
			t.Fatal("a refused setup left a usable account", name, w.Code)
		}
	}
}

func TestSetupRejectsAmbiguousInput(t *testing.T) {
	s := freshSetupServer(t)
	intent := setupIntent(t, s)
	good := setupBody("")
	for _, raw := range []string{
		``, `{}`, `null`, `[]`, good + `{}`,
		strings.Replace(good, `"username"`, `"Username"`, 1),
		strings.Replace(good, `"password":"`+setupTestPassword+`",`, ``, 1),
		strings.Replace(good, `"password"`, `"password":"x"`, 1),
		strings.Replace(good, `"username":"alice"`, `"username":42`, 1),
		strings.Replace(good, `"username":"alice"`, `"username":"alice","extra":"x"`, 1),
		`{"username":"alice","displayName":"` + strings.Repeat("a", 81) + `","password":"` + setupTestPassword + `","confirm":"` + setupTestPassword + `"}`,
		`{"username":"` + strings.Repeat("a", 49) + `","password":"` + setupTestPassword + `","confirm":"` + setupTestPassword + `"}`,
		`{"username":"alice","password":"` + setupTestPassword + `","confirm":"` + setupTestPassword + `","x":"` + `\ud800` + `"}`,
	} {
		w := request(s, "POST", "/api/setup", raw, intent)
		if w.Code != 400 || strings.TrimSpace(w.Body.String()) != `{"code":"invalid_input"}` || len(w.Result().Cookies()) != 0 || strings.Contains(w.Body.String(), setupTestPassword) {
			t.Fatalf("%q: %d %s", raw, w.Code, w.Body.String())
		}
	}
	if w := request(s, "GET", "/api/setup", "", intent); w.Code != 405 {
		t.Fatal("setup accepted a read", w.Code)
	}
	r := httptest.NewRequest("POST", "http://127.0.0.1:16666/api/setup", strings.NewReader(good))
	r.Header.Set("Origin", "http://127.0.0.1:16666")
	r.Header.Set("Content-Type", "text/plain")
	out := httptest.NewRecorder()
	s.ServeHTTP(out, r)
	if out.Code != 415 {
		t.Fatal("setup accepted a non-JSON body", out.Code)
	}
	r = httptest.NewRequest("POST", "http://127.0.0.1:16666/api/setup", strings.NewReader(good))
	r.Header.Set("Origin", "https://attacker.example")
	r.Header.Set("Content-Type", "application/json")
	r.AddCookie(intent)
	out = httptest.NewRecorder()
	s.ServeHTTP(out, r)
	if out.Code != 403 {
		t.Fatal("setup accepted a cross-origin request", out.Code)
	}
}

func TestSetupNeedsLiveLoginIntent(t *testing.T) {
	s := freshSetupServer(t)
	body := setupBody("")
	for _, cookie := range []*http.Cookie{nil, {Name: core.ManagementLoginIntentCookieName, Value: strings.Repeat("a", 64)}} {
		if w := request(s, "POST", "/api/setup", body, cookie); w.Code != 401 || strings.TrimSpace(w.Body.String()) != `{"code":"unauthorized"}` || len(w.Result().Cookies()) != 0 {
			t.Fatal("setup without browser intent", w.Code, w.Body.String())
		}
	}
	intent := setupIntent(t, s)
	s.mu.Lock()
	value := s.loginIntents[intent.Value]
	value.expires = time.Now().Add(-time.Second)
	s.loginIntents[intent.Value] = value
	s.mu.Unlock()
	if w := request(s, "POST", "/api/setup", body, intent); w.Code != 401 {
		t.Fatal("setup accepted an expired intent", w.Code)
	}
	if s.gateway.AuthenticationMode() != "setup" {
		t.Fatal("an intent-less request created an owner")
	}
}

func TestSetupIsRateLimitedPerSource(t *testing.T) {
	s := freshSetupServer(t)
	intent := setupIntent(t, s)
	wrong := `{"username":"alice","password":"` + setupTestPassword + `","confirm":"mismatch"}`
	for i := 0; i < 8; i++ {
		if w := request(s, "POST", "/api/setup", wrong, intent); w.Code != 400 {
			t.Fatal("attempt", i, w.Code, w.Body.String())
		}
	}
	w := request(s, "POST", "/api/setup", setupBody(""), intent)
	if w.Code != 429 || strings.TrimSpace(w.Body.String()) != `{"code":"rate_limited"}` || len(w.Result().Cookies()) != 0 {
		t.Fatal("the ninth attempt was not limited", w.Code, w.Body.String())
	}
	if s.gateway.AuthenticationMode() != "setup" {
		t.Fatal("a limited instance left setup mode")
	}
}

func TestSetupIsGoneOnceAnOwnerExists(t *testing.T) {
	s := enrolledFixture(t)
	intent := request(s, "GET", "/api/auth/mode", "", nil).Result().Cookies()[0]
	for _, method := range []string{"POST", "GET"} {
		w := request(s, method, "/api/setup", strings.ReplaceAll(setupBody(""), "alice", "mallory"), intent)
		if w.Code != 404 || len(w.Result().Cookies()) != 0 {
			t.Fatal("the setup route still exists", method, w.Code, w.Body.String())
		}
	}
}

// A user-files directory that cannot become a library does not keep the
// first owner out: setup succeeds and signs them in, only the library is missing.
func TestSetupSucceedsWithoutALibraryWhenTheMediaRootIsUnusable(t *testing.T) {
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	media := filepath.Join(root, "files")
	if e := os.Mkdir(media, 0700); e != nil {
		t.Fatal(e)
	}
	policy, e := identity.BuiltinPolicy()
	if e != nil {
		t.Fatal(e)
	}
	// An ordinary directory beside the state is not the separate mount a
	// user-files disk is.
	g, e := core.OpenWithOptions(filepath.Join(root, "state.json"), core.OpenOptions{PasswordPolicy: policy, SetupMediaRoot: media})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(g.Close)
	s := New(g, "127.0.0.1:16666", nil)
	intent := setupIntent(t, s)
	w := request(s, "POST", "/api/setup", setupBody(""), intent)
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"ok":true}` || len(w.Result().Cookies()) != 1 {
		t.Fatal("an unusable user-files directory prevented setup", w.Code, w.Body.String())
	}
	if profile := request(s, "GET", "/api/account/me", "", w.Result().Cookies()[0]); profile.Code != 200 {
		t.Fatal("the first owner was not signed in", profile.Code)
	}
}
