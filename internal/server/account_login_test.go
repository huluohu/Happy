package server

import (
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/core"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAccountLoginUsesPersistedIdentityAndOpaqueSessionProjection(t *testing.T) {
	s := enrolledFixture(t)
	if w := request(s, "GET", "/api/auth/mode", "", nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"kind":"local-account"`) {
		t.Fatal("wrong auth mode", w.Code)
	}
	intent := request(s, "GET", "/api/auth/mode", "", nil).Result().Cookies()[0]
	for _, name := range []string{"fixture-owner", "absent"} {
		w := request(s, "POST", "/api/login", fmt.Sprintf(`{"username":%q,"password":"wrong synthetic password"}`, name), intent)
		if w.Code != 401 || w.Body.String() != "{\"code\":\"unauthorized\"}\n" || len(w.Result().Cookies()) != 0 {
			t.Fatal("failed login reveals existence", w.Code)
		}
	}
	secret := "synthetic enrolled server fixture"
	w := request(s, "POST", "/api/login", `{"username":"fixture-owner","password":"`+secret+`"}`, intent)
	if w.Code != 200 || len(w.Result().Cookies()) != 1 {
		t.Fatal("named login failed", w.Code, w.Body.String())
	}
	cookie := w.Result().Cookies()[0]
	// The cookie lives for the session's limit; the idle deadline is the server's.
	if len(cookie.Value) != 64 || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.MaxAge != int(core.SessionLimit.Seconds()) {
		t.Fatal("unsafe or incorrect session cookie")
	}
	profile := request(s, "GET", "/api/account/me", "", cookie)
	if profile.Code != 200 {
		t.Fatal(profile.Code)
	}
	var p struct {
		Identity struct{ Kind, Username, Label, Role string }
		Session  struct{ Stamp string }
	}
	if e := json.Unmarshal(profile.Body.Bytes(), &p); e != nil {
		t.Fatal(e)
	}
	if p.Identity.Kind != "local-account" || p.Identity.Username != "fixture-owner" || p.Identity.Label != "Fixture" || p.Identity.Role != "owner" || len(p.Session.Stamp) != 64 || p.Session.Stamp == cookie.Value {
		t.Fatal("wrong actual profile")
	}
	state := request(s, "GET", "/api/state", "", cookie)
	var loaded struct{ SessionStamp string }
	if e := json.Unmarshal(state.Body.Bytes(), &loaded); e != nil || loaded.SessionStamp != p.Session.Stamp {
		t.Fatal("state/profile do not share session owner stamp")
	}
	for _, raw := range []string{w.Body.String(), profile.Body.String(), state.Body.String()} {
		for _, value := range []string{secret, cookie.Value, "secret-local-token", "$argon2id$", "identity-required"} {
			if strings.Contains(raw, value) {
				t.Fatal("login/session projection leaked secret")
			}
		}
	}
	if w = request(s, "POST", "/api/logout", `{}`, cookie); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w = request(s, "GET", "/api/account/me", "", cookie); w.Code != 401 {
		t.Fatal("logout did not revoke session")
	}
}

func TestLoginIntentPreventsLateCookieAfterNewerLoginOrLogout(t *testing.T) {
	s := enrolledFixture(t)
	mode := request(s, "GET", "/api/auth/mode", "", nil)
	if len(mode.Result().Cookies()) == 0 {
		t.Fatal("mode did not establish browser login intent")
	}
	intent := mode.Result().Cookies()[0]
	r := httptest.NewRequest("POST", "http://127.0.0.1:16666/api/login", nil)
	r.AddCookie(intent)
	older, ok := s.reserveLoginIntent(r)
	if !ok {
		t.Fatal("first intent failed")
	}
	newer, ok := s.reserveLoginIntent(r)
	if !ok {
		t.Fatal("newer intent failed")
	}
	oldP, e := s.gateway.AuthenticateIdentity("fixture-owner", "synthetic enrolled server fixture", strings.Repeat("a", 64))
	if e != nil {
		t.Fatal(e)
	}
	newP, e := s.gateway.AuthenticateIdentity("fixture-owner", "synthetic enrolled server fixture", strings.Repeat("b", 64))
	if e != nil {
		t.Fatal(e)
	}
	w := httptest.NewRecorder()
	s.issueSession(w, r, oldP, older)
	if w.Code != 401 || len(w.Result().Cookies()) != 0 {
		t.Fatal("older authentication response can overwrite newer intent")
	}
	w = httptest.NewRecorder()
	s.issueSession(w, r, newP, newer)
	if w.Code != 200 || len(w.Result().Cookies()) != 1 {
		t.Fatal("latest authentication did not commit", w.Code)
	}
	cookie := w.Result().Cookies()[0]
	if w := request(s, "POST", "/api/logout", `{}`, cookie); w.Code != 200 {
		t.Fatal(w.Code)
	}
	w = httptest.NewRecorder()
	s.issueSession(w, r, oldP, newer)
	if w.Code != 401 || len(w.Result().Cookies()) != 0 || len(s.sessions) != 0 {
		t.Fatal("late response restored logout cookie")
	}
}

func TestLoginRejectsAmbiguousCredentialInput(t *testing.T) {
	for i, raw := range []string{`{}`, `null`, `[]`, `{"Token":"secret-local-token"}`, `{"token":"bad","token":"secret-local-token"}`, `{"username":"fixture-owner","password":null}`, `{"username":"fixture-owner"}`, `{"username":"fixture-owner","password":"x","extra":true}`, `{"token":"secret-local-token","username":"fixture-owner","password":"x"}`, `{"token":"secret-local-token"}{}`, `{"username":"` + strings.Repeat("x", 49) + `","password":"x"}`, `{"token":"` + strings.Repeat("x", 257) + `"}`, `{"username":"fixture-owner","password":"` + strings.Repeat("x", 1025) + `"}`} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			s := setup(t)
			w := request(s, "POST", "/api/login", raw, nil)
			if w.Code != 400 || len(w.Result().Cookies()) != 0 {
				t.Fatal("ambiguous credential input accepted", w.Code)
			}
			if strings.Contains(w.Body.String(), "secret-local-token") {
				t.Fatal("input echoed")
			}
		})
	}
}

func TestAccountLoginLimitsAccountAndSourceAttempts(t *testing.T) {
	s := enrolledFixture(t)
	intent := request(s, "GET", "/api/auth/mode", "", nil).Result().Cookies()[0]
	for i := 0; i < 6; i++ {
		w := request(s, "POST", "/api/login", `{"username":"fixture-owner","password":"wrong synthetic password"}`, intent)
		want := 401
		if i == 5 {
			want = 429
		}
		if w.Code != want {
			t.Fatal("account attempt limit", i, w.Code)
		}
	}
	s = enrolledFixture(t)
	intent = request(s, "GET", "/api/auth/mode", "", nil).Result().Cookies()[0]
	for i := 0; i < 9; i++ {
		w := request(s, "POST", "/api/login", fmt.Sprintf(`{"username":"absent-%d","password":"wrong synthetic password"}`, i), intent)
		want := 401
		if i == 8 {
			want = 429
		}
		if w.Code != want {
			t.Fatal("source attempt limit", i, w.Code)
		}
	}
}

func TestLoginRejectsTokenInput(t *testing.T) {
	for _, s := range []*Server{setup(t), enrolledFixture(t)} {
		intent := request(s, "GET", "/api/auth/mode", "", nil).Result().Cookies()[0]
		for _, raw := range []string{`{"token":"secret-local-token"}`, `{"token":"x"}`, `{"username":"fixture-owner","password":"synthetic enrolled server fixture","token":"x"}`} {
			w := request(s, "POST", "/api/login", raw, intent)
			if w.Code != 400 || strings.TrimSpace(w.Body.String()) != `{"code":"invalid_input"}` || len(w.Result().Cookies()) != 0 {
				t.Fatal("token input reached the login", w.Code, w.Body.String())
			}
		}
	}
}

func TestFreshServerIsInSetupMode(t *testing.T) {
	s := setup(t)
	w := request(s, "GET", "/api/auth/mode", "", nil)
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"kind":"setup"}` || len(w.Result().Cookies()) != 1 {
		t.Fatal("a fresh instance did not announce setup mode", w.Code, w.Body.String())
	}
}

func TestSetupModeAndSessionStampDoNotExposeToken(t *testing.T) {
	s := setup(t)
	w := request(s, "GET", "/api/auth/mode", "", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"kind":"setup"`) {
		t.Fatal(w.Code)
	}
	first, second := login(t, s), login(t, s)
	var stamps []string
	for _, cookie := range []*http.Cookie{first, second} {
		w := request(s, "GET", "/api/state", "", cookie)
		var state struct{ SessionStamp string }
		if e := json.Unmarshal(w.Body.Bytes(), &state); e != nil || len(state.SessionStamp) != 64 || state.SessionStamp == cookie.Value {
			t.Fatal("invalid session stamp")
		}
		stamps = append(stamps, state.SessionStamp)
	}
	if stamps[0] == stamps[1] {
		t.Fatal("new session did not change owner stamp")
	}
	if w = request(s, "POST", "/api/auth/mode", `{}`, nil); w.Code != 405 {
		t.Fatal("mode accepted write", w.Code)
	}
}

func TestSessionOwnerStampIsStableOnlyWithinSameAuthority(t *testing.T) {
	s := setup(t)
	var ownerStamp string
	for range 2 {
		cookie := login(t, s)
		w := request(s, "GET", "/api/state", "", cookie)
		var state struct{ SessionStamp, OwnerStamp string }
		if e := json.Unmarshal(w.Body.Bytes(), &state); e != nil || len(state.OwnerStamp) != 64 || state.OwnerStamp == state.SessionStamp || state.OwnerStamp == cookie.Value {
			t.Fatal("owner stamp missing or exposes token")
		}
		if ownerStamp != "" && ownerStamp != state.OwnerStamp {
			t.Fatal("same authority does not retain receipt ownership")
		}
		ownerStamp = state.OwnerStamp
	}
}

func TestStateWriteCapabilityFollowsServerPrincipal(t *testing.T) {
	s := setup(t)
	cookie := login(t, s)
	for _, test := range []struct {
		role   string
		scoped bool
		scopes map[string]bool
		want   bool
	}{{"owner", false, nil, true}, {"viewer", false, nil, false}, {"owner", true, map[string]bool{}, false}, {"owner", true, map[string]bool{"allowed": true}, true}} {
		s.mu.Lock()
		v := s.sessions[cookie.Value]
		v.principal.Role = test.role
		v.principal.Scoped = test.scoped
		v.principal.ServiceNames = test.scopes
		s.sessions[cookie.Value] = v
		s.mu.Unlock()
		w := request(s, "GET", "/api/state", "", cookie)
		var state struct{ CanWrite *bool }
		if e := json.Unmarshal(w.Body.Bytes(), &state); e != nil || state.CanWrite == nil || *state.CanWrite != test.want {
			t.Fatal("write capability inferred from UI instead of live principal", w.Code)
		}
	}
}

func TestTrackedSessionHeaderRejectsCookieSwitch(t *testing.T) {
	s := setup(t)
	first, second := login(t, s), login(t, s)
	w := request(s, "GET", "/api/state", "", first)
	var old struct{ SessionStamp string }
	if e := json.Unmarshal(w.Body.Bytes(), &old); e != nil {
		t.Fatal(e)
	}
	for _, path := range []string{"/api/state", "/api/account/me"} {
		r := httptest.NewRequest("GET", "http://127.0.0.1:16666"+path, nil)
		r.AddCookie(second)
		r.Header.Set("X-Happy-Session", old.SessionStamp)
		out := httptest.NewRecorder()
		s.ServeHTTP(out, r)
		if out.Code != 401 {
			t.Fatal("cookie switch silently reused old UI context", path, out.Code)
		}
	}
}

func TestLoginIntentCapacityExpiryAndPrivateFormatting(t *testing.T) {
	s := setup(t)
	for i := 0; i < 128; i++ {
		w := request(s, "GET", "/api/auth/mode", "", nil)
		if w.Code != 200 {
			t.Fatal("intent capacity rejected early", i, w.Code)
		}
	}
	if w := request(s, "GET", "/api/auth/mode", "", nil); w.Code != 503 {
		t.Fatal("unbounded login intent table", w.Code)
	}
	for key, value := range s.loginIntents {
		value.expires = time.Now().Add(-time.Second)
		s.loginIntents[key] = value
	}
	w := request(s, "GET", "/api/auth/mode", "", nil)
	if w.Code != 200 || len(s.loginIntents) != 1 {
		t.Fatal("expired intents did not release capacity")
	}
	cookie := w.Result().Cookies()[0]
	r := httptest.NewRequest("POST", "/api/login", nil)
	r.AddCookie(cookie)
	lease, ok := s.reserveLoginIntent(r)
	if !ok {
		t.Fatal("new intent unavailable")
	}
	input := loginInput{secrets: &loginSecrets{password: "synthetic-sensitive-test-marker"}}
	for _, value := range []any{lease, input, struct{ secret loginInput }{input}} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			output := fmt.Sprintf(format, value)
			if strings.Contains(output, cookie.Value) || strings.Contains(output, "synthetic-sensitive-test-marker") {
				t.Fatal("private formatting leaked")
			}
		}
	}
	expired := s.loginIntents[cookie.Value]
	expired.expires = time.Now().Add(-time.Second)
	s.loginIntents[cookie.Value] = expired
	if _, ok = s.reserveLoginIntent(r); ok {
		t.Fatal("expired intent admitted")
	}
}
