package server

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"happy.local/happy/internal/core"
)

// passwordSignIn posts the enrolled owner's credentials; suffix completes the
// JSON object, for example `,"remember":true}`.
func passwordSignIn(t *testing.T, s *Server, suffix string) (*http.Cookie, int) {
	t.Helper()
	intent := request(s, "GET", "/api/auth/mode", "", nil).Result().Cookies()[0]
	w := request(s, "POST", "/api/login", `{"username":"fixture-owner","password":"synthetic enrolled server fixture"`+suffix, intent)
	if len(w.Result().Cookies()) == 1 {
		return w.Result().Cookies()[0], w.Code
	}
	return nil, w.Code
}

func sessionExpiry(t *testing.T, s *Server, cookie *http.Cookie) time.Time {
	t.Helper()
	w := request(s, "GET", "/api/account/me", "", cookie)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var profile struct {
		Session struct{ ExpiresAt time.Time }
	}
	if e := json.Unmarshal(w.Body.Bytes(), &profile); e != nil || profile.Session.ExpiresAt.IsZero() {
		t.Fatal("profile without a session expiry", e)
	}
	return profile.Session.ExpiresAt
}

func TestSessionCookieAndExpiryFollowTheRememberChoice(t *testing.T) {
	s := enrolledFixture(t)
	cookie, status := passwordSignIn(t, s, "}")
	if status != 200 || cookie.MaxAge != int(core.SessionLimit.Seconds()) {
		t.Fatalf("default session cookie %+v (%d)", cookie, status)
	}
	if remaining := time.Until(sessionExpiry(t, s, cookie)); remaining < 29*time.Minute || remaining > 31*time.Minute {
		t.Fatalf("default session ends after %v, want the idle window", remaining)
	}

	s = enrolledFixture(t)
	cookie, status = passwordSignIn(t, s, `,"remember":true}`)
	if status != 200 || cookie.MaxAge != int(core.RememberedSessionLimit.Seconds()) {
		t.Fatalf("remembered session cookie %+v (%d)", cookie, status)
	}
	if remaining := time.Until(sessionExpiry(t, s, cookie)); remaining < 30*24*time.Hour-time.Minute || remaining > 30*24*time.Hour+time.Minute {
		t.Fatalf("remembered session ends after %v, want thirty days", remaining)
	}

	s = enrolledFixture(t)
	cookie, status = passwordSignIn(t, s, `,"remember":false}`)
	if status != 200 || cookie.MaxAge != int(core.SessionLimit.Seconds()) {
		t.Fatalf("remember=false changed the default (%d)", status)
	}
	for _, suffix := range []string{`,"remember":"yes"}`, `,"remember":1}`, `,"remember":null}`, `,"remember":true,"remember":false}`} {
		intent := request(s, "GET", "/api/auth/mode", "", nil).Result().Cookies()[0]
		if w := request(s, "POST", "/api/login", `{"username":"fixture-owner","password":"wrong synthetic password"`+suffix+`}`, intent); w.Code != 400 || len(w.Result().Cookies()) != 0 {
			t.Fatalf("%s: %d %s", suffix, w.Code, w.Body.String())
		}
	}
}

func TestSessionSlidesWithEachRequestAndEndsWhenIdle(t *testing.T) {
	s := enrolledFixture(t)
	cookie, status := passwordSignIn(t, s, "}")
	if status != 200 {
		t.Fatal(status)
	}
	// Twenty-nine minutes later the session is a minute from ending.
	shift := func(by time.Duration) {
		s.mu.Lock()
		entry := s.sessions[cookie.Value]
		entry.expires = entry.expires.Add(-by)
		s.sessions[cookie.Value] = entry
		s.mu.Unlock()
	}
	shift(29 * time.Minute)
	remaining := func() time.Duration {
		s.mu.Lock()
		defer s.mu.Unlock()
		return time.Until(s.sessions[cookie.Value].expires)
	}
	if left := remaining(); left > 2*time.Minute {
		t.Fatalf("the session did not age: %v left", left)
	}
	// Any request starts the idle window over.
	if w := request(s, "GET", "/api/account/me", "", cookie); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if left := remaining(); left < 29*time.Minute || left > 31*time.Minute {
		t.Fatalf("a request did not renew the idle window: %v left", left)
	}
	shift(31 * time.Minute)
	if w := request(s, "GET", "/api/account/me", "", cookie); w.Code != 401 || len(s.sessions) != 0 {
		t.Fatal("an idle session stayed signed in", w.Code)
	}
	// A remembered session slides too.
	cookie, status = passwordSignIn(t, s, `,"remember":true}`)
	if status != 200 {
		t.Fatal(status)
	}
	before := sessionExpiry(t, s, cookie)
	if after := sessionExpiry(t, s, cookie); !after.Equal(before) {
		t.Fatal("a remembered session moved past its thirty days")
	}
}
