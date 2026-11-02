package server

import (
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func namedProfileLogin(t *testing.T, s *Server, username string) *http.Cookie {
	t.Helper()
	mode := request(s, "GET", "/api/auth/mode", "", nil)
	if mode.Code != 200 {
		t.Fatal(mode.Code)
	}
	w := request(s, "POST", "/api/login", fmt.Sprintf(`{"username":%q,"password":"synthetic enrolled server fixture"}`, username), mode.Result().Cookies()[0])
	if w.Code != 200 {
		t.Fatal("synthetic account login failed", w.Code)
	}
	return w.Result().Cookies()[0]
}
func profilePreview(t *testing.T, s *Server, cookie *http.Cookie, name string) core.AccountPlan {
	t.Helper()
	w := request(s, "POST", "/api/account/profile-preview", fmt.Sprintf(`{"operation":"profile","displayName":%q,"currentPassword":"synthetic enrolled server fixture"}`, name), cookie)
	if w.Code != 200 {
		t.Fatal("profile preview failed", w.Code, w.Body.String())
	}
	var plan core.AccountPlan
	if e := json.Unmarshal(w.Body.Bytes(), &plan); e != nil {
		t.Fatal(e)
	}
	for _, secret := range []string{cookie.Value, "synthetic enrolled server fixture", "$argon2id$"} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatal("profile plan leaked credential")
		}
	}
	return plan
}
func TestProfileAPIReauthReviewExecuteAndCurrentAccount(t *testing.T) {
	s := enrolledFixture(t)
	cookie := namedProfileLogin(t, s, "fixture-owner")
	w := request(s, "GET", "/api/account/profile", "", cookie)
	if w.Code != 200 {
		t.Fatal("actual profile missing", w.Code)
	}
	w = request(s, "POST", "/api/account/profile-preview", `{"operation":"profile","displayName":"Changed","currentPassword":"wrong synthetic password"}`, cookie)
	if w.Code != 400 || !strings.Contains(w.Body.String(), "reauth_failed") {
		t.Fatal("wrong reauth was not generic", w.Code)
	}
	if w = request(s, "GET", "/api/account/me", "", cookie); w.Code != 200 {
		t.Fatal("failed reauth destroyed valid session")
	}
	plan := profilePreview(t, s, cookie, "Changed")
	body := fmt.Sprintf(`{"planId":%q,"key":"synthetic profile write","confirm":false}`, plan.ID)
	if w = request(s, "POST", "/api/account/profile-execute", body, cookie); w.Code != 400 {
		t.Fatal("unconfirmed profile executed", w.Code)
	}
	body = strings.Replace(body, `"confirm":false`, `"confirm":true`, 1)
	if w = request(s, "POST", "/api/account/profile-execute", body, cookie); w.Code != 200 || !strings.Contains(w.Body.String(), "succeeded") {
		t.Fatal("confirmed profile failed", w.Code, w.Body.String())
	}
	w = request(s, "GET", "/api/account/me", "", cookie)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"label":"Changed"`) || !strings.Contains(w.Body.String(), `"profileEdit":true`) {
		t.Fatal("actual menu/capability stale", w.Code)
	}
	if w = request(s, "GET", "/api/state", "", cookie); w.Code != 200 || !strings.Contains(w.Body.String(), `"identityVersion":2`) {
		t.Fatal("actual state version stale")
	}
	if w = request(s, "POST", "/api/account/profile-execute", body, cookie); w.Code != 200 {
		t.Fatal("same receipt replay rejected", w.Code)
	}
}
func TestProfileHTTPStrictInputAndLogoutBeforeExecution(t *testing.T) {
	s := enrolledFixture(t)
	cookie := namedProfileLogin(t, s, "fixture-owner")
	for _, body := range []string{`{}`, `{"operation":"profile","displayName":"Changed","currentPassword":"x","targetId":"foreign"}`, `{"operation":"profile","displayName":"Changed","currentPassword":"x","currentPassword":"y"}`, `{"Operation":"profile","displayName":"Changed","currentPassword":"x"}`, `{"operation":"profile","displayName":"Changed","currentPassword":null}`, `{"operation":"profile","displayName":"Changed","currentPassword":"x"}{}`} {
		if w := request(s, "POST", "/api/account/profile-preview", body, cookie); w.Code != 400 {
			t.Fatal("ambiguous account payload admitted", w.Code)
		}
	}
	plan := profilePreview(t, s, cookie, "Must not execute")
	r := httptest.NewRequest("POST", "http://127.0.0.1:16666/api/account/profile-execute", strings.NewReader(fmt.Sprintf(`{"planId":%q,"key":"logout race fixture","confirm":true}`, plan.ID)))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "http://127.0.0.1:16666")
	r.AddCookie(cookie)
	p, ok := s.authenticate(r)
	if !ok {
		t.Fatal("test premise: original session invalid")
	}
	if w := request(s, "POST", "/api/logout", `{}`, cookie); w.Code != 200 {
		t.Fatal(w.Code)
	}
	// The handler had authenticated before logout; its atomic session recheck
	// must still reject this delayed execution instead of changing identity.
	w := httptest.NewRecorder()
	s.accountProfile(w, r, p)
	if w.Code != 401 {
		t.Fatal("revoked in-flight session executed account write", w.Code)
	}
	fresh := namedProfileLogin(t, s, "fixture-owner")
	w = request(s, "GET", "/api/account/profile", "", fresh)
	if w.Code != 200 || strings.Contains(w.Body.String(), "Must not execute") {
		t.Fatal("logout race changed profile")
	}
}
func TestViewerProfileAPIIsSelfOnly(t *testing.T) {
	s := enrolledFixture(t, identity.Account{Username: "fixture-viewer", DisplayName: "Viewer", Role: "viewer", Scoped: true, ServiceNames: []string{"synthetic-service"}})
	viewer := namedProfileLogin(t, s, "fixture-viewer")
	plan := profilePreview(t, s, viewer, "Viewer changed")
	w := request(s, "POST", "/api/account/profile-execute", fmt.Sprintf(`{"planId":%q,"key":"viewer own profile","confirm":true}`, plan.ID), viewer)
	if w.Code != 200 {
		t.Fatal("own profile requires service owner permission", w.Code)
	}
	owner := namedProfileLogin(t, s, "fixture-owner")
	w = request(s, "GET", "/api/account/me", "", owner)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"label":"Fixture"`) {
		t.Fatal("viewer changed owner")
	}
	w = request(s, "GET", "/api/account/profile", "", viewer)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Viewer changed") {
		t.Fatal("viewer own read unavailable", w.Code)
	}
}

func TestProfilePreviewFailureStillRechecksRevokedSession(t *testing.T) {
	s := enrolledFixture(t)
	cookie := namedProfileLogin(t, s, "fixture-owner")
	r := httptest.NewRequest("POST", "http://127.0.0.1:16666/api/account/profile-preview", strings.NewReader(`{"operation":"profile","displayName":"Never issued","currentPassword":"wrong synthetic password"}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "http://127.0.0.1:16666")
	r.AddCookie(cookie)
	principal, ok := s.authenticate(r)
	if !ok {
		t.Fatal("test premise invalid")
	}
	if w := request(s, "POST", "/api/logout", `{}`, cookie); w.Code != 200 {
		t.Fatal(w.Code)
	}
	w := httptest.NewRecorder()
	s.accountProfile(w, r, principal)
	if w.Code != 401 {
		t.Fatal("revoked preview returned a misleading reauth result", w.Code)
	}
}
