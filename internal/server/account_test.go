package server

import (
	"encoding/json"
	"happy.local/happy/internal/core"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCurrentAccountProjectionIsRealScopedAndSecretFree(t *testing.T) {
	s := setup(t)
	if w := request(s, "GET", "/api/account/me", "", nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	cookie := login(t, s)
	w := request(s, "GET", "/api/account/me?actor=someone-else", "", cookie)
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(w.Code, w.Body.String())
	}
	var result struct {
		Identity     struct{ Label, Role, Kind string }
		Session      struct{ ExpiresAt time.Time }
		Capabilities map[string]bool
	}
	if e := json.Unmarshal(w.Body.Bytes(), &result); e != nil {
		t.Fatal(e)
	}
	if result.Identity.Label != "local-owner" || result.Identity.Role != "owner" || result.Identity.Kind != "bootstrap-token" || !result.Session.ExpiresAt.After(time.Now()) || result.Session.ExpiresAt.After(time.Now().Add(31*time.Minute)) {
		t.Fatal("incorrect actual identity/session")
	}
	for _, key := range []string{"profileEdit", "accountsManage", "sessionsManage"} {
		value, ok := result.Capabilities[key]
		if !ok || value {
			t.Fatal("unimplemented capability claimed", key)
		}
	}
	raw := w.Body.String()
	for _, value := range []string{cookie.Value, "secret-local-token", core.ManagementCookieName, "access-token"} {
		if strings.Contains(raw, value) {
			t.Fatal("credential detail leaked")
		}
	}
	s.mu.Lock()
	v := s.sessions[cookie.Value]
	v.principal.Role = "viewer"
	v.principal.Scoped = true
	v.principal.ServiceNames = map[string]bool{"allowed": true}
	s.sessions[cookie.Value] = v
	s.mu.Unlock()
	w = request(s, "GET", "/api/account/me", "", cookie)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"role":"viewer"`) || strings.Contains(w.Body.String(), "allowed") {
		t.Fatal(w.Code, w.Body.String())
	}
}
func TestCurrentAccountMethodExpiryRevocationAndChangedPrincipal(t *testing.T) {
	s := setup(t)
	cookie := login(t, s)
	if w := request(s, "POST", "/api/account/me", `{}`, cookie); w.Code != 405 {
		t.Fatal(w.Code)
	}
	s.mu.Lock()
	v := s.sessions[cookie.Value]
	old := v.principal
	v.principal.Role = "viewer"
	s.sessions[cookie.Value] = v
	s.mu.Unlock()
	r := httptest.NewRequest("GET", "http://127.0.0.1:16666/api/account/me", nil)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	s.currentAccount(w, r, old)
	if w.Code != 401 {
		t.Fatal("stale principal accepted", w.Code)
	}
	s.mu.Lock()
	v = s.sessions[cookie.Value]
	v.expires = time.Now().Add(-time.Second)
	s.sessions[cookie.Value] = v
	s.mu.Unlock()
	if w := request(s, "GET", "/api/account/me", "", cookie); w.Code != 401 {
		t.Fatal(w.Code)
	}
	cookie = login(t, s)
	request(s, "POST", "/api/logout", `{}`, cookie)
	if w := request(s, "GET", "/api/account/me", "", cookie); w.Code != 401 {
		t.Fatal(w.Code)
	}
}
func TestCurrentAccountConcurrentLogoutNeverRestoresSession(t *testing.T) {
	s := setup(t)
	cookie := login(t, s)
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := request(s, "GET", "/api/account/me", "", cookie)
			if w.Code != 200 && w.Code != 401 {
				t.Error(w.Code)
			}
		}()
	}
	request(s, "POST", "/api/logout", `{}`, cookie)
	wg.Wait()
	if w := request(s, "GET", "/api/account/me", "", cookie); w.Code != 401 {
		t.Fatal("revoked session restored", w.Code)
	}
}
