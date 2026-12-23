package server

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestOIDCIntentBoundSingleConsumption(t *testing.T) {
	s := &Server{loginIntents: map[string]loginIntent{}}
	key := strings.Repeat("a", 64)
	s.loginIntents[key] = loginIntent{version: 1, expires: time.Now().Add(time.Minute)}
	lease := loginLease{data: &loginLeaseData{key, 1}}
	state := "synthetic-state"
	if !s.recordOIDCLogin(state, "provider", lease, time.Now().Add(time.Minute)) {
		t.Fatal("record")
	}
	wrong := httptest.NewRequest("POST", "http://localhost/api/oidc/complete", nil)
	wrong.Header.Set("Cookie", loginIntentCookie+"="+strings.Repeat("b", 64))
	if _, ok := s.takeOIDCLogin(wrong, state); ok {
		t.Fatal("cross-browser consumed")
	}
	r := httptest.NewRequest("POST", "http://localhost/api/oidc/complete", nil)
	r.Header.Set("Cookie", loginIntentCookie+"="+key)
	v, ok := s.takeOIDCLogin(r, state)
	if !ok || v.provider != "provider" || v.binding == "" || v.lease.data.version != 1 {
		t.Fatal("valid flow lost")
	}
	if _, ok := s.takeOIDCLogin(r, state); ok {
		t.Fatal("replayed")
	}
}
func TestOIDCIntentRejectsStaleAndAmbiguousCookies(t *testing.T) {
	for _, mode := range []string{"new-login", "expired", "duplicate"} {
		t.Run(mode, func(t *testing.T) {
			s := &Server{loginIntents: map[string]loginIntent{}}
			key := strings.Repeat("a", 64)
			s.loginIntents[key] = loginIntent{version: 1, expires: time.Now().Add(time.Minute)}
			lease := loginLease{data: &loginLeaseData{key, 1}}
			if !s.recordOIDCLogin("state", "provider", lease, time.Now().Add(time.Minute)) {
				t.Fatal("record")
			}
			switch mode {
			case "new-login":
				s.loginIntents[key] = loginIntent{version: 2, expires: time.Now().Add(time.Minute)}
			case "expired":
				s.loginIntents[key] = loginIntent{version: 1, expires: time.Now().Add(-time.Second)}
			}
			r := httptest.NewRequest("POST", "http://localhost/api/oidc/complete", nil)
			r.Header.Set("Cookie", loginIntentCookie+"="+key)
			if mode == "duplicate" {
				r.Header.Add("Cookie", loginIntentCookie+"="+key)
			}
			if _, ok := s.takeOIDCLogin(r, "state"); ok {
				t.Fatal("unsafe intent accepted")
			}
		})
	}
}
