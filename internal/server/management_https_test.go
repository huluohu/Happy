package server

import (
	"crypto/tls"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestManagementHTTPSGatePrecedesEveryRoute(t *testing.T) {
	old := setup(t)
	s, e := NewWithOrigin(old.gateway, "secret-local-token", "https://manage.test:16666", nil)
	if e != nil {
		t.Fatal(e)
	}
	for _, path := range []string{"/api/passkey/status", "/api/webdav/status", "/api/files/status", "/api/ftp/status", "/api/dlna/status", "/api/rclone/status", "/api/auth/mode", "/api/oidc/providers", "/health/ready", "/"} {
		r := httptest.NewRequest("GET", "http://manage.test:16666"+path, nil)
		r.Header.Set("Forwarded", "proto=https")
		r.Header.Set("X-Forwarded-Proto", "https")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != 403 || !strings.Contains(w.Body.String(), "tls_required") {
			t.Fatal(path, w.Code, w.Body.String())
		}
		r.TLS = &tls.ConnectionState{}
		r.Host = "evil.test:16666"
		w = httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != 403 || !strings.Contains(w.Body.String(), "host_denied") {
			t.Fatal(path, w.Code)
		}
	}
	r := httptest.NewRequest("GET", "https://manage.test:16666/api/auth/mode", nil)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	for _, c := range w.Result().Cookies() {
		if !c.Secure {
			t.Fatal("insecure cookie")
		}
	}
	for _, origin := range []string{"http://manage.test:16666", "https://evil.test:16666", ""} {
		r := httptest.NewRequest("POST", "https://manage.test:16666/api/login", strings.NewReader(`{}`))
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatal(origin, w.Code)
		}
	}
}

func TestManagementHTTPSRejectsConflictingGETOrigin(t *testing.T) {
	old := setup(t)
	s, e := NewWithOrigin(old.gateway, "secret-local-token", "https://manage.test:16666", nil)
	if e != nil {
		t.Fatal(e)
	}
	r := httptest.NewRequest("GET", "https://manage.test:16666/api/auth/mode", nil)
	r.Header.Set("Origin", "https://wrong.test:16666")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("conflicting GET Origin", w.Code)
	}
}
