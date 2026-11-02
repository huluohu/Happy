package server

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBusinessDomainsAndForwardedHeadersNeverOpenManagement(t *testing.T) {
	s := setup(t)
	cookie := login(t, s)
	for _, host := range []string{"photos.example.test:18080", "admin.example.test:16666", "127.0.0.1:18080"} {
		r := httptest.NewRequest("GET", "http://"+host+"/api/state", nil)
		r.AddCookie(cookie)
		r.Header.Set("X-Forwarded-Host", s.host)
		r.Header.Set("X-Real-IP", "127.0.0.1")
		r.Header.Set("Forwarded", "for=127.0.0.1;host="+s.host)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != 403 || !strings.Contains(w.Body.String(), "host_denied") {
			t.Fatal("business domain/headers opened management", host, w.Code, w.Body.String())
		}
	}
	r := httptest.NewRequest("GET", "http://"+s.host+"/api/state", nil)
	r.Header.Set("X-Forwarded-For", "127.0.0.1")
	r.Header.Set("X-Forwarded-Host", s.host)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatal("forwarded headers granted a session", w.Code)
	}
}
