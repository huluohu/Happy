package server

import (
	"encoding/json"
	"happy.local/happy/internal/identity"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
)

func TestRunningBuildExactOwnerRead(t *testing.T) {
	const path = "/api/management/build"
	s := enrolledFixture(t,
		identity.Account{Username: "fixture-viewer", DisplayName: "Viewer", Role: "viewer"},
		identity.Account{Username: "fixture-scoped", DisplayName: "Scoped", Role: "owner", Scoped: true},
	)
	run := func(s *Server, method, target string, cookie *http.Cookie, stamp, origin string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://127.0.0.1:16666"+target, nil)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		if stamp != "" {
			r.Header.Set("X-Happy-Session", stamp)
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	ownerCreds := func(name string) (*http.Cookie, string) {
		t.Helper()
		mode := request(s, "GET", "/api/auth/mode", "", nil)
		logged := request(s, "POST", "/api/login", `{"username":"`+name+`","password":"synthetic enrolled server fixture"}`, mode.Result().Cookies()[0])
		if logged.Code != 200 {
			t.Fatalf("owned fixture login %d", logged.Code)
		}
		c := logged.Result().Cookies()[0]
		return c, s.sessionStamp(s.sessions[c.Value].principal)
	}
	owner, stamp := ownerCreds("fixture-owner")
	positive := run(s, "GET", path, owner, stamp, "")
	if positive.Code != 200 || positive.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("owner read: %d", positive.Code)
	}
	var payload map[string]string
	if err := json.Unmarshal(positive.Body.Bytes(), &payload); err != nil || len(payload) != 5 || payload["goos"] != runtime.GOOS || payload["goarch"] != runtime.GOARCH || payload["goVersion"] == "" || payload["revision"] == "" || payload["source"] == "" {
		t.Fatal("unexpected projection")
	}
	for _, c := range []struct {
		method, path, stamp, origin string
		cookie                      *http.Cookie
		want                        int
	}{
		{"GET", path, "", "", nil, 401},
		{"GET", path, "", "", owner, 401},
		{"GET", path, strings.Repeat("0", 64), "", owner, 401},
		{"GET", path, stamp, "http://other.invalid", owner, 403},
		{"GET", path + "?select=anything", stamp, "", owner, 400},
		{"HEAD", path, stamp, "http://127.0.0.1:16666", owner, 405},
	} {
		found := run(s, c.method, c.path, c.cookie, c.stamp, c.origin)
		if found.Code != c.want || strings.Contains(found.Body.String(), "goVersion") {
			t.Errorf("expected %d, received %d", c.want, found.Code)
		}
	}
	for _, name := range []string{"fixture-viewer", "fixture-scoped"} {
		c, marker := ownerCreds(name)
		if found := run(s, "GET", path, c, marker, ""); found.Code != 403 || strings.Contains(found.Body.String(), "goVersion") {
			t.Errorf("unexpected role admission: %d", found.Code)
		}
	}
	bootstrap := setup(t)
	c := login(t, bootstrap)
	marker := bootstrap.sessionStamp(bootstrap.sessions[c.Value].principal)
	if found := run(bootstrap, "GET", path, c, marker, ""); found.Code != 403 {
		t.Errorf("unexpected bootstrap admission: %d", found.Code)
	}
}
