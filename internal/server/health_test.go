package server

import (
	"happy.local/happy/internal/core"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestReadinessIsBoundedReadOnlyAndReflectsClosedGateway(t *testing.T) {
	g, e := core.Open(filepath.Join(t.TempDir(), "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	s := New(g, "unused-fixture", "127.0.0.1:16666", nil)
	for _, test := range []struct {
		method, host string
		want         int
	}{{"GET", "127.0.0.1:16666", 200}, {"POST", "127.0.0.1:16666", 405}, {"GET", "attacker.invalid:16666", 403}} {
		r := httptest.NewRequest(test.method, "http://"+test.host+"/health/ready", nil)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != test.want || len(w.Header().Values("Set-Cookie")) != 0 || len(w.Body.Bytes()) > 64 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	if len(s.loginIntents) != 0 || len(s.sessions) != 0 {
		t.Fatal("probe minted auth state")
	}
	g.Close()
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest("GET", "http://127.0.0.1:16666/health/ready", nil))
	if w.Code != 503 {
		t.Fatal(w.Code)
	}
}
