package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLocalAIHTTPDefaultUnavailableAndBootstrapDenied(t *testing.T) {
	s := credentialServer(t)
	cookie := namedProfileLogin(t, s, "fixture-owner")
	w := localAIRequest(s, "GET", "/api/assistant/local/descriptor", "", cookie)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"available":false`) || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("default capability: %d", w.Code)
	}
	boot := setup(t)
	b := login(t, boot)
	if w = localAIRequest(boot, "GET", "/api/assistant/local/descriptor", "", b); w.Code != 403 {
		t.Fatal("bootstrap admitted", w.Code)
	}
}
func TestLocalAIHTTPStrictPrivateRequest(t *testing.T) {
	s := credentialServer(t)
	cookie := namedProfileLogin(t, s, "fixture-owner")
	for _, body := range []string{`{"question":"x","question":"y","serviceNames":[]}`, `{"question":"x"}`, `{"question":"x","serviceNames":null}`, `{"question":"x","serviceNames":[],"path":"/tmp"}`, `{"question":"\ud800","serviceNames":[]}`} {
		w := localAIRequest(s, "POST", "/api/assistant/local/preview", body, cookie)
		if w.Code != 400 {
			t.Fatal("malformed private request admitted", w.Code)
		}
	}
}

// A real server receives origin-form URLs; the older generic helper uses an
// absolute URI. Keep absolute-form rejection in product and use correct wire shape.
func localAIRequest(s *Server, method, path, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = "127.0.0.1:16666"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "http://127.0.0.1:16666")
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}
func TestLocalAIHTTPValidShapeReachesUnavailable(t *testing.T) {
	s := credentialServer(t)
	cookie := namedProfileLogin(t, s, "fixture-owner")
	w := localAIRequest(s, "POST", "/api/assistant/local/preview", `{"question":"hello","serviceNames":[]}`, cookie)
	if w.Code != 503 || !strings.Contains(w.Body.String(), "localai_unavailable") {
		t.Fatal("valid request did not reach core", w.Code)
	}
	w = request(s, "GET", "/api/assistant/local/descriptor", "", cookie)
	if w.Code != 400 {
		t.Fatal("absolute URI accepted")
	}
}
