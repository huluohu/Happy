package server

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOIDCCallbackPageNeverReflectsProviderInput(t *testing.T) {
	r := httptest.NewRequest("GET", "http://127.0.0.1/api/oidc/callback?code=%3Cscript%3Eevil%3C/script%3E", nil)
	w := httptest.NewRecorder()
	serveOIDCCallbackPage(w, r)
	if w.Code != 200 || strings.Contains(w.Body.String(), "evil") || !strings.Contains(w.Body.String(), `src="/api/oidc/callback-script"`) {
		t.Fatal(w.Code, w.Body.String())
	}
	if w.Header().Get("Referrer-Policy") != "no-referrer" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("unsafe callback headers")
	}
	r.Method = "POST"
	w = httptest.NewRecorder()
	serveOIDCCallbackPage(w, r)
	if w.Code != 405 {
		t.Fatal(w.Code)
	}
}
func TestOIDCCallbackScriptClearsURLAndUsesSameOriginCompletion(t *testing.T) {
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "http://127.0.0.1/api/oidc/callback-script", nil)
	serveOIDCCallbackScript(w, r)
	s := w.Body.String()
	clear := strings.Index(s, "history.replaceState")
	post := strings.Index(s, `fetch("/api/oidc/complete"`)
	if clear < 0 || post < clear || !strings.Contains(s, `credentials: "same-origin"`) || !strings.Contains(s, "getAll(key).length !== 1") {
		t.Fatal("missing bounded same-origin callback contract")
	}
	if strings.Contains(s, "innerHTML") || strings.Contains(s, "localStorage") || strings.Contains(s, "sessionStorage") {
		t.Fatal("unsafe token sink")
	}
}
