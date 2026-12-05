package core

import (
	"net/http/httptest"
	"testing"
)

func TestStaticUpgradeEscapedAsset(t *testing.T) {
	s := Spec{Name: "static", Kind: "static", Site: "synthetic", Listen: "127.0.0.1:18080", HTTPHost: "business.test:18080", HTTPPathPrefix: "/site", HTTPStripPrefix: true, Enabled: true, HTTPPlaintext: &HTTPPlaintextPolicy{Mode: "redirect", Query: "preserve"}}
	f := &forward{spec: s, kind: "static"}
	runtime := &frontendTLSRuntime{policy: frontendTLSPolicy{HTTPHosts: []string{"business.test"}}}
	for _, path := range []string{"/site/a%20b.txt?x=1", "/site/a%23b.txt?x=1", "/site/a%3Fb.txt?x=1"} {
		r := httptest.NewRequest("GET", path, nil)
		r.Host = s.HTTPHost
		if code, status := validateStaticRequest(s, s.HTTPHost, r); status != 0 {
			t.Fatalf("invalid test asset: %s %d", code, status)
		}
		w := httptest.NewRecorder()
		serveFrontendPlaintext(w, r, httpRoute{spec: s, forward: f}, runtime)
		if w.Code == 308 && w.Header().Get("Location") != "https://"+s.HTTPHost+path {
			t.Errorf("escaped location: %s", w.Header().Get("Location"))
		}
		if w.Code != 308 {
			t.Errorf("legal static asset %s upgrade=%d body=%q", path, w.Code, w.Body.String())
		}
	}
}

func TestStaticUpgradeRejectsUnsafePathAndAuthority(t *testing.T) {
	s := Spec{Name: "static", Kind: "static", Site: "synthetic", Listen: "127.0.0.1:18080", HTTPHost: "business.test:18080", HTTPPathPrefix: "/site", Enabled: true, HTTPPlaintext: &HTTPPlaintextPolicy{Mode: "redirect", Query: "preserve"}}
	runtime := &frontendTLSRuntime{policy: frontendTLSPolicy{HTTPHosts: []string{"business.test"}}}
	for _, tc := range []struct{ path, host string }{{"/site/a%2fb", s.HTTPHost}, {"/site/a%252fb", s.HTTPHost}, {"/site/a.txt", "evil.test:18080"}, {"/site/a.txt", "business.test:18081"}} {
		r := httptest.NewRequest("GET", tc.path, nil)
		r.Host = tc.host
		w := httptest.NewRecorder()
		serveFrontendPlaintext(w, r, httpRoute{spec: s, forward: &forward{spec: s, kind: "static"}}, runtime)
		if w.Code < 400 || w.Header().Get("Location") != "" {
			t.Fatalf("unsafe redirect: %s %s status=%d", tc.host, tc.path, w.Code)
		}
	}
}
