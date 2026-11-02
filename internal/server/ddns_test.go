package server

import (
	"encoding/json"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/testfixture"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func ddnsConfig(endpoint string) core.Spec {
	return core.Spec{Name: "synthetic-ddns", Kind: "ddns", Enabled: true, DDNS: &core.DDNSConfig{Provider: "fixture-v1", Endpoint: endpoint, Domain: "home.example.test", IPv4: "192.0.2.8", IPv6: "2001:db8::8", TTL: 300}}
}
func ddnsPlan(t *testing.T, s *Server, cookie *http.Cookie, path string, body any) core.Plan {
	t.Helper()
	b, e := json.Marshal(body)
	if e != nil {
		t.Fatal(e)
	}
	w := request(s, "POST", path, string(b), cookie)
	if w.Code != 200 {
		t.Fatal(path, w.Code, w.Body.String())
	}
	var p core.Plan
	if e = json.Unmarshal(w.Body.Bytes(), &p); e != nil {
		t.Fatal(e)
	}
	return p
}
func ddnsExecute(t *testing.T, s *Server, cookie *http.Cookie, p core.Plan, key string) core.Job {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"planId": p.ID, "key": key, "confirm": true})
	w := request(s, "POST", "/api/execute", string(b), cookie)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var j core.Job
	if e := json.Unmarshal(w.Body.Bytes(), &j); e != nil {
		t.Fatal(e)
	}
	return j
}
func TestDDNSFixtureHTTPUnknownReadbackAndNoAutomaticReplay(t *testing.T) {
	s := setup(t)
	cookie := login(t, s)
	provider := testfixture.NewDDNSProvider()
	host := httptest.NewServer(provider)
	defer host.Close()
	p := ddnsPlan(t, s, cookie, "/api/preview", ddnsConfig(strings.TrimPrefix(host.URL, "http://")))
	if j := ddnsExecute(t, s, cookie, p, "configure-fixture"); j.Status != "succeeded" {
		t.Fatal(j)
	}
	if provider.Calls() != 0 {
		t.Fatal("save made provider request")
	}
	p = ddnsPlan(t, s, cookie, "/api/ddns/fixture-preview", map[string]string{"name": "synthetic-ddns"})
	if p.Operation != "ddns.fixture_sync" || provider.Calls() != 0 {
		t.Fatal(p)
	}
	provider.Fault("lost")
	j := ddnsExecute(t, s, cookie, p, "sync-once")
	if j.Status != "unknown" || provider.Posts() != 1 {
		t.Fatal(j)
	}
	if retry := ddnsExecute(t, s, cookie, p, "sync-once"); retry.ID != j.ID || provider.Posts() != 1 {
		t.Fatal(retry)
	}
	body, _ := json.Marshal(map[string]string{"jobId": j.ID})
	w := request(s, "POST", "/api/ddns/verify-fixture", string(body), cookie)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"unknown"`) {
		t.Fatal(w.Code, w.Body.String())
	}
	provider.Fault("")
	w = request(s, "POST", "/api/ddns/verify-fixture", string(body), cookie)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"succeeded"`) || provider.Posts() != 1 {
		t.Fatal(w.Code, w.Body.String())
	}
}
func TestDDNSFixtureHTTPMethodAuthOriginStrictInputAndManagementBoundary(t *testing.T) {
	s := setup(t)
	cookie := login(t, s)
	for _, path := range []string{"/api/ddns/fixture-preview", "/api/ddns/verify-fixture"} {
		if w := request(s, "POST", path, `{}`, nil); w.Code != 401 {
			t.Fatal(path, w.Code)
		}
		if w := request(s, "GET", path, `{}`, cookie); w.Code != 405 {
			t.Fatal(path, w.Code)
		}
		for _, body := range []string{`{"unknown":true}`, `{} {}`, strings.Repeat("x", 70000)} {
			w := request(s, "POST", path, body, cookie)
			if w.Code != 400 && w.Code != 413 {
				t.Fatal(path, w.Code, w.Body.String())
			}
		}
		r := httptest.NewRequest("POST", "http://127.0.0.1:16666"+path, strings.NewReader(`{}`))
		r.AddCookie(cookie)
		r.Header.Set("Origin", "http://evil.invalid")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatal(path, w.Code)
		}
	}
	b, _ := json.Marshal(ddnsConfig(s.host))
	w := request(s, "POST", "/api/preview", string(b), cookie)
	if w.Code != 400 || !strings.Contains(w.Body.String(), "management_target_denied") {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestDDNSFixtureHTTPObjectScopeAndRoleRevocation(t *testing.T) {
	s := setup(t)
	cookie := login(t, s)
	provider := testfixture.NewDDNSProvider()
	host := httptest.NewServer(provider)
	defer host.Close()
	p := ddnsPlan(t, s, cookie, "/api/preview", ddnsConfig(strings.TrimPrefix(host.URL, "http://")))
	ddnsExecute(t, s, cookie, p, "scope-config")
	p = ddnsPlan(t, s, cookie, "/api/ddns/fixture-preview", map[string]string{"name": "synthetic-ddns"})
	provider.Fault("lost")
	j := ddnsExecute(t, s, cookie, p, "scope-sync")
	calls := provider.Calls()
	sess := s.sessions[cookie.Value]
	original := sess
	sess.principal.Scoped = true
	sess.principal.ServiceNames = map[string]bool{}
	s.sessions[cookie.Value] = sess
	for _, check := range []struct{ path, body string }{{"/api/ddns/fixture-preview", `{"name":"synthetic-ddns"}`}, {"/api/ddns/verify-fixture", `{"jobId":"` + j.ID + `"}`}} {
		w := request(s, "POST", check.path, check.body, cookie)
		if w.Code != 403 {
			t.Fatal(check.path, w.Code, w.Body.String())
		}
	}
	sess = original
	sess.principal.Role = "viewer"
	s.sessions[cookie.Value] = sess
	w := request(s, "POST", "/api/ddns/verify-fixture", `{"jobId":"`+j.ID+`"}`, cookie)
	if w.Code != 403 || provider.Calls() != calls {
		t.Fatal(w.Code, provider.Calls(), calls)
	}
}
