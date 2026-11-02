package server

import (
	"encoding/json"
	"happy.local/happy/internal/core"
	"net/http"
	"strings"
	"testing"
	"time"
)

func auditFixture(t *testing.T, s *Server) {
	t.Helper()
	p := core.Principal{Actor: "local-owner", Session: "fixture", Role: "owner"}
	for _, name := range []string{"alpha", "beta", "alpha"} {
		spec := core.Spec{Name: name, Listen: "127.0.0.1:18880", Target: "127.0.0.1:19880", Enabled: false}
		plan, e := s.gateway.Preview(p, spec)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = s.gateway.Execute(p, plan.ID, core.NewID()); e != nil {
			t.Fatal(e)
		}
	}
}
func TestAuditQueryAndMarkdownExportAreRealAuthenticatedReads(t *testing.T) {
	s := setup(t)
	auditFixture(t, s)
	cookie := login(t, s)
	if w := request(s, "POST", "/api/audit/query", `{"limit":2}`, nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	w := request(s, "POST", "/api/audit/query", `{"limit":2}`, cookie)
	if w.Code != 200 {
		t.Fatal("audit endpoint missing:", w.Code, w.Body.String())
	}
	var page struct {
		Entries    []map[string]any `json:"entries"`
		NextCursor string           `json:"nextCursor"`
	}
	if e := json.Unmarshal(w.Body.Bytes(), &page); e != nil {
		t.Fatal(e)
	}
	if len(page.Entries) != 2 || page.NextCursor == "" {
		t.Fatal(page)
	}
	w = request(s, "POST", "/api/audit/export", `{"query":{"limit":2},"locale":"zh-Hans"}`, cookie)
	if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/markdown") || !strings.Contains(w.Header().Get("Content-Disposition"), ".md") {
		t.Fatal(w.Code, w.Header(), w.Body.String())
	}
	if strings.Contains(w.Body.String(), "local-owner") || strings.Contains(w.Body.String(), "secret-local-token") {
		t.Fatal("unredacted export", w.Body.String())
	}
	for _, body := range []string{`{"limit":101}`, `{"limit":2,"scope":["beta"]}`, `{"from":"bad date"}`, `{"service":"../private"}`} {
		if w = request(s, "POST", "/api/audit/query", body, cookie); w.Code != 400 {
			t.Fatal(body, w.Code, w.Body.String())
		}
	}
	state := request(s, "GET", "/api/state", "", cookie)
	var public core.State
	json.Unmarshal(state.Body.Bytes(), &public)
	if len(public.Audit) != 0 {
		t.Fatal("legacy raw audit route remains exposed")
	}
}

func TestAuditServerScopeRecheckedForQueryExportAndState(t *testing.T) {
	s := setup(t)
	auditFixture(t, s)
	id := "scoped-fixture-session"
	principal := core.Principal{Actor: "viewer", Session: id, Role: "viewer", Scoped: true, ServiceNames: map[string]bool{"alpha": true}}
	s.sessions[id] = session{principal, time.Now().Add(time.Minute)}
	cookie := &http.Cookie{Name: core.ManagementCookieName, Value: id}
	w := request(s, "POST", "/api/audit/query", `{"limit":1}`, cookie)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var page core.AuditPage
	json.Unmarshal(w.Body.Bytes(), &page)
	if len(page.Entries) != 1 || page.Entries[0].Service != "alpha" || page.NextCursor == "" {
		t.Fatal(page)
	}
	for _, path := range []string{"/api/audit/query", "/api/audit/export"} {
		body := `{"service":"beta"}`
		if strings.HasSuffix(path, "export") {
			body = `{"query":{"service":"beta"},"locale":"en"}`
		}
		if result := request(s, "POST", path, body, cookie); result.Code != 403 {
			t.Fatal(path, result.Code, result.Body.String())
		}
	}
	state := request(s, "GET", "/api/state", "", cookie)
	var public core.State
	json.Unmarshal(state.Body.Bytes(), &public)
	if len(public.Services) != 1 || public.Services[0].Name != "alpha" || len(public.Jobs) != 2 || len(public.Audit) != 0 || strings.Contains(state.Body.String(), "beta") {
		t.Fatal("state bypass", state.Body.String())
	}
	principal.ServiceNames = map[string]bool{"beta": true}
	s.sessions[id] = session{principal, time.Now().Add(time.Minute)}
	query, _ := json.Marshal(core.AuditQuery{Limit: 1, Cursor: page.NextCursor})
	if result := request(s, "POST", "/api/audit/query", string(query), cookie); result.Code != 400 {
		t.Fatal("scope-stale cursor accepted", result.Code, result.Body.String())
	}
	delete(s.sessions, id)
	if result := request(s, "POST", "/api/audit/export", `{"query":{},"locale":"en"}`, cookie); result.Code != 401 {
		t.Fatal(result.Code)
	}
}
