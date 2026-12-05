package server

import (
	"context"
	"happy.local/happy/internal/core"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestAuditFullExportAuthenticatedRoute(t *testing.T) {
	s := setup(t)
	auditFixture(t, s)
	cookie := login(t, s)
	w := request(s, "POST", "/api/audit/export-all", `{"query":{},"format":"csv"}`, cookie)
	if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/csv") || !strings.Contains(w.Header().Get("Content-Disposition"), "happy-audit-all-") {
		t.Fatalf("full export missing: %d %s", w.Code, w.Body.String())
	}
}

func TestAuditFullExportStrictFilterAndHeaders(t *testing.T) {
	s := setup(t)
	auditFixture(t, s)
	cookie := login(t, s)
	for _, body := range []string{`{"query":{"cursor":""}}`, `{"query":{"limit":0}}`, `{"query":{"limit":100}}`, `{"query":{"unknown":1}}`, `{"query":{"from":"bad"}}`, `{"format":"xlsx"}`, `{"locale":"xx"}`} {
		w := request(s, "POST", "/api/audit/export-all", body, cookie)
		if w.Code != 400 {
			t.Fatal(body, w.Code, w.Body.String())
		}
	}
	if w := request(s, "POST", "/api/audit/export-all", `{}`, nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	for _, format := range []string{"csv", "markdown"} {
		w := request(s, "POST", "/api/audit/export-all", `{"format":"`+format+`"}`, cookie)
		if w.Code != 200 || w.Header().Get("Content-Length") != strconv.Itoa(w.Body.Len()) || w.Header().Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
			t.Fatal(w.Code, w.Header())
		}
	}
}
func TestAuditFullExportRechecksActualSessionBeforeHeaders(t *testing.T) {
	for _, mode := range []string{"logout", "expired", "scope", "epoch", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			s := setup(t)
			auditFixture(t, s)
			cookie := login(t, s)
			p := s.sessions[cookie.Value].principal
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r := httptest.NewRequest("POST", "/api/audit/export-all", strings.NewReader(`{"format":"csv"}`)).WithContext(ctx)
			r.Header.Set("Content-Type", "application/json")
			r.AddCookie(cookie)
			w := httptest.NewRecorder()
			called := false
			export := func(ctx context.Context, p core.Principal, f core.AuditFilter, l string, k core.AuditExportFormat) (core.AuditExport, error) {
				artifact, e := s.gateway.ExportAllAuditAs(ctx, p, f, l, k)
				if e != nil {
					return artifact, e
				}
				called = true
				s.mu.Lock()
				current := s.sessions[cookie.Value]
				switch mode {
				case "logout":
					delete(s.sessions, cookie.Value)
				case "expired":
					current.expires = time.Now().Add(-time.Minute)
					s.sessions[cookie.Value] = current
				case "scope":
					current.principal.Scoped = true
					current.principal.ServiceNames = map[string]bool{"other": true}
					s.sessions[cookie.Value] = current
				case "epoch":
					current.principal.IdentityEpoch += "-changed"
					s.sessions[cookie.Value] = current
				case "cancel":
					cancel()
				}
				s.mu.Unlock()
				return artifact, nil
			}
			s.serveAuditFullExport(w, r, p, export)
			if !called || w.Code == http.StatusOK || strings.Contains(w.Body.String(), "row_type") || w.Header().Get("Content-Disposition") != "" {
				t.Fatal(mode, w.Code, w.Body.String())
			}
		})
	}
}
