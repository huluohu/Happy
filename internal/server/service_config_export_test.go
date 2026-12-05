package server

import (
	"context"
	"errors"
	"happy.local/happy/internal/core"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestServiceConfigExportAuthenticatedRoute(t *testing.T) {
	s := setup(t)
	auditFixture(t, s)
	cookie := login(t, s)
	w := request(s, "POST", "/api/services/export", `{"version":3,"names":["beta","alpha"]}`, cookie)
	if w.Code != 200 {
		t.Fatalf("service configuration export route missing: %d %s", w.Code, w.Body.String())
	}
}

func TestServiceConfigExportStrictRequestAndErrorHeaders(t *testing.T) {
	s := setup(t)
	auditFixture(t, s)
	cookie := login(t, s)
	for _, body := range []string{`null`, `{}`, `{"version":null,"names":["alpha"]}`, `{"version":3,"names":null}`, `{"version":3,"names":[null]}`, `{"version":3,"version":3,"names":["alpha"]}`, `{"Version":3,"names":["alpha"]}`, `{"version":3,"names":["alpha"]} {}`, `{"version":3,"names":[]}`, `{"version":3,"names":["alpha","alpha"]}`} {
		w := request(s, "POST", "/api/services/export", body, cookie)
		if w.Code != 400 || w.Header().Get("Content-Disposition") != "" {
			t.Error(body, w.Code, w.Body.String())
		}
	}
	for _, tc := range []struct {
		body   string
		status int
		code   string
	}{{`{"version":2,"names":["alpha"]}`, 409, "config_conflict"}, {`{"version":3,"names":["missing"]}`, 403, "forbidden"}} {
		w := request(s, "POST", "/api/services/export", tc.body, cookie)
		if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.code) || w.Header().Get("Content-Disposition") != "" {
			t.Error(tc, w.Code, w.Body.String())
		}
	}
	if w := request(s, "POST", "/api/services/export", `{"version":3,"names":["alpha"]}`, nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	w := request(s, "POST", "/api/services/export", `{"version":3,"names":["alpha"]}`, cookie)
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/json; charset=utf-8" || w.Header().Get("Content-Disposition") != `attachment; filename="happy-services-v3.json"` || w.Header().Get("Content-Length") != strconv.Itoa(w.Body.Len()) || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal(w.Code, w.Header(), w.Body.String())
	}
}

func TestServiceConfigExportErrorMapping(t *testing.T) {
	s := setup(t)
	cookie := login(t, s)
	p := s.sessions[cookie.Value].principal
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{&core.Error{Code: "invalid_input"}, 400, "invalid_input"}, {&core.Error{Code: "service_export_unsupported_kind"}, 400, "service_export_unsupported_kind"}, {&core.Error{Code: "unauthorized"}, 401, "unauthorized"}, {&core.Error{Code: "forbidden"}, 403, "forbidden"}, {&core.Error{Code: "config_conflict"}, 409, "config_conflict"}, {&core.Error{Code: "identity_conflict"}, 409, "identity_conflict"}, {context.Canceled, 408, "request_cancelled"}, {context.DeadlineExceeded, 408, "request_cancelled"}, {&core.Error{Code: "service_export_limit"}, 413, "service_export_limit"}, {&core.Error{Code: "service_export_busy"}, 429, "service_export_busy"}, {&core.Error{Code: "closed"}, 503, "closed"}, {errors.New("PRIVATE_ERROR_SENTINEL"), 500, "service_export_failed"}, {&core.Error{Code: "PRIVATE_ERROR_SENTINEL"}, 500, "service_export_failed"},
	} {
		r := httptest.NewRequest("POST", "/api/services/export", strings.NewReader(`{"version":0,"names":["alpha"]}`))
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		s.serveServiceConfigExport(w, r, p, func(context.Context, core.Principal, core.ServiceConfigExportRequest) (core.ServiceConfigExport, error) {
			return core.ServiceConfigExport{}, tc.err
		})
		if w.Code != tc.status || w.Body.String() != `{"code":"`+tc.code+`"}`+"\n" || w.Header().Get("Content-Disposition") != "" {
			t.Error(tc, w.Code, w.Body.String())
		}
	}
}

func TestServiceConfigExportActualSessionRecheck(t *testing.T) {
	for _, mode := range []string{"logout", "expiry", "replacement", "scope", "epoch", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			s := setup(t)
			auditFixture(t, s)
			cookie := login(t, s)
			p := s.sessions[cookie.Value].principal
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r := httptest.NewRequest("POST", "/api/services/export", strings.NewReader(`{"version":3,"names":["alpha"]}`)).WithContext(ctx)
			r.Header.Set("Content-Type", "application/json")
			r.AddCookie(cookie)
			w := httptest.NewRecorder()
			called := false
			export := func(ctx context.Context, p core.Principal, q core.ServiceConfigExportRequest) (core.ServiceConfigExport, error) {
				out, e := s.gateway.ExportServiceConfiguration(ctx, p, q)
				if e != nil {
					return out, e
				}
				called = true
				s.mu.Lock()
				current := s.sessions[cookie.Value]
				switch mode {
				case "logout":
					delete(s.sessions, cookie.Value)
				case "expiry":
					current.expires = time.Now().Add(-time.Second)
					s.sessions[cookie.Value] = current
				case "replacement":
					current.principal.Session = "replacement"
					s.sessions[cookie.Value] = current
				case "scope":
					current.principal.Scoped = true
					s.sessions[cookie.Value] = current
				case "epoch":
					current.principal.IdentityEpoch = "replacement"
					s.sessions[cookie.Value] = current
				case "cancel":
					cancel()
				}
				s.mu.Unlock()
				return out, nil
			}
			s.serveServiceConfigExport(w, r, p, export)
			if !called || w.Code == 200 || w.Header().Get("Content-Disposition") != "" || strings.Contains(w.Body.String(), "happy-authorized-service-config") {
				t.Fatal(mode, w.Code, w.Body.String())
			}
		})
	}
}

func TestServiceConfigExportScopedViewerRouteAndMethod(t *testing.T) {
	s := setup(t)
	auditFixture(t, s)
	p := core.Principal{Actor: "synthetic-viewer", Session: "scoped-export", Role: "viewer", Scoped: true, ServiceNames: map[string]bool{"alpha": true}}
	s.sessions[p.Session] = session{p, time.Now().Add(time.Minute)}
	cookie := &http.Cookie{Name: core.ManagementCookieName, Value: p.Session}
	w := request(s, "POST", "/api/services/export", `{"version":3,"names":["alpha"]}`, cookie)
	if w.Code != 200 || strings.Contains(w.Body.String(), "beta") {
		t.Fatal("scoped viewer read", w.Code, w.Body.String())
	}
	for _, names := range []string{`["beta"]`, `["missing"]`, `["alpha","beta"]`} {
		w := request(s, "POST", "/api/services/export", `{"version":3,"names":`+names+`}`, cookie)
		if w.Code != 403 || w.Body.String() != `{"code":"forbidden"}`+"\n" || w.Header().Get("Content-Disposition") != "" {
			t.Fatal("denied name must be uniform complete error", w.Code, w.Body.String())
		}
	}
	if w := request(s, "GET", "/api/services/export", "", cookie); w.Code != 405 || w.Header().Get("Content-Disposition") != "" {
		t.Fatal("method", w.Code)
	}
}
