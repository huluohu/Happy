package server

import (
	"encoding/json"
	"happy.local/happy/internal/core"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

// Private route contract only: no storage, login, middleware or socket fixture.
func TestAuditExportHandlerDispatch(t *testing.T) {
	for _, format := range []core.AuditExportFormat{core.AuditExportMarkdown, core.AuditExportCSV} {
		t.Run(string(format), func(t *testing.T) {
			s := &Server{}
			p := core.Principal{Actor: "viewer", Session: "synthetic", Role: "viewer"}
			body := `{"query":{"cursor":"current-page","limit":25,"service":"alpha"},"locale":"fr","format":"` + string(format) + `"}`
			request := httptest.NewRequest("POST", "/api/audit/export", strings.NewReader(body))
			request.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			calls := 0
			filename, mime, content := "happy-audit-20261110T120000.md", "text/markdown; charset=utf-8", "# literal Markdown\n"
			if format == core.AuditExportCSV {
				filename, mime, content = "happy-audit-20261110T120000.csv", "text/csv; charset=utf-8", "row_type,snapshot_at,entry_count,time,service,action,status,actor,job\r\nsnapshot,2026-11-10T12:00:00Z,0,,,,,,\r\n"
			}
			s.serveAuditExport(w, request, p, func(got core.Principal, q core.AuditQuery, locale string, f core.AuditExportFormat) (core.AuditExport, error) {
				calls++
				if !reflect.DeepEqual(got, p) || q != (core.AuditQuery{Cursor: "current-page", Limit: 25, Service: "alpha"}) || locale != "fr" || f != format {
					t.Fatal("dispatch mismatch")
				}
				return core.AuditExport{Filename: filename, ContentType: mime, Content: content}, nil
			})
			if calls != 1 || w.Code != 200 || w.Header().Get("Content-Disposition") != `attachment; filename="`+filename+`"` || w.Header().Get("Content-Type") != mime || w.Body.String() != content {
				t.Fatal(w.Code, w.Header(), w.Body.String(), calls)
			}
		})
	}
	for _, suffix := range []string{"", `,"format":null`, `,"format":""`} {
		r := httptest.NewRequest("POST", "/api/audit/export", strings.NewReader(`{"query":{},"locale":null`+suffix+`}`))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		called := false
		(&Server{}).serveAuditExport(w, r, core.Principal{}, func(_ core.Principal, _ core.AuditQuery, l string, f core.AuditExportFormat) (core.AuditExport, error) {
			called = true
			if l != "" || f != "" {
				t.Fatal(l, f)
			}
			return core.AuditExport{Filename: "legacy.md", ContentType: "text/markdown; charset=utf-8"}, nil
		})
		if !called || w.Code != 200 {
			t.Fatal(w.Code, called)
		}
	}
}
func TestAuditExportHandlerFailures(t *testing.T) {
	cases := []struct {
		name, method, mime, body, code string
		status                         int
		called                         bool
	}{
		{"method", "GET", "application/json", `{}`, "method", 405, false},
		{"mime", "POST", "text/plain", `{}`, "content_type", 415, false},
		{"unknown", "POST", "application/json", `{"unknown":1}`, "invalid_input", 400, false},
		{"trailing", "POST", "application/json", `{} {}`, "invalid_input", 400, false},
		{"number", "POST", "application/json", `{"format":7}`, "invalid_input", 400, false},
		{"object", "POST", "application/json", `{"format":{}}`, "invalid_input", 400, false},
		{"options", "POST", "application/json", `{"format":"CSV"}`, "invalid_audit_query", 400, true},
		{"unauthorized", "POST", "application/json", `{}`, "unauthorized", 401, true},
		{"forbidden", "POST", "application/json", `{}`, "forbidden", 403, true},
		{"busy", "POST", "application/json", `{}`, "audit_busy", 503, true},
		{"limit", "POST", "application/json", `{}`, "audit_export_limit", 400, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, "/api/audit/export", strings.NewReader(tc.body))
			r.Header.Set("Content-Type", tc.mime)
			w := httptest.NewRecorder()
			called := false
			(&Server{}).serveAuditExport(w, r, core.Principal{}, func(_ core.Principal, _ core.AuditQuery, _ string, _ core.AuditExportFormat) (core.AuditExport, error) {
				called = true
				return core.AuditExport{Filename: "partial.csv", ContentType: "text/csv; charset=utf-8", Content: "NEVER WRITE"}, &core.Error{Code: tc.code}
			})
			var problem struct {
				Code string `json:"code"`
			}
			err := json.Unmarshal(w.Body.Bytes(), &problem)
			if w.Code != tc.status || called != tc.called || err != nil || problem.Code != tc.code || w.Header().Get("Content-Disposition") != "" || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") || strings.Contains(w.Body.String(), "NEVER WRITE") {
				t.Fatal(w.Code, w.Header(), w.Body.String(), called, err)
			}
		})
	}
}
