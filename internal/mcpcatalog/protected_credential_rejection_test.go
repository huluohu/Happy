package mcpcatalog

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestStandardProtectedCredentialRejectionDoesNotRetryOrReportExecution(t *testing.T) {
	for _, denyMethod := range []string{"initialize", "notifications/initialized", "tools/list", "tools/call"} {
		t.Run(denyMethod, func(t *testing.T) {
			var denied, calls, begins atomic.Int32
			const token = "owned-synthetic-private-credential"
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer "+token || r.URL.Path != "/mcp" {
					t.Error("fixture request not bound")
					http.Error(w, "not owned", 403)
					return
				}
				var req struct {
					ID     int
					Method string
				}
				if json.NewDecoder(r.Body).Decode(&req) != nil {
					t.Error("invalid request")
					return
				}
				if req.Method == "initialize" {
					begins.Add(1)
				}
				if req.Method == "tools/call" {
					calls.Add(1)
				}
				if req.Method == denyMethod {
					denied.Add(1)
					w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
					http.Error(w, "provider-only-text "+token, 401)
					return
				}
				var result string
				switch req.Method {
				case "initialize":
					result = `{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"owned","version":"1"}}`
				case "notifications/initialized":
					w.WriteHeader(202)
					return
				case "tools/list":
					result = `{"tools":[{"name":"version_info","inputSchema":{"type":"object","additionalProperties":false},"annotations":{"readOnlyHint":true}}]}`
				default:
					t.Errorf("unexpected RPC method %q", req.Method)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": json.RawMessage(result)})
			}))
			defer server.Close()
			client, err := NewNativeProtectedCatalogForProtocol(server.URL+"/mcp", server.Certificate(), token, false, StandardToolCatalogProtocol)
			if err != nil {
				t.Fatal(err)
			}
			got, err := client.CallReviewed(t.Context(), "version_info")
			want := "mcp_protected_credentials_rejected"
			callCount := int32(0)
			if denyMethod == "tools/call" {
				want = "mcp_local_tool_no_confirmed_text_result_not_retried"
				callCount = 1
			}
			if got != "" || err == nil || err.Error() != want || strings.Contains(err.Error(), token) || denied.Load() != 1 || calls.Load() != callCount || begins.Load() != 1 {
				t.Fatalf("expected %s without replay or credential data; got text=%q error=%v denials=%d tool requests=%d sessions=%d", want, got, err, denied.Load(), calls.Load(), begins.Load())
			}
		})
	}
}
