package mcpcatalog

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
)

func TestProtectedStandardNeverFallsBackOrReplays(t *testing.T) {
	const token = "only-this-owned-provider-token"
	const sid = "synthetic-standard-session-id"
	for _, variant := range []string{"wrong_version", "wrong_reply_session", "redirect_call", "closed_session", "echo_session", "ineligible_schema", "no_tools_capability"} {
		t.Run(variant, func(t *testing.T) {
			var leaked atomic.Int32
			other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				leaked.Add(1)
				w.WriteHeader(200)
			}))
			defer other.Close()
			var mu sync.Mutex
			var methods []string
			provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				if r.Header.Get("Authorization") != "Bearer "+token || r.URL.Path != "/mcp" {
					t.Error("provider request lost reviewed authorization")
				}
				if r.Method == http.MethodDelete {
					methods = append(methods, "delete")
					if r.Header.Get("Mcp-Session-Id") != sid {
						t.Error("close targeted an unrelated session")
					}
					w.WriteHeader(204)
					return
				}
				var request struct {
					ID     json.RawMessage
					Method string
				}
				if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&request) != nil {
					t.Error("invalid standard HTTP request")
					w.WriteHeader(400)
					return
				}
				methods = append(methods, request.Method)
				if request.Method != "initialize" && (r.Header.Get("Mcp-Session-Id") != sid || r.Header.Get("Mcp-Protocol-Version") != StandardToolCatalogProtocol) {
					t.Error("session or version changed")
				}
				var result string
				switch request.Method {
				case "initialize":
					w.Header().Set("Mcp-Session-Id", sid)
					version, cap := StandardToolCatalogProtocol, `{"tools":{}}`
					if variant == "wrong_version" {
						version = "2025-06-18"
					}
					if variant == "no_tools_capability" {
						cap = `{"prompts":{}}`
					}
					result = fmt.Sprintf(`{"protocolVersion":%q,"capabilities":%s,"serverInfo":{"name":"fixture","version":"1"}}`, version, cap)
				case "notifications/initialized":
					w.WriteHeader(202)
					return
				case "tools/list":
					if variant == "wrong_reply_session" {
						w.Header().Set("Mcp-Session-Id", "wrong-other-session")
					}
					schema := `{"type":"object","additionalProperties":false,"properties":{},"required":[]}`
					if variant == "ineligible_schema" {
						schema = `{"type":"object","additionalProperties":false,"properties":{"query":{"type":"string"}}}`
					}
					result = fmt.Sprintf(`{"tools":[{"name":"version_info","inputSchema":%s,"annotations":{"readOnlyHint":true}}]}`, schema)
				case "tools/call":
					switch variant {
					case "redirect_call":
						http.Redirect(w, r, other.URL+"/mcp", 307)
						return
					case "closed_session":
						w.WriteHeader(404)
						return
					}
					result = fmt.Sprintf(`{"content":[{"type":"text","text":%q}]}`, sid)
				default:
					t.Error("unexpected fallback or action", request.Method)
					w.WriteHeader(400)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, request.ID, result)
			}))
			defer provider.Close()
			p, e := NewNativeProtectedCatalogForProtocol(provider.URL+"/mcp", provider.Certificate(), token, false, StandardToolCatalogProtocol)
			if e != nil {
				t.Fatal(e)
			}
			text, e := p.CallReviewed(t.Context(), "version_info")
			if text != "" || e == nil || leaked.Load() != 0 {
				t.Fatalf("unconfirmed output or misrouted request: %q / %v", text, e)
			}
			var want []string
			switch variant {
			case "wrong_version", "no_tools_capability":
				want = []string{"initialize"}
			case "wrong_reply_session", "ineligible_schema":
				want = []string{"initialize", "notifications/initialized", "tools/list", "delete"}
			default:
				want = []string{"initialize", "notifications/initialized", "tools/list", "tools/call", "delete"}
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(methods, want) {
				t.Fatal("fallback, retry, or wrong session lifecycle", methods)
			}
		})
	}
}
