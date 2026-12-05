package mcpcatalog

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

func TestProtectedConfiguredRevisionDoesNotNegotiateOrDowngrade(t *testing.T) {
	const token = "owned-explicit-revision-token"
	for _, tc := range []struct {
		requested, replied string
		valid, matched     bool
	}{
		{"2025-06-18", "2025-06-18", true, true},
		{"2025-06-18", "2025-11-25", true, false},
		{"2025-11-25", "2025-06-18", true, false},
		{"2025-11-25", "2025-11-25", true, true},
		{"2024-11-05", "2025-06-18", false, false},
	} {
		t.Run(tc.requested+"/"+tc.replied, func(t *testing.T) {
			var mu sync.Mutex
			var count int
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				count++
				var m struct {
					ID     json.RawMessage
					Method string
					Params map[string]json.RawMessage
				}
				if r.Method != "POST" || r.URL.Path != "/mcp" || r.Header.Get("Authorization") != "Bearer "+token || json.NewDecoder(r.Body).Decode(&m) != nil {
					t.Error("wrong protocol transport or authorization")
					w.WriteHeader(400)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				switch count {
				case 1:
					if m.Method != "initialize" || r.Header.Get("MCP-Protocol-Version") != "" ||
						string(m.Params["protocolVersion"]) != fmt.Sprintf("%q", tc.requested) {
						t.Error("first RPC did not offer the exact configured revision")
					}
					fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":%q,"capabilities":{"tools":{}},"serverInfo":{"name":"owned","version":"1"}}}`, tc.replied)
				case 2:
					if !tc.matched || m.Method != "notifications/initialized" || r.Header.Get("MCP-Protocol-Version") != tc.requested {
						t.Error("unexpected initialized for mismatched version or header")
					}
					w.WriteHeader(202)
				case 3:
					if !tc.matched || m.Method != "tools/list" || string(m.ID) != "2" || r.Header.Get("MCP-Protocol-Version") != tc.requested {
						t.Error("wrong tools/list header")
					}
					fmt.Fprint(w, `{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"version_info","inputSchema":{"type":"object"}}]}}`)
				default:
					t.Error("extra request after mismatch or final list")
					w.WriteHeader(400)
				}
			}))
			defer srv.Close()
			c, e := NewNativeProtectedCatalogForProtocol(srv.URL+"/mcp", srv.Certificate(), token, false, tc.requested)
			if !tc.valid {
				if e == nil {
					t.Fatal("unsupported revision accepted")
				}
			} else {
				if e != nil {
					t.Fatal("known pinned revision was not admitted", e)
				}
				names, limited, e := c.ListReviewedMetadata(t.Context())
				if tc.matched && (e != nil || limited || len(names) != 1 || names[0] != "version_info") || !tc.matched && (e == nil || len(names) != 0) {
					t.Fatal("wrong catalog result", names, limited, e)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			expected := 0
			if tc.valid {
				expected = 1
			}
			if tc.matched {
				expected = 3
			}
			if count != expected {
				t.Fatal("unexpected wire request count", count)
			}
		})
	}
}
