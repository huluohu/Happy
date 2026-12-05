package mcpcatalog

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func TestProtectedStandardMetadataPagination(t *testing.T) {
	const token = "only-this-owned-pagination-token"
	const sid = "synthetic-session-for-pagination"
	const cursor = "page \"two\" \\中+/="
	const schema = `"inputSchema":{"type":"object","additionalProperties":false},"annotations":{"readOnlyHint":true}`
	row := func(name string) string { return fmt.Sprintf(`{"name":%q,%s}`, name, schema) }
	for _, scenario := range []struct {
		name          string
		want          []string
		limited, fail bool
		pages         int
	}{
		{"complete", []string{"a", "b", "c"}, false, false, 3},
		{"cycle", []string{"a", "b"}, true, false, 2},
		{"page_limit", []string{"a", "b", "c", "d"}, true, false, 4},
		{"row_limit", []string{"a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "a10", "a11", "a12", "a13", "a14", "a15", "a16", "a17", "a18", "a19", "a20", "a21", "a22", "a23", "a24", "a25", "a26", "a27", "a28", "a29", "a30", "a31"}, true, false, 1},
		{"duplicate_names", []string{"a"}, true, false, 2},
		{"wrong_id", nil, false, true, 2},
		{"cursor_contains_token", nil, false, true, 1},
		{"cursor_contains_session", nil, false, true, 1},
		{"cursor_too_large", nil, false, true, 1},
		{"invalid_cursor", nil, false, true, 1},
		{"protected_call", nil, false, true, 1},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var mu sync.Mutex
			lists, closed, calls := 0, 0, 0
			provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				if r.URL.Path != "/mcp" || r.Header.Get("Authorization") != "Bearer "+token {
					t.Error("changed endpoint or authorization")
				}
				if r.Method == http.MethodDelete {
					closed++
					if r.Header.Get("MCP-Session-Id") != sid {
						t.Error("cleanup lost its reviewed session")
					}
					w.WriteHeader(204)
					return
				}
				var req struct {
					ID     int
					Method string
					Params map[string]json.RawMessage
				}
				if json.NewDecoder(r.Body).Decode(&req) != nil {
					t.Error("invalid RPC")
					w.WriteHeader(400)
					return
				}
				if req.Method != "initialize" && (r.Header.Get("MCP-Session-Id") != sid || r.Header.Get("MCP-Protocol-Version") != "2025-11-25") {
					t.Error("lost same session or protocol")
				}
				var result string
				switch req.Method {
				case "initialize":
					w.Header().Set("MCP-Session-Id", sid)
					result = `{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"fixture","version":"1"}}`
				case "notifications/initialized":
					w.WriteHeader(202)
					return
				case "tools/list":
					lists++
					if req.ID != lists+1 {
						t.Errorf("unexpected list RPC ID %d", req.ID)
					}
					if lists == 1 && req.Params != nil {
						t.Error("cursor used before first reply")
					}
					if lists > 1 {
						var got string
						want := cursor
						if lists > 2 {
							want = "next/" + strconv.Itoa(lists-1)
						}
						if len(req.Params) != 1 || json.Unmarshal(req.Params["cursor"], &got) != nil || got != want {
							t.Error("cursor did not round trip opaquely")
						}
					}
					next := "next/" + strconv.Itoa(lists)
					if lists == 1 {
						next = cursor
					}
					name := string(rune('a' + lists - 1))
					switch scenario.name {
					case "complete":
						if lists == 3 {
							next = ""
						}
					case "cycle":
						next = cursor
					case "duplicate_names":
						if lists == 2 {
							name, next = "a", ""
						}
					case "wrong_id":
						if lists == 2 {
							req.ID++
						}
					case "cursor_contains_token":
						next = "x" + token + "x"
					case "cursor_contains_session":
						next = "x" + sid + "x"
					case "cursor_too_large":
						next = strings.Repeat("x", 1025)
					}
					entries := row(name)
					if scenario.name == "row_limit" {
						var rows []string
						for i := range 32 {
							rows = append(rows, row("a"+strconv.Itoa(i)))
						}
						entries = strings.Join(rows, ",")
					}
					result = `{"tools":[` + entries + `]`
					if scenario.name == "invalid_cursor" {
						result += `,"nextCursor":null`
					} else if next != "" {
						enc, _ := json.Marshal(next)
						result += `,"nextCursor":` + string(enc)
					}
					result += "}"
				case "tools/call":
					calls++
					t.Error("metadata or incomplete catalog unexpectedly dispatched a tool")
					w.WriteHeader(400)
					return
				default:
					t.Error("unexpected outbound method")
					w.WriteHeader(400)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":%s}`, req.ID, result)
			}))
			defer provider.Close()
			profile, err := NewNativeProtectedCatalogForProtocol(provider.URL+"/mcp", provider.Certificate(), token, false, StandardToolCatalogProtocol)
			if err != nil {
				t.Fatal(err)
			}
			if scenario.name == "protected_call" {
				if got, err := profile.CallReviewed(t.Context(), "a"); err == nil || got != "" {
					t.Fatal("an incomplete definition was callable")
				}
			} else {
				names, limited, err := profile.ListReviewedMetadata(t.Context())
				if (err != nil) != scenario.fail || !reflect.DeepEqual(names, scenario.want) || limited != scenario.limited ||
					(err != nil && (strings.Contains(err.Error(), token) || strings.Contains(err.Error(), sid) || strings.Contains(err.Error(), cursor))) {
					t.Fatalf("got %v limited=%t err=%v", names, limited, err)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if lists != scenario.pages || closed != 1 || calls != 0 {
				t.Fatalf("wire effects list=%d close=%d call=%d", lists, closed, calls)
			}
		})
	}
}
