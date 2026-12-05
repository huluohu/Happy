package mcpcatalog

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"
)

func TestCallLocalZeroArgumentTool(t *testing.T) {
	const good = `{"resultType":"complete","tools":[{"name":"version_info","inputSchema":{"type":"object","additionalProperties":false},"annotations":{"readOnlyHint":true}}]}`
	const result = `{"resultType":"complete","isError":false,"content":[{"type":"text","text":"fixture 2026 ✓"}]}`
	for _, tc := range []struct {
		name, list, result, tool string
		want                     []string
		success                  bool
	}{
		{"call", good, result, "version_info", []string{"server/discover", "tools/list", "tools/call"}, true},
		{"explicit-name-only", good, result, "wrong", []string{"server/discover", "tools/list"}, false},
		{"no-safety-claim", `{"resultType":"complete","tools":[{"name":"version_info","inputSchema":{"type":"object"}}]}`, result, "version_info", []string{"server/discover", "tools/list"}, false},
		{"duplicate", `{"resultType":"complete","tools":[{"name":"version_info"},{"name":"version_info"}]}`, result, "version_info", []string{"server/discover", "tools/list"}, false},
		{"pagination-unverified", `{"resultType":"complete","nextCursor":"later","tools":[]}`, result, "version_info", []string{"server/discover", "tools/list"}, false},
		{"no-multi-round", good, `{"resultType":"input_required","inputRequests":{}}`, "version_info", []string{"server/discover", "tools/list", "tools/call"}, false},
		{"no-terminal-control", good, `{"resultType":"complete","content":[{"type":"text","text":"\u001b[2J"}]}`, "version_info", []string{"server/discover", "tools/list", "tools/call"}, false},
		{"invalid-tool", good, result, "bad name", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var observed []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req struct {
					ID     int
					Method string
					Params map[string]json.RawMessage
				}
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					t.Error(err)
					return
				}
				mu.Lock()
				observed = append(observed, req.Method)
				mu.Unlock()
				if r.URL.Path != "/mcp" || r.Header.Get("MCP-Protocol-Version") != version || r.Header.Get("Mcp-Method") != req.Method || r.Header.Get("Cache-Control") != "no-store" || r.Header.Get("Mcp-Session-Id") != "" || r.Header.Get("Authorization") != "" {
					t.Errorf("bad request headers %v", r.Header)
				}
				var body string
				switch req.Method {
				case "server/discover":
					body = `{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{}}}`
				case "tools/list":
					body = tc.list
				case "tools/call":
					if string(req.Params["arguments"]) != "{}" || string(req.Params["name"]) != `"version_info"` || r.Header.Get("Mcp-Name") != "version_info" || len(req.Params) != 3 {
						t.Errorf("unexpected invocation %s %v", req.Params, r.Header)
					}
					body = tc.result
				default:
					t.Errorf("unexpected method %q", req.Method)
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":%s}`, req.ID, body)
			}))
			defer srv.Close()
			_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
			output, err := CallLocalZeroArgumentTool(context.Background(), port, tc.tool)
			if (err == nil) != tc.success || (tc.success && output != "fixture 2026 ✓") || (!tc.success && output != "") {
				t.Fatalf("output=%q err=%v", output, err)
			}
			mu.Lock()
			defer mu.Unlock()
			if !reflect.DeepEqual(observed, tc.want) {
				t.Fatalf("observed %v, want %v", observed, tc.want)
			}
		})
	}
}
