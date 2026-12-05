package mcpcatalog

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"sync"
	"testing"
)

func TestViewOneOwnedPlainTextReceiptOnlyAfterSelection(t *testing.T) {
	for _, tc := range []struct {
		name   string
		choice int
		reply  string
		want   string
		calls  int
	}{
		{"declined", -1, "", "", 2},
		{"unexpected_query_position", 2, "", "", 2},
		{"confirmed", 0, `{"uri":"happy-catalog:sample","mimeType":"text/plain","text":"first\r\nsecond"}`, "first\nsecond", 3},
		{"wrong_identity", 0, `{"uri":"happy-catalog:other","mimeType":"text/plain","text":"unsafe to present"}`, "", 3},
		{"blob", 0, `{"uri":"happy-catalog:sample","mimeType":"text/plain","text":"looks safe","blob":""}`, "", 3},
		{"unsafe_terminal_control", 0, `{"uri":"happy-catalog:sample","mimeType":"text/plain","text":"plain\u001b[0m"}`, "", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			methods := []string{}
			port := owned(t, func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				methods = append(methods, r.Header.Get("Mcp-Method"))
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				switch r.Header.Get("Mcp-Method") {
				case "server/discover":
					w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"resources":{}}}}`))
				case "resources/list":
					w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"resultType":"complete","resources":[{"name":"Own sample","mimeType":"text/plain","uri":"happy-catalog:sample"},{"name":"Not an eligible ID","mimeType":"text/plain","uri":"file:///tmp/sample"},{"name":"Binary","mimeType":"application/octet-stream","uri":"happy-catalog:archive"},{"name":"Duplicate","mimeType":"text/plain","uri":"happy-catalog:duplicate"},{"name":"Duplicate again","mimeType":"text/plain","uri":"happy-catalog:duplicate"}]}}`))
				case "resources/read":
					var req struct{ Params struct{ URI string } }
					if r.URL.Path != "/mcp" || json.NewDecoder(r.Body).Decode(&req) != nil || req.Params.URI != "happy-catalog:sample" || r.Header.Get("Mcp-Name") != req.Params.URI || r.Header.Get("Authorization") != "" {
						t.Error("read changed fixed target or approved identifier")
					}
					w.Write([]byte(`{"jsonrpc":"2.0","id":3,"result":{"resultType":"complete","contents":[` + tc.reply + `]}}`))
				default:
					t.Error("unexpected method")
				}
			})
			got, err := View(context.Background(), port, func(rows []Entry) (int, error) {
				if !reflect.DeepEqual(rows, []Entry{{Name: "Own sample", MIME: "text/plain"}}) {
					t.Fatal(rows)
				}
				mu.Lock()
				defer mu.Unlock()
				if len(methods) != 2 {
					t.Fatal("read occurred before confirmation")
				}
				return tc.choice, nil
			})
			if got != tc.want || (tc.want != "" && err != nil) || (tc.want == "" && err == nil) {
				t.Fatal(got, err)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(methods) != tc.calls {
				t.Fatal(methods)
			}
		})
	}
}
