package mcpcatalog

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"sync/atomic"
	"testing"
)

func TestOwnedResourceTemplateNamesUseOneFixedRead(t *testing.T) {
	for _, mode := range []string{"json", "sse"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			port := owned(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				var req struct {
					Version string `json:"jsonrpc"`
					ID      int
					Method  string
					Params  map[string]json.RawMessage
				}
				var meta map[string]json.RawMessage
				if json.NewDecoder(r.Body).Decode(&req) != nil ||
					r.Method != http.MethodPost || r.URL.Path != "/mcp" || r.URL.RawQuery != "" ||
					r.Header.Get("MCP-Protocol-Version") != "2026-07-28" ||
					r.Header.Get("Mcp-Method") != "resources/templates/list" ||
					r.Header.Get("Cache-Control") != "no-store" || r.Header.Get("Mcp-Name") != "" ||
					r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" ||
					req.Version != "2.0" || req.Method != "resources/templates/list" || len(req.Params) != 1 ||
					json.Unmarshal(req.Params["_meta"], &meta) != nil || len(meta) != 3 {
					t.Error("unexpected fixed metadata-only request")
				}
				rows := []map[string]string{
					{"uriTemplate": "happy-catalog:{slug}", "name": "Reference Notes", "description": "unprinted synthetic detail", "mimeType": "text/plain", "title": "unprinted title"},
					{"uriTemplate": "happy-catalog:{entry}", "name": "État-2"},
					{"uriTemplate": "happy-catalog:{same}", "name": "Reference Notes"},
					{"uriTemplate": "happy-catalog:{discard}", "name": "Not/A/Plain/Name"},
				}
				if mode == "sse" {
					for len(rows) < 33 {
						rows = append(rows, map[string]string{"uriTemplate": "happy-catalog:{item}", "name": fmt.Sprintf("Note %d", len(rows))})
					}
				}
				data, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{
					"resultType": "complete", "resourceTemplates": rows, "nextCursor": "not-used",
					"ttlMs": 10, "cacheScope": "private", "_meta": map[string]any{"example/metadata": "opaque"},
				}})
				if mode == "sse" {
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", data)
				} else {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write(data)
				}
			})
			names, limited, err := ReadResourceTemplateNames(context.Background(), port)
			if err != nil || !limited || len(names) < 2 || !reflect.DeepEqual(names[:2], []string{"Reference Notes", "État-2"}) ||
				(mode == "json" && len(names) != 2) || (mode == "sse" && (len(names) != 30 || names[29] != "Note 31")) || calls.Load() != 1 {
				t.Fatalf("wrong template projection: items=%d limited=%v calls=%d err=%v", len(names), limited, calls.Load(), err)
			}
		})
	}
}

func TestOwnedResourceTemplatesHandlesEmptyAndUnsupportedReplies(t *testing.T) {
	for _, row := range []struct {
		name, response string
		success        bool
	}{
		{"empty", `{"resultType":"complete","ttlMs":0,"cacheScope":"public","resourceTemplates":[]}`, true},
		{"missing", `{"resultType":"complete","resources":[]}`, false},
		{"input_required", `{"resultType":"input_required","resourceTemplates":[]}`, false},
		{"null", `{"resultType":"complete","ttlMs":0,"cacheScope":"private","resourceTemplates":null}`, false},
		{"missing-cache-fields", `{"resultType":"complete","resourceTemplates":[]}`, false},
		{"result-alias", `{"ResultType":"complete","ttlMs":0,"cacheScope":"private","resourceTemplates":[]}`, false},
		{"result-duplicate", `{"resultType":"complete","ttlMs":3,"ttlMs":0,"cacheScope":"private","resourceTemplates":[]}`, false},
		{"descriptor-unknown", `{"resultType":"complete","ttlMs":0,"cacheScope":"private","resourceTemplates":[{"uriTemplate":"happy-catalog:{item}","name":"Fixture","extra":"no"}]}`, false},
		{"descriptor-mistyped", `{"resultType":"complete","ttlMs":0,"cacheScope":"private","resourceTemplates":[{"uriTemplate":"happy-catalog:{item}","name":"Fixture","title":false}]}`, false},
		{"descriptor-duplicate", `{"resultType":"complete","ttlMs":0,"cacheScope":"private","resourceTemplates":[{"uriTemplate":"happy-catalog:{item}","name":"First","name":"Second"}]}`, false},
		{"descriptor-optional", `{"resultType":"complete","ttlMs":0,"cacheScope":"private","resourceTemplates":[{"uriTemplate":"happy-catalog:{item}","name":"Optional Fixture","icons":[{"src":"not-followed"}],"annotations":{"audience":["user"]},"_meta":{"example/value":true}}]}`, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			var calls atomic.Int32
			port := owned(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				var req struct{ ID int }
				if json.NewDecoder(r.Body).Decode(&req) != nil {
					t.Error("expected JSON request")
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":%s}`, req.ID, row.response)
			})
			names, limited, err := ReadResourceTemplateNames(context.Background(), port)
			expected := 0
			if row.name == "descriptor-optional" {
				expected = 1
			}
			if len(names) != expected || limited || (err == nil) != row.success || calls.Load() != 1 ||
				(!row.success && err != errReply) {
				t.Fatalf("unexpected terminal result: %d %v %v requests=%d", len(names), limited, err, calls.Load())
			}
		})
	}
}

func TestOwnedResourceTemplatesRejectsNoncanonicalEnvelopes(t *testing.T) {
	const result = `"result":{"resultType":"complete","ttlMs":0,"cacheScope":"private","resourceTemplates":[]}`
	for _, row := range []struct{ name, format, envelope string }{
		{"json-alias", "application/json", `{"JSONRPC":"2.0","id":%d,` + result + `}`},
		{"sse-duplicate", "text/event-stream", `{"jsonrpc":"2.0","id":5,"id":%d,` + result + `}`},
		{"json-unknown", "application/json", `{"jsonrpc":"2.0","id":%d,"extra":true,` + result + `}`},
		{"json-extra-object", "application/json", `{"jsonrpc":"2.0","id":%d,` + result + `}{}`},
	} {
		t.Run(row.name, func(t *testing.T) {
			port := owned(t, func(w http.ResponseWriter, r *http.Request) {
				var req struct{ ID int }
				if json.NewDecoder(r.Body).Decode(&req) != nil {
					t.Error("expected JSON request")
					return
				}
				w.Header().Set("Content-Type", row.format)
				body := fmt.Sprintf(row.envelope, req.ID)
				if row.format == "text/event-stream" {
					body = "event: message\ndata: " + body + "\n\n"
				}
				_, _ = fmt.Fprint(w, body)
			})
			names, limited, err := ReadResourceTemplateNames(context.Background(), port)
			if names != nil || limited || err != errReply {
				t.Fatal("noncanonical envelope did not fail closed")
			}
		})
	}
}
