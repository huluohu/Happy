package mcpcatalog

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestProtectedPlainTextResourceReviewedRead(t *testing.T) {
	const token = "owned-test-resource-token"
	const sid = "owned-resource-session"
	const uri = "fixture://private/guide"
	const other = "fixture://private/other"
	for _, protocol := range []string{standardJuneProtocol, StandardToolCatalogProtocol} {
		for _, mode := range []string{"success", "revoked", "changed", "changed-mime", "wrong-uri", "blob", "secret", "duplicate", "partial", "web-url", "expired-during-read"} {
			t.Run(protocol+"/"+mode, func(t *testing.T) {
				var mu sync.Mutex
				lists, reads, closed := 0, 0, 0
				approved := true
				provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					defer mu.Unlock()
					if r.URL.Path != "/mcp" || r.Header.Get("Authorization") != "Bearer "+token {
						t.Error("wrong destination")
					}
					if r.Method == http.MethodDelete {
						closed++
						w.WriteHeader(http.StatusNoContent)
						return
					}
					var req struct {
						ID     int
						Method string
						Params map[string]json.RawMessage
					}
					if json.NewDecoder(r.Body).Decode(&req) != nil {
						t.Error("bad RPC")
						return
					}
					if req.Method != "initialize" && (r.Header.Get("MCP-Session-Id") != sid || r.Header.Get("MCP-Protocol-Version") != protocol) {
						t.Error("wrong session or revision")
					}
					var result string
					switch req.Method {
					case "initialize":
						w.Header().Set("MCP-Session-Id", sid)
						result = fmt.Sprintf(`{"protocolVersion":%q,"capabilities":{"resources":{}},"serverInfo":{"name":"owned","version":"1"}}`, protocol)
					case "notifications/initialized":
						w.WriteHeader(http.StatusAccepted)
						return
					case "resources/list":
						lists++
						id, mime := uri, "text/plain"
						if mode == "changed" && lists == 2 {
							id = other
						}
						if mode == "changed-mime" && lists == 2 {
							mime = "image/png"
						}
						if mode == "web-url" {
							id = "https://outside.invalid/never"
						}
						row := fmt.Sprintf(`{"name":"项目指南","uri":%q,"mimeType":%q}`, id, mime)
						tail := ""
						if mode == "duplicate" {
							row += "," + row
						}
						if mode == "partial" {
							tail = `,"nextCursor":"more"`
						}
						result = `{"resources":[` + row + `]` + tail + `}`
					case "resources/read":
						reads++
						if len(req.Params) != 1 || string(req.Params["uri"]) != fmt.Sprintf("%q", uri) {
							t.Error("selected URI did not travel only as the RPC identifier")
						}
						id, body := uri, `"text":"hello from the owned provider"`
						if mode == "wrong-uri" {
							id = other
						}
						if mode == "blob" {
							body = `"blob":"eA=="`
						}
						if mode == "secret" {
							body = fmt.Sprintf(`"text":%q`, token)
						}
						if mode == "expired-during-read" {
							approved = false
						}
						result = fmt.Sprintf(`{"contents":[{"uri":%q,"mimeType":"text/plain",%s}]}`, id, body)
					default:
						t.Errorf("unreviewed RPC %s", req.Method)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":%s}`, req.ID, result)
				}))
				defer provider.Close()
				p, e := NewNativeProtectedCatalogForProtocol(provider.URL+"/mcp", provider.Certificate(), token, false, protocol)
				if e != nil {
					t.Fatal(e)
				}
				check := func() bool { mu.Lock(); defer mu.Unlock(); return approved }
				selection, e := p.PreviewPlainTextResource(t.Context(), "项目指南", check)
				if mode == "duplicate" || mode == "partial" || mode == "web-url" {
					if e == nil || selection != "" || reads != 0 {
						t.Fatalf("unsafe preview: %q %v", selection, e)
					}
					return
				}
				if e != nil || selection != uri {
					t.Fatalf("preview: %q %v", selection, e)
				}
				if mode == "revoked" {
					mu.Lock()
					approved = false
					mu.Unlock()
				}
				got, e := p.ReadReviewedPlainTextResource(t.Context(), "项目指南", selection, check)
				if mode == "success" {
					if e != nil || got != "hello from the owned provider" {
						t.Fatalf("read: %q %v", got, e)
					}
				} else if e == nil || got != "" || strings.Contains(e.Error(), token) {
					t.Fatalf("unsafe output: %q %v", got, e)
				}
				wantReads := 1
				wantLists := 2
				if mode == "revoked" {
					wantReads = 0
					wantLists = 1
				}
				if mode == "changed" || mode == "changed-mime" {
					wantReads = 0
				}
				mu.Lock()
				defer mu.Unlock()
				if lists != wantLists || closed != wantLists || reads != wantReads {
					t.Fatalf("wire lists=%d reads=%d close=%d", lists, reads, closed)
				}
			})
		}
	}
}
