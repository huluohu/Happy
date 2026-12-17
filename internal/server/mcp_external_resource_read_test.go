//go:build linux

package server

import (
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestExternalMCPWebTextRequiresSecondSingleUseReview(t *testing.T) {
	const token = "test-owner-only-bearer-token"
	const sid = "test-owner-only-resource-session"
	const uri = "fixture://owned/private-guide"
	for _, version := range []string{"2025-06-18", "2025-11-25"} {
		t.Run(version, func(t *testing.T) {
			var hits, reads, mode, pageCalls atomic.Int32
			var putChanged func()
			const other = "fixture://owned/other-guide"
			const otherMarker = "unapproved-sibling-marker"
			peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if r.URL.Path != "/mcp" || r.Header.Get("Authorization") != "Bearer "+token {
					t.Error("unexpected destination")
					w.WriteHeader(400)
					return
				}
				if r.Method == http.MethodDelete {
					w.WriteHeader(204)
					return
				}
				var req struct {
					ID     int
					Method string
					Params map[string]json.RawMessage
				}
				if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&req) != nil {
					t.Error("invalid RPC")
					w.WriteHeader(400)
					return
				}
				if req.Method != "initialize" && (r.Header.Get("Mcp-Session-Id") != sid || r.Header.Get("Mcp-Protocol-Version") != version) {
					t.Error("wrong protocol or session")
				}
				var result string
				switch req.Method {
				case "initialize":
					w.Header().Set("Mcp-Session-Id", sid)
					result = fmt.Sprintf(`{"protocolVersion":%q,"capabilities":{"resources":{}},"serverInfo":{"name":"fixture","version":"1"}}`, version)
				case "notifications/initialized":
					w.WriteHeader(202)
					return
				case "resources/list":
					if mode.Load() >= 5 {
						page := pageCalls.Add(1)
						if mode.Load() >= 7 {
							itemCount, cursor := 1, "fixture-repeat-cursor"
							if mode.Load() >= 8 {
								cursor = fmt.Sprintf("fixture-cursor-%d", page)
							}
							if mode.Load() == 9 {
								itemCount = 35
							}
							previous := cursor
							if mode.Load() >= 8 {
								previous = fmt.Sprintf("fixture-cursor-%d", page-1)
							}
							if (page == 1 && len(req.Params) != 0) ||
								(page > 1 && string(req.Params["cursor"]) != fmt.Sprintf("%q", previous)) {
								t.Error("did not follow only the provider's own opaque cursor")
							}
							rows := make([]string, 0, itemCount)
							for i := 0; i < itemCount; i++ {
								rows = append(rows, fmt.Sprintf(`{"name":"Guide %d %d","uri":"fixture://guide/%d/%d"}`, page, i, page, i))
							}
							result = fmt.Sprintf(`{"resources":[%s],"nextCursor":%q}`, strings.Join(rows, ","), cursor)
							break
						}
						if string(req.Params["cursor"]) == `"fixture-cursor-to-page-two"` {
							result = `{"resources":[{"name":"Second guide","uri":"fixture://second"}]}`
						} else if len(req.Params) == 0 {
							if mode.Load() == 6 {
								putChanged()
							}
							result = `{"resources":[{"name":"First guide","uri":"fixture://first"}],"nextCursor":"fixture-cursor-to-page-two"}`
						} else {
							t.Error("not the provider cursor")
							w.WriteHeader(400)
							return
						}
						break
					}
					row := fmt.Sprintf(`{"name":"项目指南","uri":%q,"mimeType":"text/plain"}`, uri)
					if mode.Load() == 1 {
						row += fmt.Sprintf(`,{"name":"项目指南","uri":%q,"mimeType":"text/plain"}`, other)
					}
					result = `{"resources":[` + row + `]}`
				case "resources/read":
					reads.Add(1)
					if len(req.Params) != 1 || string(req.Params["uri"]) != fmt.Sprintf("%q", uri) {
						t.Error("unbound read")
					}
					row := fmt.Sprintf(`{"uri":%q,"mimeType":"text/plain","text":"<b>owned text</b>"}`, uri)
					sibling := fmt.Sprintf(`{"uri":%q,"mimeType":"text/plain","text":%q}`, other, otherMarker)
					switch mode.Load() {
					case 2:
						row += "," + sibling
					case 3:
						row = sibling
					case 4:
						conn, _, err := w.(http.Hijacker).Hijack()
						if err != nil {
							t.Error(err)
						} else {
							conn.Close()
						}
						return
					}
					result = `{"contents":[` + row + `]}`
				default:
					t.Errorf("unapproved RPC %s", req.Method)
					w.WriteHeader(400)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":%s}`, req.ID, result)
			}))
			defer peer.Close()
			dir := filepath.Join(t.TempDir(), "profile")
			if e := os.Mkdir(dir, 0700); e != nil {
				t.Fatal(e)
			}
			path := filepath.Join(dir, "provider.json")
			raw, _ := json.Marshal(map[string]any{"version": 1, "state": "connected", "endpoint": peer.URL + "/mcp", "protocol": version,
				"rootPEM": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: peer.Certificate().Raw})), "accessToken": token})
			put := func(b []byte) {
				t.Helper()
				if e := os.WriteFile(path, b, 0600); e != nil {
					t.Fatal(e)
				}
			}
			put(raw)
			putChanged = func() { put([]byte(`{"state":"disconnected","version":1}`)) }
			s, owner, anon := deviceHTTPSFixture(t, false)
			deviceReviewPasswordLogin(t, owner, "fixture-owner")
			if e := s.ConfigureExternalMCP(path, ""); e != nil {
				t.Fatal(e)
			}
			decode := func(b deviceHTTPSReply, action string) map[string]string {
				t.Helper()
				var r map[string]string
				if b.status != 200 || json.Unmarshal(b.body, &r) != nil || r["action"] != action || r["id"] == "" || strings.Contains(string(b.body), token) || strings.Contains(string(b.body), sid) {
					t.Fatalf("review %s: %d %s", action, b.status, b.body)
				}
				return r
			}
			preview := func(c *deviceHTTPSClient) deviceHTTPSReply {
				return c.call(t, mcpExternalPath+"/preview", map[string]string{"action": "resource-preview", "resource": "项目指南"})
			}
			execute := func(c *deviceHTTPSClient, id string) deviceHTTPSReply {
				return c.call(t, mcpExternalPath+"/execute", map[string]any{"planId": id, "confirm": true})
			}
			if b := preview(anon); b.status != 403 || hits.Load() != 0 {
				t.Fatal("anonymous preview", b.status)
			}
			if b := owner.call(t, mcpExternalPath+"/preview", map[string]string{"action": "resource-read", "resource": "项目指南"}); b.status != 400 || hits.Load() != 0 {
				t.Fatal("second review minted directly", b.status)
			}
			mode.Store(5)
			pages := func(c *deviceHTTPSClient) deviceHTTPSReply {
				return c.call(t, mcpExternalPath+"/preview", map[string]string{"action": "resource-pages"})
			}
			if b := pages(anon); b.status != 403 || hits.Load() != 0 {
				t.Fatal("anonymous pages", b.status)
			}
			list := decode(pages(owner), "resource-pages")
			if hits.Load() != 0 {
				t.Fatal("preview contacted provider")
			}
			if b := execute(anon, list["id"]); b.status != 403 || hits.Load() != 0 {
				t.Fatal("wrong session", b.status)
			}
			got := execute(owner, list["id"])
			var result struct {
				State   string
				Names   []string
				Limited bool
			}
			if got.status != 200 || json.Unmarshal(got.body, &result) != nil || result.State != "resource_pages_listed" ||
				strings.Join(result.Names, "|") != "First guide|Second guide" || result.Limited || pageCalls.Load() != 2 ||
				reads.Load() != 0 || strings.Contains(string(got.body), "fixture-cursor") || strings.Contains(string(got.body), "fixture://") {
				t.Fatalf("pages: %d %s calls=%d reads=%d", got.status, got.body, pageCalls.Load(), reads.Load())
			}
			if b := execute(owner, list["id"]); b.status != 409 || pageCalls.Load() != 2 {
				t.Fatal("pagination replay", b.status)
			}
			mode.Store(6)
			list = decode(pages(owner), "resource-pages")
			got = execute(owner, list["id"])
			if got.status == 200 || strings.Contains(string(got.body), "First guide") || pageCalls.Load() != 3 {
				t.Fatal("disconnected profile saw extra page or retained stale names", got.status, string(got.body), pageCalls.Load())
			}
			put(raw)
			for _, tc := range []struct {
				mode, calls int32
				names       int
			}{
				{7, 2, 2},  // same cursor repeated
				{8, 4, 4},  // maximum number of pages
				{9, 1, 32}, // total inspected entry cap
			} {
				mode.Store(tc.mode)
				pageCalls.Store(0)
				list = decode(pages(owner), "resource-pages")
				got = execute(owner, list["id"])
				if got.status != 200 || json.Unmarshal(got.body, &result) != nil || !result.Limited ||
					pageCalls.Load() != tc.calls || len(result.Names) != tc.names || reads.Load() != 0 ||
					strings.Contains(string(got.body), "fixture-cursor") || strings.Contains(string(got.body), "fixture://") {
					t.Fatalf("bounded names: mode %d status %d count %d result %s", tc.mode, got.status, pageCalls.Load(), got.body)
				}
			}
			mode.Store(0)
			hits.Store(0)
			p := decode(preview(owner), "resource-preview")
			if p["resource"] != "项目指南" || p["resourceURI"] != "" || hits.Load() != 0 {
				t.Fatal("first review was not offline")
			}
			second := func(p map[string]string) map[string]string {
				t.Helper()
				prior, priorReads := hits.Load(), reads.Load()
				r := decode(execute(owner, p["id"]), "resource-read")
				if r["resourceURI"] != uri || r["target"] != p["target"] || r["resource"] != p["resource"] || hits.Load() != prior+4 || reads.Load() != priorReads {
					t.Fatal("identification read contents or lost identity")
				}
				if b := execute(owner, p["id"]); b.status != 409 {
					t.Fatal("first plan replay", b.status)
				}
				return r
			}
			r := second(p)
			if b := owner.call(t, mcpExternalPath+"/cancel", map[string]string{"planId": r["id"]}); b.status != 200 {
				t.Fatal("cancel", b.status)
			}
			if b := execute(owner, r["id"]); b.status != 409 || reads.Load() != 0 {
				t.Fatal("cancelled plan dispatched", b.status)
			}
			r = second(decode(preview(owner), "resource-preview"))
			put(append(append([]byte{}, raw...), ' '))
			if b := execute(owner, r["id"]); b.status != 409 || reads.Load() != 0 {
				t.Fatal("changed profile dispatched", b.status)
			}
			put(raw)
			r = second(decode(preview(owner), "resource-preview"))
			if b := execute(anon, r["id"]); b.status != 403 || reads.Load() != 0 {
				t.Fatal("other session dispatched", b.status)
			}
			if b := owner.call(t, mcpExternalPath+"/execute", map[string]any{"planId": r["id"], "confirm": true, "uri": "fixture://changed"}); b.status != 400 || reads.Load() != 0 {
				t.Fatal("caller-supplied URI accepted", b.status)
			}
			b := execute(owner, r["id"])
			var v map[string]string
			if b.status != 200 || json.Unmarshal(b.body, &v) != nil || v["state"] != "resource_read" || v["resource"] != "项目指南" || v["text"] != "<b>owned text</b>" || reads.Load() != 1 {
				t.Fatal("approved text read", b.status, string(b.body), reads.Load())
			}
			if b := execute(owner, r["id"]); b.status != 409 || reads.Load() != 1 {
				t.Fatal("second plan replay", b.status)
			}
			mode.Store(1)
			dup := decode(preview(owner), "resource-preview")
			if b := execute(owner, dup["id"]); b.status != 409 || reads.Load() != 1 {
				t.Fatalf("same display name with different identifiers became selectable: %d", b.status)
			}
			for _, fixture := range []int32{2, 3, 4} {
				mode.Store(fixture)
				r := second(decode(preview(owner), "resource-preview"))
				n := reads.Load()
				b := execute(owner, r["id"])
				if b.status != 502 || reads.Load() != n+1 ||
					!strings.Contains(string(b.body), "mcp_external_resource_unconfirmed") ||
					strings.Contains(string(b.body), otherMarker) || strings.Contains(string(b.body), "owned text") {
					t.Fatalf("resource result was not withheld safely in fixture %d: %d %s", fixture, b.status, b.body)
				}
				if b := execute(owner, r["id"]); b.status != 409 || reads.Load() != n+1 {
					t.Fatalf("resource read replay reached source in fixture %d", fixture)
				}
			}
		})
	}
}
