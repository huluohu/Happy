package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOwnedStatelessTransport(t *testing.T) {
	for _, mode := range []string{"json", "sse", "tcp-loss", "progress-loss", "input-required"} {
		t.Run(mode, func(t *testing.T) {
			h, w := newFixture(mode)
			s := httptest.NewTLSServer(h)
			defer s.Close()
			post := func(version, method, name, other string) (int, string, error) {
				meta := fmt.Sprintf(`"_meta":{"io.modelcontextprotocol/protocolVersion":%q,"io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"owned witness","version":"1"},"progressToken":1}`, version)
				data := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":%q,"params":{%s%s}}`, method, meta, other)
				r, e := http.NewRequest("POST", s.URL+"/mcp", strings.NewReader(data))
				if e != nil {
					t.Fatal(e)
				}
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("Accept", "application/json, text/event-stream")
				r.Header.Set("Authorization", "Bearer "+bearer)
				r.Header.Set("Mcp-Protocol-Version", version)
				r.Header.Set("Mcp-Method", method)
				if name != "" {
					r.Header.Set("Mcp-Name", name)
				}
				res, e := s.Client().Do(r)
				if e != nil {
					return 0, "", e
				}
				defer res.Body.Close()
				b, e := io.ReadAll(res.Body)
				if res.Header.Get("Mcp-Session-Id") != "" {
					t.Fatal("unexpected session")
				}
				return res.StatusCode, string(b), e
			}
			code, _, err := post("2025-11-25", "initialize", "", "")
			if err != nil || code != 400 {
				t.Fatalf("legacy status %d: %v", code, err)
			}
			code, body, err := post(revision, "server/discover", "", "")
			var result struct {
				Result struct{ SupportedVersions []string }
			}
			if err != nil || code != 200 || json.Unmarshal([]byte(body), &result) != nil || len(result.Result.SupportedVersions) != 1 || result.Result.SupportedVersions[0] != revision {
				t.Fatalf("discover %d %s %v", code, body, err)
			}
			code, body, err = post(revision, "tools/list", "", "")
			if err != nil || code != 200 || !strings.Contains(body, tool) || w.tools.Load() != 0 {
				t.Fatalf("list %d %s %v", code, body, err)
			}
			code, body, err = post(revision, "tools/call", tool, `,"name":"version_info","arguments":{}`)
			if w.tools.Load() != 1 || w.requests.Load() != 4 || w.rejected.Load() != 1 {
				t.Fatalf("witness %+v, response %d %s %v", w.snapshot(), code, body, err)
			}
			switch mode {
			case "tcp-loss":
				if err == nil || w.dropped.Load() != 1 {
					t.Fatalf("did not lose response: %d %s %v", code, body, err)
				}
			case "progress-loss":
				if err != nil || code != 200 || w.dropped.Load() != 1 || !strings.Contains(body, "notifications/progress") || strings.Contains(body, "Owned stateless version read") {
					t.Fatalf("incomplete SSE %d %s %v", code, body, err)
				}
			case "input-required":
				if err != nil || code != 200 || !strings.Contains(body, "input_required") {
					t.Fatalf("missing incomplete result %d %s %v", code, body, err)
				}
			default:
				if err != nil || code != 200 || !strings.Contains(body, "Owned stateless version read") {
					t.Fatalf("call %d %s %v", code, body, err)
				}
			}
		})
	}
}
