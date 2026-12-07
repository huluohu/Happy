package mcpcatalog

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestStatelessProtectedToolNoFollowup(t *testing.T) {
	const token = "owned-stateless-tool-fixture"
	for _, c := range []struct {
		mode     string
		expected []string
		err      error
	}{
		{"success", []string{"server/discover", "tools/list", "tools/call"}, nil},
		{"input", []string{"server/discover", "tools/list", "tools/call"}, errLocalToolResult},
		{"wrong-id", []string{"server/discover", "tools/list", "tools/call"}, errLocalToolResult},
		{"duplicate-result", []string{"server/discover", "tools/list", "tools/call"}, errLocalToolResult},
		{"unexpected-session", []string{"server/discover"}, errReply},
		{"legacy-only", []string{"server/discover"}, errVersion},
	} {
		t.Run(c.mode, func(t *testing.T) {
			got := make(chan string, 8)
			h := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var v struct {
					ID     int
					Method string
					Params map[string]json.RawMessage
				}
				if r.Method != "POST" || r.URL.Path != "/mcp" || r.Header.Get("Authorization") != "Bearer "+token || json.NewDecoder(r.Body).Decode(&v) != nil {
					t.Error("not the fixed authenticated POST")
					w.WriteHeader(400)
					return
				}
				got <- v.Method
				meta, err := exactTemplateObject(v.Params["_meta"], map[string]byte{"io.modelcontextprotocol/protocolVersion": '"', "io.modelcontextprotocol/clientCapabilities": '{', "io.modelcontextprotocol/clientInfo": '{', "progressToken": 'n'})
				if err != nil || string(meta["io.modelcontextprotocol/protocolVersion"]) != `"2026-07-28"` || string(meta["io.modelcontextprotocol/clientCapabilities"]) != "{}" ||
					r.Header.Get("MCP-Protocol-Version") != StatelessProtectedProtocol || r.Header.Get("Mcp-Method") != v.Method || r.Header.Get("Mcp-Session-Id") != "" || r.Header.Get("Last-Event-Id") != "" {
					t.Error("not the configured stateless request")
				}
				w.Header().Set("Content-Type", "application/json")
				switch v.Method {
				case "server/discover":
					version := StatelessProtectedProtocol
					if c.mode == "legacy-only" {
						version = "2025-11-25"
					}
					if c.mode == "unexpected-session" {
						w.Header().Set("Mcp-Session-Id", "unrequested-session")
					}
					fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"resultType":"complete","supportedVersions":[%q],"capabilities":{"tools":{}}}}`, v.ID, version)
				case "tools/list":
					fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"resultType":"complete","ttlMs":0,"cacheScope":"private","tools":[{"name":"version_info","inputSchema":{"type":"object","additionalProperties":false},"annotations":{"readOnlyHint":true}}]}}`, v.ID)
				case "tools/call":
					if r.Header.Get("Mcp-Name") != "version_info" || string(v.Params["arguments"]) != "{}" || string(meta["progressToken"]) != fmt.Sprint(v.ID) || v.Params["inputResponses"] != nil || v.Params["requestState"] != nil {
						t.Error("call was not the single configured empty-argument dispatch")
					}
					id, result := v.ID, `"resultType":"complete","content":[{"type":"text","text":"verified"}]`
					switch c.mode {
					case "wrong-id":
						id = 77
					case "input":
						result = `"resultType":"input_required","requestState":"opaque","inputRequests":{"owned":{"method":"roots/list"}}`
					case "duplicate-result":
						result += `,"resultType":"complete"`
					}
					fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{%s}}`, id, result)
				default:
					t.Error("unexpected provider method", v.Method)
					w.WriteHeader(400)
				}
			}))
			defer h.Close()
			catalog, err := NewNativeProtectedCatalogForProtocol(h.URL+"/mcp", h.Certificate(), token, false, StatelessProtectedProtocol)
			if err != nil {
				t.Fatal(err)
			}
			out, err := catalog.CallReviewed(t.Context(), "version_info")
			if c.err != nil && (out != "" || !errors.Is(err, c.err)) || c.err == nil && (out != "verified" || err != nil) {
				t.Fatalf("got result=%q err=%v, expected %v", out, err, c.err)
			}
			n := len(got)
			steps := make([]string, n)
			for i := range n {
				steps[i] = <-got
			}
			if !slices.Equal(steps, c.expected) {
				t.Fatalf("unexpected dispatch: %v", steps)
			}
		})
	}
}

func TestStatelessProtectedResourceReadRechecksIdentity(t *testing.T) {
	const token = "owned-stateless-resource-fixture"
	const uri = "fixture://version"
	paths := make(chan string, 12)
	h := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var v struct {
			ID     int
			Method string
			Params map[string]json.RawMessage
		}
		if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer "+token ||
			r.Header.Get("MCP-Protocol-Version") != StatelessProtectedProtocol || json.NewDecoder(r.Body).Decode(&v) != nil || r.Header.Get("Mcp-Method") != v.Method {
			t.Error("unexpected modern resource wire shape")
			w.WriteHeader(400)
			return
		}
		paths <- v.Method
		w.Header().Set("Content-Type", "application/json")
		result := ""
		switch v.Method {
		case "server/discover":
			result = `"supportedVersions":["2026-07-28"],"capabilities":{"resources":{}}`
		case "resources/list":
			result = `"resources":[{"name":"version_doc","uri":"fixture://version","mimeType":"text/plain"}]`
		case "resources/read":
			if r.Header.Get("Mcp-Name") != uri || string(v.Params["uri"]) != fmt.Sprintf("%q", uri) {
				t.Error("resource identifier was not mirrored")
			}
			result = `"contents":[{"uri":"fixture://version","mimeType":"text/plain","text":"owned plain text"}]`
		default:
			t.Error("unexpected modern resource method", v.Method)
		}
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"resultType":"complete",%s}}`, v.ID, result)
	}))
	defer h.Close()
	catalog, err := NewNativeProtectedCatalogForProtocol(h.URL+"/mcp", h.Certificate(), token, false, StatelessProtectedProtocol)
	if err != nil {
		t.Fatal(err)
	}
	approved := func() bool { return true }
	reviewed, err := catalog.PreviewPlainTextResource(t.Context(), "version_doc", approved)
	if reviewed != uri || err != nil {
		t.Fatal(reviewed, err)
	}
	body, err := catalog.ReadReviewedPlainTextResource(t.Context(), "version_doc", reviewed, approved)
	if body != "owned plain text" || err != nil {
		t.Fatal(body, err)
	}
	if out, err := catalog.ReadReviewedPlainTextResource(t.Context(), "version_doc", "fixture://other", approved); out != "" || !errors.Is(err, ErrProtectedResourceChanged) {
		t.Fatalf("changed resource was not rejected: %q %v", out, err)
	}
	want := []string{"server/discover", "resources/list", "server/discover", "resources/list", "resources/read", "server/discover", "resources/list"}
	if len(paths) != len(want) {
		t.Fatalf("request count=%d want %d", len(paths), len(want))
	}
	for _, method := range want {
		if got := <-paths; got != method {
			t.Fatalf("got %q want %q", got, method)
		}
	}
}
