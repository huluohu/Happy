package mcpcatalog

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func owned(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(h)
	_ = s.Listener.Close()
	s.Listener = listener
	s.Start()
	t.Cleanup(s.Close)
	return strings.TrimPrefix(s.URL, "http://127.0.0.1:")
}

func TestOwnedModernJSONCatalogListsOnlyMetadata(t *testing.T) {
	var mu sync.Mutex
	var methods []string
	port := owned(t, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			JSONRPC string
			ID      int
			Method  string
			Params  struct {
				Meta map[string]json.RawMessage `json:"_meta"`
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		if r.Method != "POST" || r.URL.Path != "/mcp" || r.URL.RawQuery != "" || r.Header.Get("Mcp-Method") != req.Method || r.Header.Get("MCP-Protocol-Version") != "2026-07-28" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || req.JSONRPC != "2.0" || len(req.Params.Meta) != 3 {
			t.Error("wrong catalog metadata request")
		}
		mu.Lock()
		methods = append(methods, req.Method)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "server/discover":
			w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"resources":{},"tools":{}},"instructions":"never print me"}}`))
		case "resources/list":
			w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"resultType":"complete","nextCursor":"unfollowed","resources":[{"uri":"file:///never-print-me","name":"Public samples","mimeType":"text/plain","description":"never print me"},{"uri":"file:///safe","name":"bad\u001b[0m"}]}}`))
		default:
			t.Error("unexpected catalog call")
		}
	})
	items, truncated, err := Read(context.Background(), port)
	if err != nil || !truncated || !reflect.DeepEqual(items, []Entry{{Name: "Public samples", MIME: "text/plain"}}) {
		t.Fatal(items, truncated, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !reflect.DeepEqual(methods, []string{"server/discover", "resources/list"}) {
		t.Fatal(methods)
	}
}

func TestOwnedCatalogRejectsWrongVersionAndInvalidReplies(t *testing.T) {
	for _, tc := range []struct{ name, content, body string }{
		{"vintage", "application/json", `{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2025-11-25"],"capabilities":{"resources":{}}}}`},
		{"malformed_sse", "text/event-stream", "data: {}\n\n"},
		{"wrong_id", "application/json", `{"jsonrpc":"2.0","id":2,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"resources":{}}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			count := 0
			port := owned(t, func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				count++
				mu.Unlock()
				w.Header().Set("Content-Type", tc.content)
				w.Write([]byte(tc.body))
			})
			if _, _, err := Read(context.Background(), port); err == nil {
				t.Fatal("unexpected acceptance")
			}
			mu.Lock()
			defer mu.Unlock()
			if count != 1 {
				t.Fatal("unexpected retry or fallback", count)
			}
		})
	}
}

func TestCatalogRequiresCanonicalNumericLocalPort(t *testing.T) {
	for _, v := range []string{"", "0", "1023", "65536", "01024", "127.0.0.1:12345", "http://127.0.0.1:12345", "12345/mcp", " 12345"} {
		if _, _, err := Read(context.Background(), v); err != ErrEndpoint {
			t.Fatal("invalid argument admitted")
		}
	}
}

func TestCatalogOmitsResourceRequestWithoutAdvertisedCapability(t *testing.T) {
	var mu sync.Mutex
	count := 0
	port := owned(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		count++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{}}}}`))
	})
	if _, _, err := Read(context.Background(), port); err != errResources {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if count != 1 {
		t.Fatal("resource request followed absent capability")
	}
}

func TestOwnedCatalogRequestScopedEventStream(t *testing.T) {
	var mu sync.Mutex
	var methods []string
	port := owned(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.Header.Get("Accept") != "application/json, text/event-stream" || r.Header.Get("Last-Event-ID") != "" {
			t.Error("unexpected stream request")
		}
		method := r.Header.Get("Mcp-Method")
		mu.Lock()
		methods = append(methods, method)
		mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		switch method {
		case "server/discover":
			w.Write([]byte("\xef\xbb\xbf: ignored\r\nid: no-resume\r\nretry: 50\r\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\r\n\r\ndata: {\"jsonrpc\":\"2.0\", \"id\":1,\r\ndata: \"result\":{\"resultType\":\"complete\",\"supportedVersions\":[\"2026-07-28\"],\"capabilities\":{\"resources\":{}}}}\r\n\r\n"))
		case "resources/list":
			w.Write([]byte("event: message\rdata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"resultType\":\"complete\",\"resources\":[{\"name\":\"Synthetic file\",\"mimeType\":\"text/plain\",\"uri\":\"file:///fixture\"}]}}\r\r"))
		default:
			t.Error("unexpected method")
		}
	})
	items, limited, err := Read(context.Background(), port)
	if err != nil || limited || !reflect.DeepEqual(items, []Entry{{Name: "Synthetic file", MIME: "text/plain"}}) {
		t.Fatal(items, limited, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !reflect.DeepEqual(methods, []string{"server/discover", "resources/list"}) {
		t.Fatal(methods)
	}
}

func TestEventResponseHasBoundedCompleteFrame(t *testing.T) {
	reply := "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n"
	for _, input := range []string{
		strings.TrimSuffix(reply, "\n"), // no dispatch boundary
		":" + strings.Repeat("p", 8<<10) + "\n" + reply,
		strings.Repeat(": catalog progress\n", 257) + reply,
		strings.Repeat(":"+strings.Repeat("p", 2047)+"\n", 17) + reply,
	} {
		if _, err := readEventReply(strings.NewReader(input)); err != errReply {
			t.Fatal("incomplete or over-budget event response accepted")
		}
	}
}
