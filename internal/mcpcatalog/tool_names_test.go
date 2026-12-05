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

func TestOwnedToolCatalogRequestsOneListAndProjectsOnlyNames(t *testing.T) {
	var calls atomic.Int32
	port := owned(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var req struct {
			Version string `json:"jsonrpc"`
			ID      int
			Method  string
			Params  map[string]json.RawMessage
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error("MCP metadata request is not JSON")
			return
		}
		var meta map[string]json.RawMessage
		if r.Method != "POST" || r.URL.Path != "/mcp" || r.URL.RawQuery != "" ||
			r.Header.Get("MCP-Protocol-Version") != "2026-07-28" ||
			r.Header.Get("Mcp-Method") != "tools/list" || r.Header.Get("Mcp-Name") != "" ||
			r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" ||
			req.Version != "2.0" || req.Method != "tools/list" || len(req.Params) != 1 ||
			json.Unmarshal(req.Params["_meta"], &meta) != nil || len(meta) != 3 {
			t.Error("list did not use exact one-shot modern local metadata path")
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0", "id": req.ID, "result": json.RawMessage(`{"resultType":"complete","nextCursor":"ignored-cursor","tools":[{"name":"read_notes","description":"ignored provider text","inputSchema":{"type":"object"}},{"name":"with_header","inputSchema":{"type":"object","properties":{"sample":{"type":"string","x-mcp-header":"sample"}}}},{"name":"invalid name","inputSchema":{"type":"object"}},{"name":"label_v2.1","inputSchema":{"type":"object"}},{"name":"read_notes","inputSchema":{"type":"object"}}]}`),
		})
	})
	names, limited, err := ReadToolNames(context.Background(), port)
	if err != nil || !limited || !reflect.DeepEqual(names, []string{"read_notes", "label_v2.1"}) || calls.Load() != 1 {
		t.Fatalf("unexpected one-page names projection: count=%d limited=%v err=%v calls=%d", len(names), limited, err, calls.Load())
	}
}

func TestOwnedToolCatalogAcceptsEmptyFinishedList(t *testing.T) {
	port := owned(t, func(w http.ResponseWriter, r *http.Request) {
		var req struct{ ID int }
		if json.NewDecoder(r.Body).Decode(&req) != nil {
			t.Error("request was not JSON")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0", "id": req.ID, "result": json.RawMessage(`{"resultType":"complete","tools":[]}`),
		})
	})
	names, limited, err := ReadToolNames(context.Background(), port)
	if err != nil || limited || len(names) != 0 {
		t.Fatal("empty matched metadata page should be explicit and valid")
	}
}

func TestOwnedToolCatalogCapsFirstPageAndSupportsItsScopedSSEReply(t *testing.T) {
	port := owned(t, func(w http.ResponseWriter, r *http.Request) {
		var req struct{ ID int }
		if json.NewDecoder(r.Body).Decode(&req) != nil {
			t.Error("request was not JSON")
			return
		}
		tools := make([]map[string]any, 33)
		for i := range tools {
			tools[i] = map[string]any{"name": fmt.Sprintf("read_note_%d", i), "inputSchema": map[string]string{"type": "object"}}
		}
		data, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"resultType": "complete", "tools": tools},
		})
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", data)
	})
	names, limited, err := ReadToolNames(context.Background(), port)
	if err != nil || !limited || len(names) != 32 || names[0] != "read_note_0" || names[31] != "read_note_31" {
		t.Fatal("expected exactly 32 bounded names from the one reply")
	}
}
