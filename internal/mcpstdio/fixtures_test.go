package mcpstdio

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestApprovedModernWireFixtures(t *testing.T) {
	load := func(name string) []byte {
		b, e := os.ReadFile(filepath.Join("testdata/mcp-2026-07-28", name))
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	read := func(context.Context) (ReadResult, error) {
		stamp, _ := time.Parse(time.RFC3339Nano, "2026-11-18T00:00:00Z")
		return ReadResult{ConfigVersion: 7, Services: []Service{{Name: "owned-service", Kind: "tcp", Runtime: "stopped"}}, EvidenceAt: stamp}, nil
	}
	for _, kind := range []string{"discover", "list", "call", "expired-call", "unsupported", "missing-meta"} {
		t.Run(kind, func(t *testing.T) {
			var request string
			reader := ReaderFunc(read)
			switch kind {
			case "expired-call":
				request = string(load("call.request.json"))
				reader = func(context.Context) (ReadResult, error) {
					return ReadResult{}, errors.New("secret backend response must never appear")
				}
			case "unsupported":
				request = strings.Replace(string(load("list.request.json")), `"id":2`, `"id":3`, 1)
				request = strings.Replace(request, ProtocolVersion, "1900-01-01", 1)
			case "missing-meta":
				request = `{"jsonrpc":"2.0","id":4,"method":"tools/list","params":{}}`
			default:
				request = string(load(kind + ".request.json"))
			}
			got := runRequest(t, strings.TrimSpace(request), reader)
			var expected map[string]any
			if e := json.Unmarshal(load(kind+".response.json"), &expected); e != nil {
				t.Fatal(e)
			}
			// The source fixture explicitly uses a synthetic server build version.
			if kind == "discover" {
				expected["result"].(map[string]any)["_meta"].(map[string]any)["io.modelcontextprotocol/serverInfo"].(map[string]any)["version"] = "1"
			}
			if !reflect.DeepEqual(got, expected) {
				t.Fatalf("wire mismatch\ngot=%v\nwant=%v", got, expected)
			}
		})
	}
}
