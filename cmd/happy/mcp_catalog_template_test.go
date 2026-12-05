package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestMCPCatalogTemplateNamesForegroundCLI(t *testing.T) {
	var calls atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var req struct {
			ID     int
			Method string
		}
		if json.NewDecoder(r.Body).Decode(&req) != nil || req.Method != "resources/templates/list" {
			t.Error("CLI did not send its fixed MCP request")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"resultType":"complete","ttlMs":0,"cacheScope":"private","resourceTemplates":[{"uriTemplate":"happy-catalog:{value}","name":"Owned reference","description":"unprinted fixture","mimeType":"text/plain"}]}}`, req.ID)
	}))
	defer provider.Close()
	_, port, err := net.SplitHostPort(provider.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	for _, mode := range []string{"--view-text", "--find-text", "--tool-names"} {
		if err := runMCPCatalog(context.Background(), []string{"--resource-template-names", mode, "--no-auth-loopback-catalog", port}, &out); err == nil {
			t.Fatal("accepted mutually exclusive flag")
		}
	}
	if calls.Load() != 0 || out.Len() != 0 {
		t.Fatal("incompatible mode made a request or displayed output")
	}
	if err := runMCPCatalog(context.Background(), []string{"--resource-template-names", "--no-auth-loopback-catalog", port}, &out); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 || out.String() != "Reported resource template names only. No resource was read:\n- Owned reference\n" {
		t.Fatal("CLI output or request count did not match names-only contract")
	}
}
