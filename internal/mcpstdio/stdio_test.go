package mcpstdio

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"testing"
	"time"
)

func TestModernDiscoveryWithoutHandshake(t *testing.T) {
	input, writer := io.Pipe()
	output, client := net.Pipe()
	defer client.Close()
	defer writer.Close()
	done := make(chan error, 1)
	go func() {
		done <- RunStdio(context.Background(), input, output, func(context.Context) (ReadResult, error) {
			t.Error("discovery must not read data")
			return ReadResult{}, nil
		})
	}()
	sent := make(chan error, 1)
	go func() {
		_, e := io.WriteString(writer, "{\"jsonrpc\":\"2.0\",\"id\":\"discover\",\"method\":\"server/discover\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}}}}\n")
		sent <- e
	}()
	client.SetReadDeadline(time.Now().Add(time.Second))
	line, e := bufio.NewReader(client).ReadBytes('\n')
	if e != nil {
		t.Fatal("modern discovery unavailable", e)
	}
	var got map[string]any
	if e = json.Unmarshal(line, &got); e != nil {
		t.Fatal(e)
	}
	result, ok := got["result"].(map[string]any)
	if !ok || result["resultType"] != "complete" || result["cacheScope"] != "private" || result["ttlMs"] != float64(0) {
		t.Fatal("missing modern discovery", got)
	}
	if got["id"] != "discover" {
		t.Fatal("id changed", got)
	}
	writer.Close()
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("EOF failed to terminate")
	}
}

// runRequest keeps stdin open until a response, rather than making EOF race
// with asynchronous request completion.
func runRequest(t *testing.T, line string, reader ReaderFunc) map[string]any {
	t.Helper()
	input, w := io.Pipe()
	out, c := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- RunStdio(context.Background(), input, out, reader) }()
	t.Cleanup(func() {
		w.Close()
		c.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("worker did not stop")
		}
	})
	go func() { io.WriteString(w, line+"\n") }()
	c.SetReadDeadline(time.Now().Add(time.Second))
	raw, e := bufio.NewReader(c).ReadBytes('\n')
	if e != nil {
		t.Fatal(e)
	}
	var got map[string]any
	if e = json.Unmarshal(raw, &got); e != nil {
		t.Fatal(e)
	}
	return got
}
func TestModernEnvelopeRejectsInvalidMetadata(t *testing.T) {
	for _, tc := range []struct {
		name, line string
		code       float64
	}{
		{"missing", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`, -32602},
		{"old", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-11-25","io.modelcontextprotocol/clientCapabilities":{}}}}`, -32022},
		{"duplicate", `{"jsonrpc":"2.0","id":1,"id":2,"method":"tools/list"}`, -32600},
		{"null-id", `{"jsonrpc":"2.0","id":null,"method":"tools/list"}`, -32600},
		{"fraction-id", `{"jsonrpc":"2.0","id":1.5,"method":"tools/list"}`, -32600},
		{"batch", `[]`, -32600},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := runRequest(t, tc.line, func(context.Context) (ReadResult, error) { t.Error("invalid envelope read"); return ReadResult{}, nil })
			e, ok := g["error"].(map[string]any)
			if !ok || e["code"] != tc.code {
				t.Fatal(g)
			}
		})
	}
}
func TestReadToolReturnsOnlyInjectedProjection(t *testing.T) {
	line := `{"jsonrpc":"2.0","id":"read","method":"tools/call","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"com.example/extra":1},"name":"happy.services.read","arguments":{}}}`
	got := runRequest(t, line, func(context.Context) (ReadResult, error) {
		return ReadResult{ConfigVersion: 7, Services: []Service{{Name: "alpha", Kind: "tcp", Runtime: "stopped"}}, EvidenceAt: time.Unix(0, 0).UTC()}, nil
	})
	result, ok := got["result"].(map[string]any)
	if !ok || result["resultType"] != "complete" || result["isError"] != false {
		t.Fatal(got)
	}
	content := result["structuredContent"].(map[string]any)
	if content["configVersion"] != float64(7) || len(content["services"].([]any)) != 1 {
		t.Fatal(content)
	}
}
