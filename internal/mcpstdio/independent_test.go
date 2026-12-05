package mcpstdio

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestIndependentCancelledReadCannotPublishLateResult(t *testing.T) {
	in, w := io.Pipe()
	out, c := net.Pipe()
	entered := make(chan struct{})
	cancelled := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	done := make(chan error, 1)
	go func() {
		done <- RunStdio(context.Background(), in, out, func(ctx context.Context) (ReadResult, error) {
			close(entered)
			<-ctx.Done()
			close(cancelled)
			<-release
			return ReadResult{ConfigVersion: 1, Services: []Service{{Name: "must-not-appear", Kind: "tcp", Runtime: "stopped"}}, EvidenceAt: time.Now()}, nil
		})
	}()
	t.Cleanup(func() {
		once.Do(func() { close(release) })
		w.Close()
		c.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("cleanup did not join")
		}
	})
	if _, e := io.WriteString(w, toolCall("old")); e != nil {
		t.Fatal(e)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("read never entered")
	}
	if _, e := io.WriteString(w, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"old","reason":"private-cancel-marker"}}`+"\n"); e != nil {
		t.Fatal(e)
	}
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("cancel did not reach reader")
	}
	once.Do(func() { close(release) })
	if _, e := io.WriteString(w, modern("barrier", "ping")); e != nil {
		t.Fatal(e)
	}
	c.SetReadDeadline(time.Now().Add(time.Second))
	r := bufio.NewReader(c)
	line, e := r.ReadBytes('\n')
	if e != nil {
		t.Fatal(e)
	}
	var msg map[string]any
	if e = json.Unmarshal(line, &msg); e != nil || msg["id"] != "barrier" {
		t.Fatalf("late result escaped cancellation: %q %v", line, e)
	}
	w.Close()
	tail, e := io.ReadAll(r)
	if e != nil || len(tail) != 0 {
		t.Fatalf("late output after barrier: %q %v", tail, e)
	}
}

func TestIndependentRejectedRequestsNeverReachReader(t *testing.T) {
	meta := `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`
	cases := []string{
		`{"jsonrpc":"2.0","id":1,"id":2,"method":"tools/list","params":{` + meta + `}}`,
		`{"jsonrpc":"2.0","id":1.5,"method":"tools/list","params":{` + meta + `}}`,
		`{"jsonrpc":"2.0","id":"a","method":"tools/call","params":{"name":"shell","arguments":{},` + meta + `}}`,
		`{"jsonrpc":"2.0","id":"a","method":"tools/call","params":{"name":"happy.services.read","arguments":{"token":"private-marker"},` + meta + `}}`,
		`{"jsonrpc":"2.0","id":"a","method":"tools/list","params":{"_meta":null}}`,
		`{"jsonrpc":"2.0","id":"a","method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-11-25","io.modelcontextprotocol/clientCapabilities":{}}}}`,
	}
	for i, raw := range cases {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			var calls atomic.Int32
			got := runRequest(t, raw+"\n", func(context.Context) (ReadResult, error) { calls.Add(1); return ReadResult{}, nil })
			if calls.Load() != 0 || got["error"] == nil {
				t.Fatal("invalid request reached data or succeeded", calls.Load(), got)
			}
			encoded, _ := json.Marshal(got)
			if strings.Contains(string(encoded), "private-marker") {
				t.Fatal("request secret reflected")
			}
		})
	}
}

func TestIndependentHTTPInvalidResponsesFailClosed(t *testing.T) {
	token := strings.Repeat("b", 64)
	valid := `{"configVersion":1,"services":[],"evidenceAt":"2026-11-18T00:00:00Z"}`
	cases := []struct{ name, cache, encoding, body string }{
		{"no-cache-policy", "", "", valid},
		{"encoding", "no-store", "gzip", valid},
		{"excess", "no-store", "", strings.Repeat("x", (256<<10)+1)},
		{"scope-field", "no-store", "", `{"configVersion":1,"services":[],"evidenceAt":"2026-11-18T00:00:00Z","token":"private-marker"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var seen atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "POST" || r.URL.Path != "/api/mcp/read" || r.Header.Get("Authorization") != "Bearer "+token || r.Header.Get("Cookie") != "" || r.Header.Get("Origin") != "" {
					t.Error("request boundary changed")
				}
				seen.Add(1)
				w.Header().Set("Cache-Control", tc.cache)
				if tc.encoding != "" {
					w.Header().Set("Content-Encoding", tc.encoding)
				}
				io.WriteString(w, tc.body)
			}))
			defer server.Close()
			client, e := NewClient(Credential{server.URL + "/api/mcp/read", token})
			if e != nil {
				t.Fatal(e)
			}
			defer client.Close()
			got, e := client.Read(t.Context())
			if e == nil || got.ConfigVersion != 0 || len(got.Services) != 0 || seen.Load() != 1 {
				t.Fatal("invalid response accepted", got, e, seen.Load())
			}
			if strings.Contains(fmt.Sprintf("%v %#v %s", e, client, client), token) {
				t.Fatal("credential leaked")
			}
		})
	}
}
