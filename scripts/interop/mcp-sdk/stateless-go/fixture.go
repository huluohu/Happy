package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	revision = "2026-07-28"
	bearer   = "owned-modern-mcp-fixture-reader"
	tool     = "version_info"
)

type observations struct {
	Requests int64 `json:"requests"`
	Tools    int64 `json:"tools"`
	Dropped  int64 `json:"dropped"`
	Rejected int64 `json:"rejected"`
}

type witness struct {
	requests, tools, dropped, rejected atomic.Int64
}

func (w *witness) snapshot() observations {
	return observations{w.requests.Load(), w.tools.Load(), w.dropped.Load(), w.rejected.Load()}
}

func newFixture(mode string) (http.Handler, *witness) {
	w := new(witness)
	s := mcp.NewServer(&mcp.Implementation{Name: "Happy owned stateless witness", Version: "1"}, &mcp.ServerOptions{
		SupportedProtocolVersions: []string{revision},
	})
	s.AddTool(&mcp.Tool{Name: tool, InputSchema: json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`), Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}},
		func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			w.tools.Add(1)
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "Owned stateless version read"}}}, nil
		})
	s.AddResource(&mcp.Resource{Name: "version_doc", URI: "fixture://version", MIMEType: "text/plain"}, func(_ context.Context, _ *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: "fixture://version", MIMEType: "text/plain", Text: "Owned stateless text"}}}, nil
	})
	sdk := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /fixture-counts", func(out http.ResponseWriter, req *http.Request) {
		out.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(out).Encode(w.snapshot())
	})
	mux.HandleFunc("/mcp", func(out http.ResponseWriter, req *http.Request) {
		w.requests.Add(1)
		reject := func(code int) {
			w.rejected.Add(1)
			http.Error(out, "fixture declined request", code)
		}
		if req.Header.Get("Authorization") != "Bearer "+bearer {
			reject(http.StatusUnauthorized)
			return
		}
		if req.Method != "POST" || req.URL.RawQuery != "" || req.Header.Get("Mcp-Session-Id") != "" || req.Header.Get("Last-Event-Id") != "" {
			reject(http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(out, req.Body, 8192))
		var payload struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
			Params struct {
				Meta struct {
					ProgressToken int `json:"progressToken"`
				} `json:"_meta"`
			} `json:"params"`
		}
		if err != nil || json.Unmarshal(body, &payload) != nil || req.Header.Get("Mcp-Protocol-Version") != revision ||
			(payload.Method != "server/discover" && payload.Method != "tools/list" && payload.Method != "tools/call" &&
				payload.Method != "resources/list" && payload.Method != "resources/read") {
			// SupportedProtocolVersions alone can still answer a legacy initialize handshake.
			reject(http.StatusBadRequest)
			return
		}
		req.Body = io.NopCloser(bytes.NewReader(body))
		if mode == "json" || payload.Method != "tools/call" {
			sdk.ServeHTTP(out, req)
			return
		}
		rec := httptest.NewRecorder()
		prior := w.tools.Load()
		sdk.ServeHTTP(rec, req)
		if rec.Code == http.StatusOK && w.tools.Load() == prior+1 {
			switch mode {
			case "tcp-loss":
				w.dropped.Add(1)
				if h, ok := out.(http.Hijacker); ok {
					if c, _, err := h.Hijack(); err == nil {
						_ = c.Close()
						return
					}
				}
				http.Error(out, "owned witness held the response", http.StatusBadGateway)
				return
			case "sse", "progress-loss":
				if payload.Params.Meta.ProgressToken == 0 {
					reject(http.StatusBadRequest)
					return
				}
				out.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprintf(out, `data: {"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":%d,"progress":1,"total":2}}`+"\n\n", payload.Params.Meta.ProgressToken)
				if f, ok := out.(http.Flusher); ok {
					f.Flush()
				}
				if mode == "progress-loss" {
					w.dropped.Add(1)
					return
				}
				fmt.Fprintf(out, "data: %s\n\n", bytes.TrimSpace(rec.Body.Bytes()))
				return
			case "input-required":
				out.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(out, `{"jsonrpc":"2.0","id":%d,"result":{"resultType":"input_required","requestState":"owned-fixture-state","inputRequests":{"owned":{"method":"roots/list"}}}}`, payload.ID)
				return
			}
		}
		for k, v := range rec.Header() {
			out.Header()[k] = v
		}
		out.WriteHeader(rec.Code)
		_, _ = out.Write(rec.Body.Bytes())
	})
	return mux, w
}

func main() {
	port := flag.Int("port", 0, "private loopback port")
	crt := flag.String("cert", "", "owned test certificate")
	key := flag.String("key", "", "owned test key")
	mode := flag.String("mode", "json", "owned reply: json, sse, tcp-loss, progress-loss, input-required")
	flag.Parse()
	if *port < 1024 || *port > 65535 || *crt == "" || *key == "" || !validMode(*mode) {
		panic("explicit loopback fixture inputs required")
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: *port})
	if err != nil {
		panic(err)
	}
	handler, _ := newFixture(*mode)
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 5 * time.Second, Protocols: new(http.Protocols)}
	server.Protocols.SetHTTP1(true)
	if err = server.ServeTLS(listener, *crt, *key); err != nil {
		panic(fmt.Sprintf("fixture stopped: %v", err))
	}
}

func validMode(mode string) bool {
	switch mode {
	case "json", "sse", "tcp-loss", "progress-loss", "input-required":
		return true
	}
	return false
}
