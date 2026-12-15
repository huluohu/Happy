package mcpstdio

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"sync"
	"time"
)

type requestEntry struct {
	mu        sync.Mutex
	cancel    context.CancelFunc
	cancelled bool
	completed bool
}

// reclaimSentRequests waits for at most the existing bounded response write.
// The caller must not hold registryMu. completed is written under writeMu;
// cancelled and unfinished entries still hold their slots.
func reclaimSentRequests(writeMu, registryMu *sync.Mutex, entries map[string]*requestEntry) {
	writeMu.Lock()
	defer writeMu.Unlock()
	registryMu.Lock()
	defer registryMu.Unlock()
	for key, entry := range entries {
		if entry.completed {
			delete(entries, key)
		}
	}
}

// ReaderFunc must honor context cancellation. Inputs and outputs are owned for
// this run and closed on EOF, cancellation or a terminal transport failure.
func RunStdio(parent context.Context, in io.ReadCloser, out DeadlineWriter, reader ReaderFunc) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	defer in.Close()
	defer out.Close()
	if e := out.SetWriteDeadline(time.Now().Add(2 * time.Second)); e != nil {
		return errUnavailable
	}
	var registryMu, writeMu sync.Mutex
	entries := map[string]*requestEntry{}
	var workers sync.WaitGroup
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			in.Close()
			out.Close()
		case <-stop:
		}
	}()
	write := func(entry *requestEntry, msg any) {
		raw, e := json.Marshal(msg)
		if e != nil || len(raw) > 256<<10 {
			cancel()
			return
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		if entry != nil {
			entry.mu.Lock()
			defer entry.mu.Unlock()
			if entry.cancelled {
				return
			}
		}
		if ctx.Err() != nil {
			return
		}
		if e = out.SetWriteDeadline(time.Now().Add(2 * time.Second)); e != nil {
			cancel()
			return
		}
		raw = append(raw, '\n')
		for len(raw) > 0 {
			n, e := out.Write(raw)
			if e != nil || n <= 0 {
				cancel()
				return
			}
			raw = raw[n:]
		}
		if entry != nil {
			entry.completed = true
		}
	}
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 4096), maxLine+1)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) > maxLine {
			cancel()
			break
		}
		v, e := strictJSON(line)
		if e != nil {
			code := -32600
			if !json.Valid(line) {
				code = -32700
			}
			write(nil, rpcError(nil, code, "Invalid request", nil))
			continue
		}
		m, ok := v.(map[string]any)
		// An object without an ID is a notification. Even malformed
		// notifications have no response channel; never emit a reply to one.
		_, hasNotificationID := m["id"]
		if ok && !hasNotificationID && (!only(m, "jsonrpc", "id", "method", "params") || m["jsonrpc"] != "2.0") {
			continue
		}
		if !ok || !only(m, "jsonrpc", "id", "method", "params") || m["jsonrpc"] != "2.0" {
			write(nil, rpcError(nil, -32600, "Invalid request", nil))
			continue
		}
		method, ok := m["method"].(string)
		if !ok {
			if hasNotificationID {
				write(nil, rpcError(nil, -32600, "Invalid request", nil))
			}
			continue
		}
		id, hasID := m["id"]
		params, _ := m["params"].(map[string]any)
		if !hasID {
			if reason, exists := params["reason"]; exists {
				if text, ok := reason.(string); !ok || len(text) > 4096 {
					continue
				}
			}
			if method == "notifications/cancelled" && params != nil && only(params, "requestId", "reason", "_meta") {
				if key, valid := idKey(params["requestId"]); valid {
					registryMu.Lock()
					entry := entries[key]
					registryMu.Unlock()
					if entry != nil {
						entry.mu.Lock()
						entry.cancelled = true
						entry.cancel()
						entry.mu.Unlock()
					}
				}
			}
			continue
		}
		key, valid := idKey(id)
		if !valid {
			write(nil, rpcError(nil, -32600, "Invalid request", nil))
			continue
		}
		if code, msg, data := validateMeta(params); code != 0 {
			write(nil, rpcError(id, code, msg, data))
			continue
		}
		valid = true
		switch method {
		case "server/discover", "ping", "tools/list":
			valid = only(params, "_meta")
		case "tools/call":
			args, ok := params["arguments"].(map[string]any)
			valid = only(params, "_meta", "name", "arguments") && params["name"] == "happy.services.read" && ok && len(args) == 0
		default:
			write(nil, rpcError(id, -32601, "Method not found", nil))
			continue
		}
		if !valid {
			write(nil, rpcError(id, -32602, "Invalid params", nil))
			continue
		}
		registryMu.Lock()
		if previous, exists := entries[key]; exists {
			// A client may reuse the ID immediately after reading the final
			// response byte. Synchronize with that send before checking the
			// registry; goroutine cleanup may not have run yet.
			registryMu.Unlock()
			previous.mu.Lock()
			completed := previous.completed
			previous.mu.Unlock()
			registryMu.Lock()
			if completed && entries[key] == previous {
				delete(entries, key)
			}
			if _, exists := entries[key]; exists {
				registryMu.Unlock()
				write(nil, rpcError(id, -32600, "Duplicate in-flight id", nil))
				continue
			}
		}
		if len(entries) >= 4 {
			// A different ID can arrive immediately after the final byte of
			// a response but before the sender marks or deregisters it.
			registryMu.Unlock()
			reclaimSentRequests(&writeMu, &registryMu, entries)
			registryMu.Lock()
		}
		if len(entries) >= 4 {
			registryMu.Unlock()
			write(nil, rpcError(id, -32603, "Request capacity", nil))
			continue
		}
		reqctx, reqcancel := context.WithCancel(ctx)
		entry := &requestEntry{cancel: reqcancel}
		entries[key] = entry
		registryMu.Unlock()
		workers.Add(1)
		go func() {
			defer workers.Done()
			defer reqcancel()
			defer func() {
				registryMu.Lock()
				if entries[key] == entry {
					delete(entries, key)
				}
				registryMu.Unlock()
			}()
			result := map[string]any{"resultType": "complete"}
			switch method {
			case "server/discover":
				result["supportedVersions"] = []string{ProtocolVersion}
				result["capabilities"] = map[string]any{"tools": map[string]any{}}
				result["_meta"] = map[string]any{"io.modelcontextprotocol/serverInfo": map[string]any{"name": "Happy", "version": "1"}}
				result["ttlMs"] = 0
				result["cacheScope"] = "private"
			case "ping":
			case "tools/list", "tools/call":
				var got ReadResult
				err := errUnavailable
				if reader != nil {
					got, err = reader(reqctx)
				}
				if method == "tools/list" {
					tools := []any{}
					if err == nil {
						tools = append(tools, map[string]any{"name": "happy.services.read", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false}})
					}
					result["tools"] = tools
					result["ttlMs"] = 0
					result["cacheScope"] = "private"
				} else if err != nil {
					result["isError"] = true
					result["content"] = []any{map[string]any{"type": "text", "text": "MCP authorization unavailable"}}
				} else {
					raw, e := json.Marshal(got)
					if e != nil || len(raw) > 120<<10 {
						result["isError"] = true
						result["content"] = []any{map[string]any{"type": "text", "text": "MCP authorization unavailable"}}
					} else {
						result["isError"] = false
						result["structuredContent"] = got
						result["content"] = []any{map[string]any{"type": "text", "text": string(raw)}}
					}
				}
			}
			if reqctx.Err() == nil {
				write(entry, response(id, result))
			}
		}()
	}
	cancel()
	registryMu.Lock()
	for _, entry := range entries {
		entry.cancel()
	}
	registryMu.Unlock()
	out.Close()
	workers.Wait()
	if scanner.Err() != nil && parent.Err() == nil {
		return errUnavailable
	}
	return nil
}
