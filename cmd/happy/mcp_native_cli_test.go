package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestMCPNativeCLIRejectsConflictsBeforeAnyState(t *testing.T) {
	cases := [][]string{
		{"-mcp-stdio"},
		{"-mcp-stdio=false", "-mcp-credential-file=/private-mcp-marker"},
		{"-mcp-stdio", "-mcp-stdio", "-mcp-credential-file=/private-mcp-marker"},
		{"-mcp-credential-file=/private-mcp-marker"},
		{"-mcp-stdio", "-mcp-credential-file=/private-mcp-marker", "-mcp-credential-fd=3"},
		{"-mcp-stdio", "-mcp-credential-fd=0"},
		{"-mcp-stdio", "-mcp-credential-file=/private-mcp-marker", "-healthcheck=false"},
		{"extra", "-mcp-stdio", "-mcp-credential-file=/private-mcp-marker"},
		{"--", "-mcp-stdio", "-mcp-credential-file=/private-mcp-marker"},
	}
	for _, args := range cases {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			dir := t.TempDir()
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			all := append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, args...)
			cmd := exec.CommandContext(ctx, os.Args[0], all...)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
			out, e := cmd.CombinedOutput()
			if ctx.Err() != nil || e == nil || string(out) != "mcp_stdio_conflict" {
				t.Fatalf("expected bounded fixed conflict, got %v: %q", e, out)
			}
			entries, e := os.ReadDir(dir)
			if e != nil || len(entries) != 0 {
				t.Fatal("MCP conflict touched state", entries, e)
			}
		})
	}
}
func TestMCPNativeCLIInvalidCredentialDoesNotExposePath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "private-mcp-marker")
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRcloneCLIHelperProcess$", "--", "-mcp-stdio", "-mcp-credential-file="+path)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
	out, e := cmd.CombinedOutput()
	if ctx.Err() != nil || e == nil || string(out) != "mcp_stdio_credential_invalid" {
		t.Fatalf("expected fixed credential failure, got %v: %q", e, out)
	}
	if strings.Contains(string(out), path) {
		t.Fatal("credential path leaked")
	}
	entries, e := os.ReadDir(dir)
	if e != nil || len(entries) != 0 {
		t.Fatal("credential failure touched state", entries, e)
	}
}

func TestMCPNativeCLIPipeReadsOwnedEndpoint(t *testing.T) {
	for _, mode := range []string{"file", "fd"} {
		t.Run(mode, func(t *testing.T) { mcpCLIPipeCase(t, mode) })
	}
}
func mcpCLIPipeCase(t *testing.T, mode string) {
	t.Helper()
	var seen atomic.Int32
	token := strings.Repeat("a", 64)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/api/mcp/read" || r.Header.Get("Authorization") != "Bearer "+token || r.Header.Get("Cookie") != "" || r.Header.Get("Origin") != "" {
			t.Error("wrong private request boundary")
			w.WriteHeader(401)
			return
		}
		body, e := io.ReadAll(io.LimitReader(r.Body, 100))
		if e != nil || string(body) != "{}" {
			t.Error("unexpected request", string(body), e)
			w.WriteHeader(400)
			return
		}
		seen.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		io.WriteString(w, `{"configVersion":1,"services":[{"name":"alpha","kind":"tcp","enabled":false,"runtime":"stopped"}],"evidenceAt":"2026-11-18T00:00:00Z"}`)
	}))
	defer server.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, "credential.json")
	credential, _ := json.Marshal(map[string]any{"version": 1, "endpoint": server.URL + "/api/mcp/read", "token": token})
	if e := os.WriteFile(path, credential, 0600); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	args := []string{"-test.run=^TestRcloneCLIHelperProcess$", "--", "-mcp-stdio"}
	var inherited *os.File
	if mode == "fd" {
		args = append(args, "-mcp-credential-fd=3")
		r, w, e := os.Pipe()
		if e != nil {
			t.Fatal(e)
		}
		inherited = r
		defer r.Close()
		if _, e = w.Write(credential); e != nil {
			t.Fatal(e)
		}
		w.Close()
	} else {
		args = append(args, "-mcp-credential-file="+path)
	}
	cmd := exec.CommandContext(ctx, os.Args[0], args...)
	if inherited != nil {
		cmd.ExtraFiles = []*os.File{inherited}
	}
	cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
	cmd.Dir = dir
	in, e := cmd.StdinPipe()
	if e != nil {
		t.Fatal(e)
	}
	out, e := cmd.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	_, writeErr := io.WriteString(in, `{"jsonrpc":"2.0","id":"read","method":"tools/call","params":{"name":"happy.services.read","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`+"\n")
	line, readErr := bufio.NewReader(io.LimitReader(out, 65537)).ReadBytes('\n')
	in.Close()
	waitErr := cmd.Wait()
	if writeErr != nil || readErr != nil || waitErr != nil || ctx.Err() != nil {
		t.Fatalf("real stdio unavailable: write=%v read=%v wait=%v stderr=%q", writeErr, readErr, waitErr, stderr.String())
	}
	if stderr.Len() != 0 || seen.Load() != 1 {
		t.Fatalf("unexpected request/log count: %d %q", seen.Load(), stderr.String())
	}
	var reply struct {
		ID     string `json:"id"`
		Result struct {
			IsError           bool `json:"isError"`
			StructuredContent struct {
				ConfigVersion uint64 `json:"configVersion"`
				Services      []struct {
					Name string `json:"name"`
				} `json:"services"`
			} `json:"structuredContent"`
		} `json:"result"`
	}
	if e = json.Unmarshal(line, &reply); e != nil || reply.ID != "read" || reply.Result.IsError || reply.Result.StructuredContent.ConfigVersion != 1 || len(reply.Result.StructuredContent.Services) != 1 || reply.Result.StructuredContent.Services[0].Name != "alpha" {
		t.Fatal("wrong actual tool reply", string(line), e)
	}
	if bytes.Contains(line, []byte(token)) || bytes.Contains(line, []byte(path)) {
		t.Fatal("secret credential leaked")
	}
	entries, e := os.ReadDir(dir)
	if e != nil || len(entries) != 1 || entries[0].Name() != "credential.json" {
		t.Fatal("stdio started management state", entries, e)
	}
}
