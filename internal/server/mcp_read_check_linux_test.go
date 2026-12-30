//go:build linux

package server

import (
	"context"
	"encoding/json"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/mcpstdio"
	"net"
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

func TestMCPReadCheckNativeStdioHelper(t *testing.T) {
	if os.Getenv("HAPPY_TEST_MCP_READ_CHECK") != "1" {
		return
	}
	if len(os.Args) < 3 {
		os.Exit(2)
	}
	args := os.Args[len(os.Args)-2:]
	if args[0] != "--mcp-stdio" || !strings.HasPrefix(args[1], "--mcp-credential-file=") {
		os.Exit(2)
	}
	credential, err := mcpstdio.LoadCredentialFile(strings.TrimPrefix(args[1], "--mcp-credential-file="))
	if err != nil {
		os.Exit(3)
	}
	client, err := mcpstdio.NewClient(credential)
	if err != nil {
		os.Exit(4)
	}
	in, out, err := mcpstdio.PrepareStdio(os.Stdin.Fd(), os.Stdout.Fd())
	if err != nil {
		os.Exit(5)
	}
	err = mcpstdio.RunStdio(context.Background(), in, out, client.Read)
	in.Close()
	out.Close()
	client.Close()
	if err != nil {
		os.Exit(6)
	}
	os.Exit(0)
}

func TestMCPReadCheckExactRosterAndRevocation(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("native verifier requires python3")
	}
	helper, err := os.ReadFile("../../scripts/happy-mcp-read-check.py")
	if err != nil {
		t.Fatal("read native verifier", err)
	}
	dir := t.TempDir()
	runner := filepath.Join(dir, "happy-mcp-read-check.py")
	if err := os.WriteFile(runner, helper, 0600); err != nil {
		t.Fatal(err)
	}
	// Exercise the production stdio codec and client in an owned child.
	launcher := "#!/bin/sh\nexec \"$HAPPY_TEST_MCP_EXECUTABLE\" -test.run=^TestMCPReadCheckNativeStdioHelper$ -- \"$1\" \"$2=$3\"\n"
	if err := os.WriteFile(filepath.Join(dir, "happy"), []byte(launcher), 0700); err != nil {
		t.Fatal(err)
	}
	s := enrolledFixture(t)
	owner := namedProfileLogin(t, s, "fixture-owner")
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.host = listener.Addr().String()
	s.origin = "http://" + s.host
	s.ConfigureMCPNativeLocal(true)
	var readCalls atomic.Int32
	loopback := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/mcp/read" {
			readCalls.Add(1)
		}
		s.ServeHTTP(w, r)
	})}
	go func() { _ = loopback.Serve(listener) }()
	t.Cleanup(func() { _ = loopback.Close() })
	requestControl := func(method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(method, s.origin+path, strings.NewReader(string(raw)))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", s.origin)
		r.AddCookie(owner)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	control := func(method, path string, body, target any) {
		t.Helper()
		w := requestControl(method, path, body)
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), target) != nil {
			t.Fatalf("%s: unexpected reply status %d", path, w.Code)
		}
	}
	for i, name := range []string{"alpha", "beta"} {
		var p core.Plan
		control("POST", "/api/preview", core.Spec{
			Name: name, Listen: []string{"127.0.0.1:19880", "127.0.0.1:19882"}[i],
			Target: "127.0.0.1:19881", Enabled: false,
		}, &p)
		var job core.Job
		control("POST", "/api/execute", map[string]any{"planId": p.ID, "key": "mcp-roster-" + name, "confirm": true}, &job)
	}
	var inventory core.MCPGrantList
	control("GET", "/api/mcp/grants", nil, &inventory)
	var review core.MCPGrantPlan
	control("POST", "/api/mcp/grants/preview", core.MCPGrantRequest{
		Version: inventory.ConfigVersion, Names: []string{"alpha", "beta"}, TTLSeconds: 600,
	}, &review)
	var issued struct {
		Receipt    core.MCPGrantReceipt `json:"receipt"`
		Credential json.RawMessage      `json:"credential"`
	}
	control("POST", "/api/mcp/grants/execute", map[string]any{"planId": review.ID, "key": "mcp-roster-issue", "confirm": true}, &issued)
	path := filepath.Join(dir, "owned.credential")
	if len(issued.Credential) == 0 || string(issued.Credential) == "null" {
		t.Fatal("native grant did not supply a credential")
	}
	if err := os.WriteFile(path, issued.Credential, 0600); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	check := func(path string, want bool, requests int32, names ...string) {
		t.Helper()
		args := []string{runner, "--credential", path}
		for _, name := range names {
			args = append(args, "--expect-service", name)
		}
		for attempt := 0; ; attempt++ {
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			cmd := exec.CommandContext(ctx, python, args...)
			cmd.Env = append(os.Environ(), "HAPPY_TEST_MCP_READ_CHECK=1", "HAPPY_TEST_MCP_EXECUTABLE="+executable)
			before := readCalls.Load()
			output, err := cmd.CombinedOutput()
			cancel()
			if want {
				if err != nil || string(output) != "mcp_read_check_ok\n" {
					t.Fatal("exact native roster not verified", err)
				}
			} else {
				exit, ok := err.(*exec.ExitError)
				if !ok || exit.ExitCode() != 1 || string(output) != "mcp_read_check_unconfirmed\n" {
					t.Fatal("unexpected native roster result", err)
				}
			}
			got := readCalls.Load() - before
			// The property is bounded: never more access checks than the
			// operations. A refused roster may also see fewer, because the
			// helper's loopback client gives up after two seconds and a
			// race-instrumented server under CI load can exceed that; such a
			// shortfall gets one retry before it counts as a skipped check.
			if got == requests {
				return
			}
			if got > requests || want || attempt > 0 {
				t.Fatalf("unexpected bounded loopback request count: got %d want %d (attempt %d)", got, requests, attempt+1)
			}
		}
	}
	// The native tools/list checks access once before a single tools/call.
	check(path, true, 2, "beta", "alpha")
	check(path, false, 2, "alpha")
	check(path, false, 2, "alpha", "gamma")
	check(path, false, 2, "alpha", "beta", "gamma")
	var revoked core.MCPGrantReceipt
	control("POST", "/api/mcp/grants/revoke", map[string]any{"grantId": issued.Receipt.GrantID, "key": "mcp-roster-revoke", "confirm": true}, &revoked)
	if revoked.GrantID != issued.Receipt.GrantID || revoked.Status != "succeeded" {
		t.Fatal("native revoke did not confirm the original grant")
	}
	// A revoked token never gets a tool: only the first access check runs.
	check(path, false, 1, "alpha", "beta")
	for _, malformed := range []string{"", "not-a-grant", strings.Repeat("A", 48), strings.Repeat("a", 49)} {
		w := requestControl("POST", "/api/mcp/grants/preview", map[string]any{
			"version": inventory.ConfigVersion, "names": []string{"alpha", "beta"},
			"ttlSeconds": 600, "sourceGrantId": malformed,
		})
		if w.Code != http.StatusBadRequest {
			t.Fatal("noncanonical source ID was not rejected at the HTTP boundary", w.Code)
		}
	}
	w := requestControl("POST", "/api/mcp/grants/preview", core.MCPGrantRequest{
		Version: inventory.ConfigVersion, Names: []string{"alpha"}, TTLSeconds: 600,
		SourceGrantID: issued.Receipt.GrantID,
	})
	if w.Code != http.StatusConflict {
		t.Fatal("changed source scope was not refused", w.Code)
	}
	var next core.MCPGrantPlan
	control("POST", "/api/mcp/grants/preview", core.MCPGrantRequest{
		Version: inventory.ConfigVersion, Names: []string{"alpha", "beta"}, TTLSeconds: 600,
		SourceGrantID: issued.Receipt.GrantID,
	}, &next)
	if next.ID == review.ID || next.SourceGrantID != issued.Receipt.GrantID || next.Audience != review.Audience {
		t.Fatal("replacement review did not bind the exact original scope")
	}
	// Merely reviewing does not re-enable the original connector.
	check(path, false, 1, "alpha", "beta")
	var newGrant struct {
		Receipt    core.MCPGrantReceipt `json:"receipt"`
		Credential json.RawMessage      `json:"credential"`
	}
	control("POST", "/api/mcp/grants/execute", map[string]any{
		"planId": next.ID, "key": "mcp-roster-regrant", "confirm": true,
	}, &newGrant)
	if newGrant.Receipt.GrantID == issued.Receipt.GrantID || len(newGrant.Credential) == 0 ||
		string(newGrant.Credential) == "null" || string(newGrant.Credential) == string(issued.Credential) {
		t.Fatal("replacement must be a separate grant and new one-time credential")
	}
	newPath := filepath.Join(dir, "new.credential")
	if err := os.WriteFile(newPath, newGrant.Credential, 0600); err != nil {
		t.Fatal(err)
	}
	check(newPath, true, 2, "alpha", "beta")
	check(newPath, false, 2, "alpha", "beta", "gamma")
	check(path, false, 1, "alpha", "beta")
	control("POST", "/api/mcp/grants/execute", map[string]any{
		"planId": review.ID, "key": "mcp-roster-issue", "confirm": true,
	}, &newGrant)
	if string(newGrant.Credential) != "null" || newGrant.Receipt.GrantID != issued.Receipt.GrantID {
		t.Fatal("recovering the old receipt reissued a credential or replaced its history")
	}
}
