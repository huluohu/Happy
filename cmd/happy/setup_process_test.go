package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"happy.local/happy/console"
	"happy.local/happy/web"
)

const firstSetupPassword = "violet lantern river stone"

type happyProcess struct {
	child   *exec.Cmd
	output  bytes.Buffer
	done    chan error
	stopped bool
}

func (p *happyProcess) stop() {
	if !p.stopped {
		_ = p.child.Process.Kill()
		<-p.done
	}
}

// startHappyProcess runs the real command on a private data directory until it
// answers health checks, and returns a client that keeps its cookies.
func startHappyProcess(t *testing.T, ctx context.Context, dir, addr string) (*happyProcess, *http.Client) {
	t.Helper()
	child := newManagementCustodyProcess(ctx, "--data="+dir, "--listen="+addr)
	p := &happyProcess{child: child, done: make(chan error, 1)}
	child.Stdout, child.Stderr = &p.output, &p.output
	if e := child.Start(); e != nil {
		t.Fatal(e)
	}
	go func() { p.done <- child.Wait() }()
	t.Cleanup(p.stop)
	until := time.Now().Add(8 * time.Second)
	for checkManagementHealth(addr) != nil {
		if time.Now().After(until) {
			t.Fatalf("real service did not start:\n%s", p.output.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	return p, &http.Client{Jar: jar, Timeout: 2 * time.Second}
}

func TestFreshStartupSetsUpOverHTTPAndRemovesTheLegacyCredential(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := ln.Addr().String()
	ln.Close()
	dir := filepath.Join(t.TempDir(), "private-first-owner-state")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	// Releases before setup left this file behind; it must never grant access.
	legacyToken := strings.Repeat("q", 48)
	legacy := filepath.Join(dir, "access-token")
	if e := os.WriteFile(legacy, []byte(legacyToken), 0600); e != nil {
		t.Fatal(e)
	}
	origin := "http://" + addr
	call := func(client *http.Client, method, endpoint string, input []byte) (int, string) {
		t.Helper()
		req, e := http.NewRequestWithContext(ctx, method, origin+endpoint, bytes.NewReader(input))
		if e != nil {
			t.Fatal("fixture HTTP request creation failed")
		}
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/json")
		res, e := client.Do(req)
		if e != nil {
			t.Fatal("fixture HTTP request failed")
		}
		raw, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
		res.Body.Close()
		return res.StatusCode, strings.TrimSpace(string(raw))
	}
	claim, _ := json.Marshal(map[string]string{"username": "alice", "displayName": "Alice", "password": firstSetupPassword, "confirm": firstSetupPassword})
	login, _ := json.Marshal(map[string]string{"username": "alice", "password": firstSetupPassword})

	first, client := startHappyProcess(t, ctx, dir, addr)
	if _, e := os.Lstat(legacy); !os.IsNotExist(e) {
		t.Fatal("the legacy bootstrap credential survived startup")
	}
	// The real binary serves the new console at the root and the old one under /legacy.
	consolePage, _ := console.Assets.ReadFile("dist/index.html")
	oldPage, _ := web.Assets.ReadFile("dist/index.html")
	if status, body := call(client, "GET", "/", nil); status != 200 || body != strings.TrimSpace(string(consolePage)) {
		t.Fatal("the root does not serve the new console", status)
	}
	if status, body := call(client, "GET", "/overview", nil); status != 200 || body != strings.TrimSpace(string(consolePage)) {
		t.Fatal("a console route does not serve the console page", status)
	}
	if status, body := call(client, "GET", "/legacy/", nil); status != 200 || body != strings.TrimSpace(string(oldPage)) {
		t.Fatal("the old console is not served under /legacy", status)
	}
	if status, body := call(client, "GET", "/api/auth/mode", nil); status != 200 || body != `{"kind":"setup"}` {
		t.Fatal("a fresh instance is not in setup mode", status)
	}
	if status, _ := call(client, "GET", "/api/state", nil); status != 401 {
		t.Fatal("an unset instance served private state", status)
	}
	if status, _ := call(client, "POST", "/api/login", []byte(`{"token":"`+legacyToken+`"}`)); status != 400 {
		t.Fatal("token login still exists", status)
	}
	if status, body := call(client, "POST", "/api/setup", claim); status != 200 || body != `{"ok":true}` {
		t.Fatal("setup did not create the first owner", status, body)
	}
	if status, _ := call(client, "GET", "/api/state", nil); status != 200 {
		t.Fatal("the first owner is not signed in", status)
	}
	if e := first.child.Process.Signal(os.Interrupt); e != nil {
		t.Fatal("fixture server process could not be stopped")
	}
	if e := <-first.done; e != nil {
		t.Fatal("fixture process did not exit cleanly")
	}
	first.stopped = true
	for _, private := range [][]byte{[]byte(dir), []byte(firstSetupPassword), []byte(legacyToken), []byte("access-token"), []byte("bootstrap")} {
		if bytes.Contains(first.output.Bytes(), private) {
			t.Fatal("startup diagnostics disclose private material or a retired mode")
		}
	}
	if !strings.Contains(first.output.String(), origin+" — ") {
		t.Fatal("startup diagnostics are missing the address")
	}

	// The owner survives a restart, setup stays closed, and the password signs in.
	_, client = startHappyProcess(t, ctx, dir, addr)
	if status, body := call(client, "GET", "/api/auth/mode", nil); status != 200 || body != `{"kind":"local-account"}` {
		t.Fatal("the first owner did not survive a restart", status, body)
	}
	if status, _ := call(client, "POST", "/api/setup", claim); status != 404 {
		t.Fatal("setup reopened after a restart", status)
	}
	if status, _ := call(client, "POST", "/api/login", login); status != 200 {
		t.Fatal("the setup password does not sign in")
	}
	if status, _ := call(client, "GET", "/api/state", nil); status != 200 {
		t.Fatal("a signed-in owner cannot read state after a restart")
	}
}
