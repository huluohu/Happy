//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"github.com/gorilla/websocket"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/terminalmanager"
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
)

func TestTerminalActualNativeHTTPSFixedProfile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private-state")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	policy, e := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned passkey fixture","license":"CC0 test fixture","entries":["blocked synthetic password"]}`))
	if e != nil {
		t.Fatal(e)
	}
	local, e := core.OpenLocalIdentity(filepath.Join(dir, "state.json"), policy)
	if e != nil {
		t.Fatal(e)
	}
	password := "synthetic native passkey startup fixture"
	plan, e := local.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "startup-owner", DisplayName: "Owned passkey fixture"}, password)
	if e != nil {
		local.Close()
		t.Fatal(e)
	}
	if _, e = local.Execute(plan.ID, true); e != nil {
		local.Close()
		t.Fatal(e)
	}
	local.Close()
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	bind := listener.Addr().String()
	_, port, _ := net.SplitHostPort(bind)
	listener.Close()
	origin := "https://localhost:" + port
	tlsInput, _, roots := nativeManagementTLSFixture(t, dir)
	profileFile := filepath.Join(dir, "terminal.json")
	profileJSON, _ := json.Marshal(map[string]any{"version": 1, "profiles": []any{map[string]any{"name": "upper", "executable": "/usr/bin/tr", "args": []string{"a-z", "A-Z"}, "directory": dir}}, "limits": map[string]any{"durationSeconds": 20, "inputBytes": 4096, "outputBytes": 65536}})
	if e = os.WriteFile(profileFile, profileJSON, 0600); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRcloneCLIHelperProcess$", "--", "--data="+dir, "--listen="+bind, "--terminal-profiles="+profileFile, "--management-origin="+origin, "--management-tls-input="+tlsInput)
	cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
	log, e := os.Create(filepath.Join(t.TempDir(), "startup.log"))
	if e != nil {
		t.Fatal(e)
	}
	defer log.Close()
	cmd.Stdout = log
	cmd.Stderr = log
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer func() {
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			cancel()
			<-done
		}
	}()
	jar, _ := cookiejar.New(nil)
	transport := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: "localhost"}, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", bind)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Jar: jar, Transport: transport, Timeout: 2 * time.Second}
	until := time.Now().Add(10 * time.Second)
	ready := false
	for time.Now().Before(until) {
		resp, e := client.Get(origin + "/api/auth/mode")
		if e == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode == 200 {
				ready = true
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !ready {
		raw, _ := os.ReadFile(log.Name())
		t.Fatal("native passkey startup unavailable", string(raw))
	}
	stamp, owner := "", ""
	call := func(path string, v any) []byte {
		t.Helper()
		method := "GET"
		var body io.Reader
		if v != nil {
			method = "POST"
			raw, _ := json.Marshal(v)
			body = bytes.NewReader(raw)
		}
		r, e := http.NewRequest(method, origin+path, body)
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("Origin", origin)
		if v != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		if stamp != "" {
			r.Header.Set("X-Happy-Session", stamp)
			r.Header.Set("X-Happy-Owner", owner)
		}
		resp, e := client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		for _, c := range resp.Cookies() {
			if !c.Secure {
				t.Fatal("non-secure HTTPS cookie", c.Name)
			}
		}
		raw, e := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if e != nil || resp.StatusCode != 200 {
			t.Fatal(path, resp.StatusCode, e, string(raw))
		}
		return raw
	}
	call("/api/login", map[string]string{"username": "startup-owner", "password": password})
	var me struct {
		Session  struct{ Stamp string }
		Identity struct{ Username string }
	}
	if e = json.Unmarshal(call("/api/account/me", nil), &me); e != nil || me.Identity.Username != "startup-owner" {
		t.Fatal(e)
	}
	stamp = me.Session.Stamp

	var state struct {
		OwnerStamp string `json:"ownerStamp"`
	}
	if e = json.Unmarshal(call("/api/state", nil), &state); e != nil || state.OwnerStamp == "" {
		t.Fatal("owner stamp missing", e)
	}
	owner = state.OwnerStamp
	var review core.TerminalReview
	if e = json.Unmarshal(call("/api/terminal/preview", core.TerminalDraft{Operation: "terminal.start", Profile: "upper", Rows: 24, Cols: 80}), &review); e != nil {
		t.Fatal(e)
	}
	var job core.Job
	if e = json.Unmarshal(call("/api/terminal/execute", map[string]any{"planId": review.ID, "digest": review.Digest, "key": "k-" + strings.Repeat("d", 32), "confirm": true}), &job); e != nil || job.Status != "succeeded" {
		t.Fatal(job, e)
	}
	call("/api/terminal/receipt", map[string]string{"planId": review.ID, "digest": review.Digest})
	var ticket core.TerminalTicket
	if e = json.Unmarshal(call("/api/terminal/ticket", map[string]string{"sessionId": review.SessionID}), &ticket); e != nil {
		t.Fatal(e)
	}
	req, _ := http.NewRequest("GET", origin, nil)
	cookie := (&http.Request{Header: http.Header{}})
	for _, c := range jar.Cookies(req.URL) {
		cookie.AddCookie(c)
	}
	dialer := websocket.Dialer{TLSClientConfig: transport.TLSClientConfig.Clone(), NetDialContext: transport.DialContext, Subprotocols: []string{terminalmanager.Protocol}, HandshakeTimeout: 3 * time.Second}
	ws, _, e := dialer.Dial("wss://"+req.URL.Host+"/api/terminal/connect", http.Header{"Origin": []string{origin}, "Cookie": []string{cookie.Header.Get("Cookie")}})
	if e != nil {
		t.Fatal(e)
	}
	defer ws.Close()
	if e = ws.WriteMessage(websocket.BinaryMessage, append([]byte{2}, []byte(ticket.Token)...)); e != nil {
		t.Fatal(e)
	}
	if e = ws.WriteMessage(websocket.BinaryMessage, append([]byte{0}, []byte("native-owned-terminal\n")...)); e != nil {
		t.Fatal(e)
	}
	ws.SetReadDeadline(time.Now().Add(3 * time.Second))
	var output []byte
	for !bytes.Contains(output, []byte("NATIVE-OWNED-TERMINAL")) {
		_, b, e := ws.ReadMessage()
		if e != nil {
			t.Fatal(e, string(output))
		}
		if len(b) > 0 {
			output = append(output, b[1:]...)
		}
	}
	call("/api/logout", map[string]any{})
	ws.SetReadDeadline(time.Now().Add(time.Second))
	for {
		_, _, e = ws.ReadMessage()
		if e != nil {
			break
		}
	}
	if ne, ok := e.(net.Error); ok && ne.Timeout() {
		t.Fatal("logout did not close WSS")
	}
}
