package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

func TestStockNativeMCPOwnerOffAfterHTTPSAndReopen(t *testing.T) {
	t.Run("ordinary owner HTTPS then cold native", func(t *testing.T) { exerciseStockNativeMCPOwnerOff(t, true) })
	t.Run("live native bearer and reviewed request both retire", func(t *testing.T) { exerciseStockNativeMCPOwnerOff(t, false) })
}

func exerciseStockNativeMCPOwnerOff(t *testing.T, throughTLS bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	var sessionStamp string
	defer cancel()
	dir := filepath.Join(t.TempDir(), "private-state")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	policy, e := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned MCP fixture","license":"CC0 test fixture","entries":["synthetic blocked password"]}`))
	if e != nil {
		t.Fatal(e)
	}
	const password = "synthetic native MCP shutdown fixture"
	local, e := core.OpenLocalIdentity(filepath.Join(dir, "state.json"), policy)
	if e != nil {
		t.Fatal(e)
	}
	plan, e := local.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "startup-owner", DisplayName: "Owned MCP fixture"}, password)
	if e != nil {
		local.Close()
		t.Fatal(e)
	}
	_, e = local.Execute(plan.ID, true)
	local.Close()
	if e != nil {
		t.Fatal(e)
	}
	reserve := func() net.Listener {
		t.Helper()
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		return listener
	}
	// Keep both reservations while the upstream takes its socket. Otherwise
	// the kernel can recycle the just-closed forwarding port for the upstream.
	managementListener, forwardListener := reserve(), reserve()
	bind, forward := managementListener.Addr().String(), forwardListener.Addr().String()
	tlsInput, _, roots := nativeManagementTLSFixture(t, dir, true)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "owned-alpha")
	}))
	defer upstream.Close()
	upstreamAddr := upstream.Listener.Addr().String()
	start := func(scheme string) (*http.Client, string, func()) {
		t.Helper()
		origin := scheme + "://" + bind
		args := []string{"-test.run=^TestRcloneCLIHelperProcess$", "--", "--data=" + dir, "--listen=" + bind}
		if scheme == "https" {
			args = append(args, "--management-origin="+origin, "--management-tls-input="+tlsInput)
		}
		cmd := exec.CommandContext(ctx, os.Args[0], args...)
		cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
		done := make(chan error, 1)
		if e := cmd.Start(); e != nil {
			t.Fatal(e)
		}
		go func() { done <- cmd.Wait() }()
		stopped := false
		close := func() {
			t.Helper()
			if !stopped {
				stopped = true
				_ = cmd.Process.Signal(os.Interrupt)
				select {
				case <-done:
				case <-time.After(3 * time.Second):
					_ = cmd.Process.Kill()
					<-done
				}
			}
		}
		t.Cleanup(close)
		jar, _ := cookiejar.New(nil)
		client := &http.Client{Jar: jar, Timeout: time.Second, Transport: &http.Transport{
			DisableKeepAlives: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		}}
		for tries := 0; tries < 80; tries++ {
			r, e := client.Get(origin + "/api/auth/mode")
			if e == nil {
				_ = r.Body.Close()
				if r.StatusCode == http.StatusOK {
					return client, origin, close
				}
			}
			time.Sleep(30 * time.Millisecond)
		}
		t.Fatal("stock management did not start", scheme)
		return nil, "", close
	}
	do := func(c *http.Client, origin, method, path string, body any, stamp, bearer string, want int, out any) {
		t.Helper()
		raw, e := json.Marshal(body)
		if e != nil {
			t.Fatal(e)
		}
		req, e := http.NewRequestWithContext(ctx, method, origin+path, bytes.NewReader(raw))
		if e != nil {
			t.Fatal(e)
		}
		if method == "POST" {
			req.Header.Set("Content-Type", "application/json")
			if bearer == "" {
				req.Header.Set("Origin", origin)
			}
		}
		if stamp != "" {
			req.Header.Set("X-Happy-Owner", stamp)
		}
		if sessionStamp != "" {
			req.Header.Set("X-Happy-Session", sessionStamp)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		res, e := c.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		if res.StatusCode != want {
			var problem struct{ Code string }
			_ = json.NewDecoder(io.LimitReader(res.Body, 1024)).Decode(&problem)
			t.Fatalf("%s %s status=%d want=%d code=%q", method, path, res.StatusCode, want, problem.Code)
		}
		if out != nil {
			if e = json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(out); e != nil {
				t.Fatal(e)
			}
		}
	}
	login := func(c *http.Client, origin string) {
		do(c, origin, "POST", "/api/login", map[string]string{"username": "startup-owner", "password": password}, "", "", 200, nil)
	}
	readForward := func() {
		t.Helper()
		client := &http.Client{Timeout: time.Second}
		res, e := client.Get("http://" + forward + "/")
		if e != nil {
			t.Fatal("ordinary forwarding unavailable", e)
		}
		defer res.Body.Close()
		b, e := io.ReadAll(io.LimitReader(res.Body, 80))
		if e != nil || res.StatusCode != 200 || string(b) != "owned-alpha" {
			t.Fatal("ordinary forwarding response changed", e)
		}
	}
	if err := managementListener.Close(); err != nil {
		t.Fatal(err)
	}
	control, url, stop := start("http")
	login(control, url)
	var srv core.Plan
	do(control, url, "POST", "/api/preview", core.Spec{Name: "alpha", Listen: forward, Target: upstreamAddr, Enabled: true}, "", "", 200, &srv)
	if err := forwardListener.Close(); err != nil {
		t.Fatal(err)
	}
	do(control, url, "POST", "/api/execute", map[string]any{"planId": srv.ID, "key": "stock-owner-off-alpha", "confirm": true}, "", "", 200, nil)
	readForward()
	var inventory core.MCPGrantList
	do(control, url, "GET", "/api/mcp/grants", nil, "", "", 200, &inventory)
	if !inventory.Available {
		t.Fatal("ordinary qualified native control unexpectedly off")
	}
	grantReq := core.MCPGrantRequest{Version: inventory.ConfigVersion, Names: []string{"alpha"}, TTLSeconds: 600}
	var initial core.MCPGrantPlan
	do(control, url, "POST", "/api/mcp/grants/preview", grantReq, "", "", 200, &initial)
	var minted struct{ Credential struct{ Token string } }
	do(control, url, "POST", "/api/mcp/grants/execute", map[string]any{"planId": initial.ID, "key": "stock-owner-off-issued", "confirm": true}, "", "", 200, &minted)
	plain := &http.Client{Timeout: time.Second}
	do(plain, url, "POST", "/api/mcp/read", struct{}{}, "", minted.Credential.Token, 200, nil)
	var pending core.MCPGrantPlan
	do(control, url, "POST", "/api/mcp/grants/preview", grantReq, "", "", 200, &pending)
	owner, management, stopManagement := control, url, stop
	if throughTLS {
		stop()
		owner, management, stopManagement = start("https")
		login(owner, management)
		do(owner, management, "POST", "/api/mcp/grants/preview", grantReq, "", "", 409, nil)
	}
	var state struct {
		Version      uint64
		OwnerStamp   string
		SessionStamp string
	}
	do(owner, management, "GET", "/api/state", nil, "", "", 200, &state)
	sessionStamp = state.SessionStamp
	var capabilities core.MCPGrantList
	do(owner, management, "GET", "/api/mcp/grants", nil, state.OwnerStamp, "", 200, &capabilities)
	if !capabilities.OwnerOffAvailable {
		t.Fatal("native owner has no close capability")
	}
	retire := map[string]any{"version": state.Version, "confirm": true}
	do(owner, management, "POST", "/api/mcp/grants/retire", retire, "", "", 403, nil)
	do(owner, management, "POST", "/api/mcp/grants/retire", retire, state.OwnerStamp, "", 200, nil)
	if !throughTLS {
		do(plain, management, "POST", "/api/mcp/read", struct{}{}, "", minted.Credential.Token, 401, nil)
		do(owner, management, "POST", "/api/mcp/grants/execute", map[string]any{
			"planId": pending.ID, "key": "stock-owner-off-unused", "confirm": true,
		}, "", "", 409, nil)
	}
	readForward()
	stopManagement()

	sessionStamp = ""
	current, currentURL, stopCurrent := start("http")
	defer stopCurrent()
	login(current, currentURL)
	do(current, currentURL, "GET", "/api/state", nil, "", "", 200, nil)
	do(current, currentURL, "GET", "/api/mcp/grants", nil, "", "", 200, &inventory)
	if inventory.Available || inventory.Reason != "mcp_disabled_by_owner" {
		t.Fatal("reopen did not retain owner OFF", inventory.Available, inventory.Reason)
	}
	do(current, currentURL, "POST", "/api/mcp/grants/preview", grantReq, "", "", 409, nil)
	do(plain, currentURL, "POST", "/api/mcp/read", struct{}{}, "", minted.Credential.Token, 401, nil)
	readForward()
}
