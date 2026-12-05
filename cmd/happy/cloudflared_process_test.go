package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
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

func TestCloudflaredActualNativeHTTPSPreparationAndCancelledLiveAction(t *testing.T) {
	artifact := os.Getenv("HAPPY_TEST_RESTRICTED_CLOUDFLARED_BINARY")
	if artifact == "" {
		t.Skip("reviewed binary fixture unavailable")
	}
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
	tlsInput, caPath, roots := nativeManagementTLSFixture(t, dir)
	binary := filepath.Join(dir, "connector")
	componentBytes, e := os.ReadFile(artifact)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(binary, componentBytes, 0500); e != nil {
		t.Fatal(e)
	}
	credential := filepath.Join(dir, "named.json")
	doc := `{"AccountTag":"` + strings.Repeat("a", 32) + `","TunnelSecret":"` + base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 32))) + `","TunnelID":"4e222215-c633-4a5e-83e4-a193c639c44f"}`
	if e = os.WriteFile(credential, []byte(doc), 0600); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRcloneCLIHelperProcess$", "--", "--data="+dir, "--listen="+bind, "--cloudflared-binary="+binary, "--cloudflared-credentials="+credential, "--cloudflared-edge-ca="+caPath, "--management-origin="+origin, "--management-tls-input="+tlsInput)
	if actual := os.Getenv("HAPPY_TEST_NATIVE_BINARY"); actual != "" {
		cmd = exec.CommandContext(ctx, actual, "--data="+dir, "--listen="+bind, "--cloudflared-binary="+binary, "--cloudflared-credentials="+credential, "--cloudflared-edge-ca="+caPath, "--management-origin="+origin, "--management-tls-input="+tlsInput)
	}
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
		t.Fatal("native restricted connector startup unavailable", string(raw))
	}
	health := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRcloneCLIHelperProcess$", "--", "--healthcheck", "--listen="+bind, "--management-origin="+origin, "--management-ca="+caPath)
	if actual := os.Getenv("HAPPY_TEST_NATIVE_BINARY"); actual != "" {
		health = exec.CommandContext(ctx, actual, "--healthcheck", "--listen="+bind, "--management-origin="+origin, "--management-ca="+caPath)
	}
	health.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
	if out, e := health.CombinedOutput(); e != nil {
		t.Fatal("exact configured healthcheck failed", e, string(out))
	}
	stamp := ""
	owner := ""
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
		Owner string `json:"ownerStamp"`
	}
	if json.Unmarshal(call("/api/state", nil), &state) != nil || state.Owner == "" {
		t.Fatal("missing owner")
	}
	owner = state.Owner
	socket, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	sourceAddress := socket.Addr().String()
	socket.Close()
	_, sourcePort, _ := net.SplitHostPort(sourceAddress)
	spec := core.Spec{Kind: "http", Name: "native-owned", Listen: sourceAddress, HTTPHost: "source.test:" + sourcePort, Enabled: true, HTTPAction: "text", HTTPText: &core.HTTPTextResponse{Version: "constant-v1", Status: 200, Body: "owned native source"}}
	var sourcePlan core.Plan
	if json.Unmarshal(call("/api/preview", spec), &sourcePlan) != nil {
		t.Fatal("source review")
	}
	call("/api/execute", map[string]any{"planId": sourcePlan.ID, "key": core.NewID(), "confirm": true})
	var prepared core.CloudflaredReview
	if json.Unmarshal(call("/api/cloudflared/prepare/preview", core.CloudflaredDraft{Name: "native-tunnel", Version: sourcePlan.Version + 1, SourceService: spec.Name, TunnelID: "4e222215-c633-4a5e-83e4-a193c639c44f", Hostname: "owned.fixture.example"}), &prepared) != nil {
		t.Fatal("prepare decode")
	}
	call("/api/cloudflared/prepare/execute", map[string]any{"planId": prepared.ID, "key": "k-" + strings.Repeat("a", 32), "confirm": true})
	var live core.CloudflaredLiveReview
	if json.Unmarshal(call("/api/cloudflared/live/preview", core.CloudflaredLiveDraft{Operation: "cloudflared.start", Name: "native-tunnel", ConfigVersion: 1}), &live) != nil || live.TrustSHA256 == "" {
		t.Fatal("live review")
	}
	call("/api/cloudflared/live/cancel", map[string]any{"planId": live.ID})
	// Defence in depth: the approval is cancelled AND the execution key is
	// structurally invalid. Even a cancellation regression cannot launch the
	// provider through this test. Valid execution is tested only with owned children.
	raw, _ := json.Marshal(map[string]any{"planId": live.ID, "key": "invalid-owned-test-key", "confirm": true})
	request, _ := http.NewRequest("POST", origin+"/api/cloudflared/live/execute", bytes.NewReader(raw))
	request.Header.Set("Origin", origin)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Happy-Session", stamp)
	request.Header.Set("X-Happy-Owner", owner)
	response, e := client.Do(request)
	if e != nil {
		t.Fatal(e)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != 400 || !bytes.Contains(body, []byte("cloudflared_invalid")) {
		t.Fatalf("cancelled action: %d %s", response.StatusCode, body)
	}
	call("/api/logout", map[string]any{})
}
