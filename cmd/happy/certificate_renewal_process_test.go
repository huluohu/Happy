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
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

func TestNativeCertificateRenewalSuggestionHTTPS(t *testing.T) {
	binary := os.Getenv("HAPPY_RENEWAL_WITNESS_BINARY")
	if binary == "" {
		t.Skip("set HAPPY_RENEWAL_WITNESS_BINARY to run against the assembled Happy program")
	}
	dir := filepath.Join(t.TempDir(), "private-state")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	policy, err := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"renewal fixture","license":"CC0 synthetic","entries":["blocked synthetic password"]}`))
	if err != nil {
		t.Fatal(err)
	}
	const password = "synthetic certificate renewal browser fixture"
	local, err := core.OpenLocalIdentity(filepath.Join(dir, "state.json"), policy)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := local.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "fixture-owner", DisplayName: "Certificate renewal fixture"}, password)
	if err == nil {
		_, err = local.Execute(plan.ID, true)
	}
	local.Close()
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	bind := listener.Addr().String()
	listener.Close()
	_, port, _ := net.SplitHostPort(bind)
	origin := "https://localhost:" + port
	tlsInput, _, roots := nativeManagementTLSFixture(t, dir)
	raw, err := os.ReadFile(tlsInput)
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct{ CertificatePEM string }
	if err := json.Unmarshal(raw, &fixture); err != nil || fixture.CertificatePEM == "" {
		t.Fatal("missing fixture certificate", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "--data="+dir, "--listen="+bind, "--management-origin="+origin, "--management-tls-input="+tlsInput)
	var logs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &logs, &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer func() {
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case e := <-done:
			if e != nil {
				t.Errorf("Happy shutdown: %v: %s", e, logs.String())
			}
		case <-time.After(4 * time.Second):
			cancel()
			<-done
			t.Error("Happy shutdown timeout")
		}
	}()
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: "localhost"},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp4", bind)
		}}
	defer transport.CloseIdleConnections()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: transport, Jar: jar, Timeout: 4 * time.Second}
	for until := time.Now().Add(6 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		response, e := client.Get(origin + "/api/auth/mode")
		if e == nil {
			response.Body.Close()
			if response.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(until) {
			t.Fatal("Happy HTTPS not available", e)
		}
	}
	stamp := ""
	call := func(method, path string, input any, status int) []byte {
		t.Helper()
		var body []byte
		if input != nil {
			var err error
			body, err = json.Marshal(input)
			if err != nil {
				t.Fatal(err)
			}
		}
		req, err := http.NewRequestWithContext(ctx, method, origin+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", origin)
		if input != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if stamp != "" {
			req.Header.Set("X-Happy-Session", stamp)
		}
		response, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		output, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		if err != nil || response.StatusCode != status {
			t.Fatalf("%s: got %d want %d: %v: %s", path, response.StatusCode, status, err, output)
		}
		return output
	}
	const path = "/api/certificates/inspect"
	payload := map[string]string{"pem": fixture.CertificatePEM, "hostname": "localhost"}
	call("POST", path, payload, http.StatusUnauthorized)
	call("POST", "/api/login", map[string]string{"username": "fixture-owner", "password": password}, http.StatusOK)
	var me struct{ Session struct{ Stamp string } }
	if err := json.Unmarshal(call("GET", "/api/account/me", nil, http.StatusOK), &me); err != nil || me.Session.Stamp == "" {
		t.Fatal("no session stamp", err)
	}
	stamp = me.Session.Stamp
	before := call("GET", "/api/state", nil, http.StatusOK)
	var report core.CertificateReport
	if err := json.Unmarshal(call("POST", path, payload, http.StatusOK), &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Certificates) != 2 {
		t.Fatalf("expected leaf + CA: %+v", report)
	}
	leaf := report.Certificates[0]
	if w := report.RenewalWindow; w == nil || !w.StartsAt.Equal(leaf.NotBefore.Add(40*time.Minute+40*time.Second)) || w.Status != "upcoming" || report.Deployment != "not_configured" || report.Trust != "not_checked" {
		t.Fatalf("wrong renewal window %+v", report)
	}
	after := call("GET", "/api/state", nil, http.StatusOK)
	if !bytes.Equal(before, after) {
		t.Fatal("inspection changed gateway state")
	}
	var review core.Plan
	preview := map[string]any{"name": "renewal-test", "pem": fixture.CertificatePEM, "enabled": true}
	if err := json.Unmarshal(call("POST", "/api/certificates/preview", preview, http.StatusOK), &review); err != nil || review.ID == "" {
		t.Fatal("certificate review unavailable", err)
	}
	call("POST", "/api/execute", map[string]any{"planId": review.ID, "key": "enroll-reminder-test", "confirm": true}, http.StatusOK)
	before = call("GET", "/api/state", nil, http.StatusOK)
	var saved core.CertificateInventoryReport
	if err := json.Unmarshal(call("POST", "/api/certificates/read", map[string]string{"name": "renewal-test"}, http.StatusOK), &saved); err != nil {
		t.Fatal(err)
	}
	if w := saved.Report.RenewalWindow; w == nil || *w != *report.RenewalWindow {
		t.Fatalf("stored certificate returned a different renewal window: %+v", saved)
	}
	if !bytes.Equal(before, call("GET", "/api/state", nil, http.StatusOK)) {
		t.Fatal("reading saved certificate changed gateway state")
	}
	t.Log("authenticated HTTPS real certificate inspection and inventory read return the same leaf-lifetime window without configuration changes from inspection")
}
