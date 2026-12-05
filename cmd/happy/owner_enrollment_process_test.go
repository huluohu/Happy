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
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

// Witness enrollment, optional native binary upgrade, and restore administration
// against a stopped copy of the owned fixture. Docker is not involved.
func TestNativeOwnerEnrollmentStatusBeforeAndAfterOwnerRegistration(t *testing.T) {
	binary := os.Getenv("HAPPY_OWNER_ENROLLMENT_WITNESS_BINARY")
	preUpgrade := os.Getenv("HAPPY_OWNER_UPGRADE_PREDECESSOR_BINARY")
	runningBinary := binary
	if preUpgrade != "" {
		if binary == "" || preUpgrade == binary {
			t.Fatal("native upgrade witness requires separate predecessor and candidate binaries")
		}
		runningBinary = preUpgrade
	}
	process := func(ctx context.Context, args ...string) *exec.Cmd {
		if runningBinary != "" {
			return exec.CommandContext(ctx, runningBinary, args...)
		}
		return exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestOwnerEnrollmentProcessHelper$", "--"}, args...)...)
	}
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	policyPath := filepath.Join(dir, "password-policy.json")
	policyRaw := []byte(`{"version":1,"source":"owned fixture","license":"CC0 synthetic","entries":["blocked synthetic password"]}`)
	if e := os.WriteFile(policyPath, policyRaw, 0600); e != nil {
		t.Fatal(e)
	}
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	bind := listener.Addr().String()
	listener.Close()
	origin := "http://" + bind
	start := func(expected string) func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		cmd := process(ctx, "--data", dir, "--listen", bind, "--password-policy", policyPath)
		if e := cmd.Start(); e != nil {
			cancel()
			t.Fatal(e)
		}
		result := make(chan error, 1)
		go func() { result <- cmd.Wait() }()
		stopped := false
		stop := func() {
			if !stopped {
				stopped = true
				_ = cmd.Process.Signal(os.Interrupt)
				select {
				case e := <-result:
					if e != nil {
						t.Errorf("Happy did not stop cleanly: %v", e)
					}
				case <-time.After(4 * time.Second):
					cancel()
					<-result
					t.Error("Happy stop timed out")
				}
				cancel()
			}
		}
		t.Cleanup(stop)
		for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); time.Sleep(30 * time.Millisecond) {
			out, e := process(ctx, "owner-enrollment-status", "--listen", bind).Output()
			if e == nil {
				if string(out) != expected+"\n" {
					t.Fatalf("wrong mode: %q", out)
				}
				return stop
			}
		}
		t.Fatalf("mode did not become available: %s", expected)
		return nil
	}
	stop := start("owner_enrollment_required")
	stop()

	policy, e := identity.ParsePasswordPolicy(policyRaw)
	if e != nil {
		t.Fatal(e)
	}
	owner, e := core.OpenLocalIdentity(filepath.Join(dir, "state.json"), policy)
	if e != nil {
		t.Fatal(e)
	}
	const password = "synthetic happy enrollment status witness"
	plan, e := owner.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "fixture-owner", DisplayName: "Fixture owner"}, password)
	if e == nil {
		_, e = owner.Execute(plan.ID, true)
	}
	owner.Close()
	if e != nil {
		t.Fatal(e)
	}

	stop = start("owner_enrolled_login_not_checked")
	defer func() { stop() }()

	// Verify login separately. The observer's successful coarse state did not
	// create an authenticated application session.
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 2 * time.Second}
	t.Cleanup(client.CloseIdleConnections)
	call := func(method, path string, payload []byte, expected int) []byte {
		t.Helper()
		request, e := http.NewRequest(method, origin+path, bytes.NewReader(payload))
		if e != nil {
			t.Fatal(e)
		}
		request.Header.Set("Origin", origin)
		if payload != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		res, e := client.Do(request)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		body, e := io.ReadAll(io.LimitReader(res.Body, 65536))
		if e != nil {
			t.Fatal(e)
		}
		if res.StatusCode != expected {
			t.Fatalf("%s got %d, want %d", path, res.StatusCode, expected)
		}
		return body
	}
	call("GET", "/api/account/me", nil, http.StatusUnauthorized)
	call("GET", "/api/auth/mode", nil, http.StatusOK)
	payload, _ := json.Marshal(map[string]string{"username": "fixture-owner", "password": password})
	call("POST", "/api/login", payload, http.StatusOK)
	call("GET", "/api/account/me", nil, http.StatusOK)
	probe := func(payload []byte) ([]byte, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		cmd := process(ctx, "owner-login-check", "--listen", bind)
		cmd.Stdin = bytes.NewReader(payload)
		return cmd.Output()
	}
	wrong := []byte(`{"username":"fixture-owner","password":"wrong fixture password"}`)
	if output, err := probe(wrong); err == nil || len(output) != 0 {
		t.Fatalf("incorrect credential got a receipt: %q %v", output, err)
	}
	if output, err := probe(payload); err != nil || string(output) != "owner_login_verified_and_signed_out\n" {
		t.Fatalf("original owner did not sign in and out: %q %v", output, err)
	}
	call("GET", "/api/account/me", nil, http.StatusOK)
	rule := map[string]any{"name": "cold-proof", "kind": "tcp", "listen": "127.0.0.1:27671", "target": "127.0.0.1:27672", "enabled": false}
	draft, _ := json.Marshal(rule)
	var reviewed struct{ ID string }
	if err := json.Unmarshal(call("POST", "/api/preview", draft, http.StatusOK), &reviewed); err != nil || reviewed.ID == "" {
		t.Fatal("TCP fixture preview was not admitted", err)
	}
	execute, _ := json.Marshal(map[string]any{"planId": reviewed.ID, "key": "owned-cold-proof-once", "confirm": true})
	call("POST", "/api/execute", execute, http.StatusOK)
	withRule := func() []byte {
		raw, _ := json.Marshal(map[string]any{"username": "fixture-owner", "password": password, "tcpRule": rule})
		return raw
	}
	if preUpgrade != "" {
		stop()
		runningBinary = binary
		stop = start("owner_enrolled_login_not_checked")
		call("GET", "/api/account/me", nil, http.StatusUnauthorized)
		if output, err := probe(wrong); err == nil || len(output) != 0 {
			t.Fatalf("candidate accepted an invalid password: %q %v", output, err)
		}
		if output, err := probe(payload); err != nil || string(output) != "owner_login_verified_and_signed_out\n" {
			t.Fatalf("candidate did not verify the predecessor's administrator on the same data: %q %v", output, err)
		}
		if output, err := probe(withRule()); err != nil || string(output) != "owner_login_and_tcp_rule_verified_and_signed_out\n" {
			t.Fatalf("candidate did not read the rule created on the predecessor: %q %v", output, err)
		}
		rule["enabled"] = true
		if output, err := probe(withRule()); err == nil || len(output) != 0 {
			t.Fatalf("mismatched upgraded rule got a receipt: %q %v", output, err)
		}
		rule["enabled"] = false
		call("GET", "/api/account/me", nil, http.StatusUnauthorized)
		// The old cookie does not grant a fresh login intent after restart.
		client.Jar, _ = cookiejar.New(nil)
		call("GET", "/api/auth/mode", nil, http.StatusOK)
		call("POST", "/api/login", payload, http.StatusOK)
		call("GET", "/api/account/me", nil, http.StatusOK)
	}

	stop()
	before := dir
	dir = t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := filepath.WalkDir(before, func(path string, entry os.DirEntry, visitErr error) error {
		if visitErr != nil {
			return visitErr
		}
		if path == before {
			return nil
		}
		rel, err := filepath.Rel(before, path)
		if err != nil {
			return err
		}
		dst := filepath.Join(dir, rel)
		if entry.IsDir() {
			return os.Mkdir(dst, 0700)
		}
		if !entry.Type().IsRegular() {
			return os.ErrInvalid
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(dst, data, 0600)
	}); err != nil {
		t.Fatal(err)
	}
	policyPath = filepath.Join(dir, "password-policy.json")
	stopCopy := start("owner_enrolled_login_not_checked")
	defer stopCopy()
	call("GET", "/api/account/me", nil, http.StatusUnauthorized)
	if output, err := probe(withRule()); err != nil || string(output) != "owner_login_and_tcp_rule_verified_and_signed_out\n" {
		t.Fatalf("owner did not verify selected TCP rule on cold copy: %q %v", output, err)
	}
	rule["enabled"] = true
	if output, err := probe(withRule()); err == nil || len(output) != 0 {
		t.Fatalf("mismatched restored rule got a receipt: %q %v", output, err)
	}
}

func TestOwnerEnrollmentProcessHelper(t *testing.T) {
	if len(os.Args) < 3 || os.Args[1] != "-test.run=^TestOwnerEnrollmentProcessHelper$" || os.Args[2] != "--" {
		return
	}
	os.Args = append(os.Args[:1], os.Args[3:]...)
	if run() != nil {
		os.Exit(1)
	}
	os.Exit(0)
}
