package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBootstrapStartupKeepsPrivateCredentialsOutOfProcessOutput(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := ln.Addr().String()
	ln.Close()

	// A failed read must not expose the filesystem error's private path.
	bad := filepath.Join(t.TempDir(), "private-failure-state")
	if e := os.MkdirAll(filepath.Join(bad, "access-token"), 0700); e != nil {
		t.Fatal(e)
	}
	badOut, e := newManagementCustodyProcess(ctx, "--data="+bad, "--listen="+addr).CombinedOutput()
	if e == nil || !bytes.Equal(badOut, []byte("local_bootstrap_credential_unavailable")) {
		t.Fatal("failed bootstrap did not return a path-free status")
	}

	for _, name := range []string{"first-start", "existing-private-custody"} {
		t.Run(name, func(t *testing.T) {
			witnessBootstrapSecretStartup(t, ctx, addr, name == "existing-private-custody")
		})
	}
}

func witnessBootstrapSecretStartup(t *testing.T, ctx context.Context, addr string, existing bool) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "private-first-owner-state")
	path := filepath.Join(dir, "access-token")
	var prior []byte
	if existing {
		prior = bytes.Repeat([]byte{'q'}, 48)
		if e := os.Mkdir(dir, 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(path, prior, 0600); e != nil {
			t.Fatal("could not prepare private test custody")
		}
	}
	origin := "http://" + addr
	child := newManagementCustodyProcess(ctx, "--data="+dir, "--listen="+addr)
	var output bytes.Buffer
	child.Stdout, child.Stderr = &output, &output
	if e := child.Start(); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- child.Wait() }()
	stopped := false
	t.Cleanup(func() {
		if !stopped {
			_ = child.Process.Kill()
			<-done
		}
	})
	until := time.Now().Add(8 * time.Second)
	for checkManagementHealth(addr) != nil {
		if time.Now().After(until) {
			t.Fatal("real bootstrap service did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	fi, e := os.Lstat(path)
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 {
		t.Fatal("expected owner-private regular bootstrap file")
	}
	raw, e := os.ReadFile(path)
	if e != nil || len(bytes.TrimSpace(raw)) < 32 {
		t.Fatal("private bootstrap token unavailable")
	}
	// Real onboarding via private credentials and cookie-based owner session.
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	client := &http.Client{Jar: jar, Timeout: 2 * time.Second}
	do := func(method, endpoint string, input []byte) int {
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
		res.Body.Close()
		return res.StatusCode
	}
	if do("GET", "/api/state", nil) != http.StatusUnauthorized || do("GET", "/api/auth/mode", nil) != http.StatusOK {
		t.Fatal("fresh bootstrap admission did not demand login")
	}
	data, e := json.Marshal(map[string]string{"token": strings.TrimSpace(string(raw))})
	if e != nil || do("POST", "/api/login", data) != http.StatusOK || do("GET", "/api/state", nil) != http.StatusOK {
		t.Fatal("owner sign-in from the unchanged private custody did not succeed")
	}
	if e := child.Process.Signal(os.Interrupt); e != nil {
		t.Fatal("fixture server process could not be stopped")
	}
	e = <-done
	stopped = true
	if e != nil {
		t.Fatal("fixture process did not exit cleanly")
	}
	after, e := os.ReadFile(path)
	if e != nil || !bytes.Equal(after, raw) || existing && !bytes.Equal(after, prior) {
		t.Fatal("startup changed existing private bootstrap custody")
	}
	if !strings.Contains(output.String(), origin+" — local bootstrap sign-in ready") ||
		bytes.Contains(output.Bytes(), []byte(dir)) || bytes.Contains(output.Bytes(), []byte("access-token")) ||
		bytes.Contains(output.Bytes(), bytes.TrimSpace(raw)) {
		t.Fatal("boot diagnostics are missing status or disclose private bootstrap custody")
	}
}
