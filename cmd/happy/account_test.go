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

const (
	ownerOldPassword = "violet lantern river stone"
	ownerNewPassword = "quiet amber harbor lands"
)

// resetFixture starts a real service, creates its owner over plain HTTP and
// signs out; it returns the address the service answers on and the directory
// the admin socket lives in.
func resetFixture(t *testing.T) (addr, dir string) {
	parent := ""
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr = ln.Addr().String()
	ln.Close()
	// The service's data directory must be private (0700); the testing
	// temporary directory itself is not, so the fixture makes one.
	parent = t.TempDir()
	dir = filepath.Join(parent, "private-state")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	_, client := startHappyProcess(t, ctx, dir, addr)
	origin := "http://" + addr
	do := func(method, endpoint string, input []byte) int {
		t.Helper()
		req, e := http.NewRequestWithContext(ctx, method, origin+endpoint, bytes.NewReader(input))
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/json")
		res, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		res.Body.Close()
		return res.StatusCode
	}
	do("GET", "/api/auth/mode", nil)
	claim, _ := json.Marshal(map[string]string{"username": "alice", "password": ownerOldPassword, "confirm": ownerOldPassword})
	if status := do("POST", "/api/setup", claim); status != http.StatusOK {
		t.Fatalf("setup: %d", status)
	}
	if status := do("POST", "/api/logout", []byte("{}")); status != http.StatusOK {
		t.Fatalf("logout: %d", status)
	}
	return addr, dir
}

// loginStatus signs in with a fresh browser, as a check after a reset.
func loginStatus(t *testing.T, addr, username, password string) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	client := &http.Client{Jar: jar, Timeout: 3 * time.Second}
	origin := "http://" + addr
	do := func(method, endpoint string, input []byte) int {
		req, e := http.NewRequestWithContext(ctx, method, origin+endpoint, bytes.NewReader(input))
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/json")
		res, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		res.Body.Close()
		return res.StatusCode
	}
	do("GET", "/api/auth/mode", nil)
	body, _ := json.Marshal(map[string]string{"username": username, "password": password})
	return do("POST", "/api/login", body)
}

func writeResetInput(t *testing.T, path, username, newPassword, confirm string) {
	t.Helper()
	raw, e := json.Marshal(resetInput{Username: username, NewPassword: newPassword, ConfirmPassword: confirm})
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
}

func TestAccountResetPasswordThroughTheRunningService(t *testing.T) {
	addr, dir := resetFixture(t)
	input := filepath.Join(t.TempDir(), "reset.json")
	writeResetInput(t, input, "alice", ownerNewPassword, ownerNewPassword)

	var out bytes.Buffer
	if e := runAccount([]string{"reset-password", "--data", dir, "--identity-input", input}, os.Stdin, &out); e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(out.String(), "alice") {
		t.Fatalf("the command did not say who was reset: %q", out.String())
	}
	// The old password is refused and the new one signs in.
	if status := loginStatus(t, addr, "alice", ownerOldPassword); status != http.StatusUnauthorized {
		t.Fatalf("the old password still signed in: %d", status)
	}
	if status := loginStatus(t, addr, "alice", ownerNewPassword); status != http.StatusOK {
		t.Fatalf("the new password was refused: %d", status)
	}
}

func TestAccountResetPasswordRefusesWhatItMustNotDo(t *testing.T) {
	addr, dir := resetFixture(t)
	input := filepath.Join(t.TempDir(), "reset.json")
	writeResetInput(t, input, "alice", ownerNewPassword, ownerNewPassword+"x")
	if e := runAccount([]string{"reset-password", "--data", dir, "--identity-input", input}, os.Stdin, &bytes.Buffer{}); e == nil || e.Error() != "invalid_input" {
		t.Fatalf("a mismatched pair: %v", e)
	}
	if status := loginStatus(t, addr, "alice", ownerOldPassword); status != http.StatusOK {
		t.Fatalf("a refused reset changed the password: %d", status)
	}

	valid := filepath.Join(t.TempDir(), "valid.json")
	writeResetInput(t, valid, "alice", ownerNewPassword, ownerNewPassword)
	if e := runAccount([]string{"reset-password", "--data", filepath.Join(t.TempDir(), "absent"), "--identity-input", valid}, os.Stdin, &bytes.Buffer{}); e == nil || e.Error() != "admin_socket_unavailable" {
		t.Fatalf("an absent socket: %v", e)
	}

	for _, args := range [][]string{
		{},
		{"something-else"},
		{"reset-password", "--identity-input", input, "extra"},
	} {
		if e := runAccount(args, os.Stdin, &bytes.Buffer{}); e == nil || e.Error() != "account_usage" {
			t.Fatalf("%v: %v", args, e)
		}
	}

	// Hidden input needs a terminal; a pipe is refused before anything happens.
	if e := runAccount([]string{"reset-password", "--data", dir}, os.Stdin, &bytes.Buffer{}); e == nil || e.Error() != "admin_terminal_required" {
		t.Fatalf("a pipe as terminal: %v", e)
	}
	if status := loginStatus(t, addr, "alice", ownerOldPassword); status != http.StatusOK {
		t.Fatalf("the refusals changed the password: %d", status)
	}
}
