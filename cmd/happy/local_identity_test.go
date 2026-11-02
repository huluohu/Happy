package main

import (
	"bytes"
	"context"
	"happy.local/happy/internal/core"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLocalCommandSyntheticInitializeReviewCancelAndLogin(t *testing.T) {
	for _, confirmed := range []bool{false, true} {
		t.Run(map[bool]string{false: "cancel", true: "confirm"}[confirmed], func(t *testing.T) {
			dir := t.TempDir()
			os.Chmod(dir, 0700)
			policy := filepath.Join(dir, "policy.json")
			input := filepath.Join(dir, "input.json")
			os.WriteFile(policy, []byte(`{"version":1,"source":"synthetic CLI fixture","license":"CC0 test","entries":["known rejected synthetic phrase"]}`), 0600)
			password := "synthetic local command isolated phrase"
			os.WriteFile(input, []byte(`{"username":"command-owner","displayName":"Command fixture","newPassword":"`+password+`","confirmPassword":"`+password+`"}`), 0600)
			var output bytes.Buffer
			e := executeLocalIdentity(context.Background(), dir, "initialize", input, policy, &output, func(ctx context.Context, p core.LocalIdentityPlan) bool { return confirmed })
			if confirmed && e != nil || !confirmed && (e == nil || e.Error() != "local_confirmation_cancelled") {
				t.Fatal("wrong command outcome", e)
			}
			if strings.Contains(output.String(), password) || strings.Contains(output.String(), "argon2id") {
				t.Fatal("command leaked secret")
			}
			if !confirmed {
				if _, e = os.Stat(filepath.Join(dir, "state.json")); !os.IsNotExist(e) {
					t.Fatal("cancel saved state", e)
				}
				return
			}
			g, e := core.Open(filepath.Join(dir, "state.json"))
			if e != nil {
				t.Fatal(e)
			}
			defer g.Close()
			if _, e = g.AuthenticateIdentity("command-owner", password, "synthetic-command-login"); e != nil {
				t.Fatal(e)
			}
		})
	}
}

func TestLocalCommandUnavailableTerminalStopsBeforeInputAndCustody(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	var output bytes.Buffer
	e := localIdentityWithTerminal(context.Background(), dir, "initialize", "missing-input", "missing-policy", &output, func() (*os.File, error) { return nil, os.ErrPermission })
	if e == nil || e.Error() != "local_terminal_required" || output.Len() != 0 {
		t.Fatal("no-terminal path attempted lifecycle", e)
	}
	if _, e = os.Stat(filepath.Join(dir, "state.json.lock")); !os.IsNotExist(e) {
		t.Fatal("no terminal still took custody", e)
	}
}

func TestEnrolledStartupDoesNotReadOrCreateBootstrapCredential(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	policy := filepath.Join(dir, "policy.json")
	input := filepath.Join(dir, "input.json")
	os.WriteFile(policy, []byte(`{"version":1,"source":"synthetic CLI fixture","license":"CC0 test","entries":["known rejected synthetic phrase"]}`), 0600)
	password := "synthetic local command isolated phrase"
	os.WriteFile(input, []byte(`{"username":"command-owner","displayName":"Command fixture","newPassword":"`+password+`","confirmPassword":"`+password+`"}`), 0600)
	if e := executeLocalIdentity(context.Background(), dir, "initialize", input, policy, io.Discard, func(context.Context, core.LocalIdentityPlan) bool { return true }); e != nil {
		t.Fatal(e)
	}
	g, e := core.Open(filepath.Join(dir, "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	for _, existing := range []bool{false, true} {
		if existing {
			os.WriteFile(filepath.Join(dir, "access-token"), []byte("invalid old bootstrap placeholder"), 0644)
		}
		token, path, e := bootstrapCredential(g, dir)
		if e != nil || token != "" || path != "" {
			t.Fatal("enrolled startup depends on bootstrap secret", e)
		}
		if !existing {
			if _, e = os.Stat(filepath.Join(dir, "access-token")); !os.IsNotExist(e) {
				t.Fatal("enrolled startup created unused secret", e)
			}
		}
	}
}

func TestLocalCommandRecoveryRefusesBeforePrivatePathsOrConfirmation(t *testing.T) {
	for _, action := range []string{"recover", "resume"} {
		directory := filepath.Join(t.TempDir(), "must-not-be-created")
		var output bytes.Buffer
		called := false
		e := executeLocalIdentity(context.Background(), directory, action, "unread-private-input", "unread-policy", &output, func(context.Context, core.LocalIdentityPlan) bool { called = true; return true })
		if e == nil || e.Error() != "local_recovery_authorization_required" || called || output.Len() != 0 {
			t.Fatal("unqualified command reached private input or review", action, e)
		}
		if _, e = os.Stat(directory); !os.IsNotExist(e) {
			t.Fatal("unqualified command created directory")
		}
		e = localIdentityWithTerminal(context.Background(), directory, action, "unread-private-input", "unread-policy", &output, func() (*os.File, error) { called = true; return nil, os.ErrPermission })
		if e == nil || e.Error() != "local_recovery_authorization_required" || called {
			t.Fatal("unqualified command opened terminal", e)
		}
	}
}
