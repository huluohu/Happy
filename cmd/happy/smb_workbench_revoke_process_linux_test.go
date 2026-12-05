//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNativeSMBWorkbenchCredentialRevokesExistingSignedSession(t *testing.T) {
	witness := os.Getenv("HAPPY_NATIVE_SMB_SIGNED_CLIENT")
	if witness == "" {
		t.Skip("independent signed SMB client supplied separately")
	}
	for _, review := range []bool{false, true} {
		name, option, mode := "writer", "--scratch-store=", "workbench-writer-revoke"
		if review {
			name, option, mode = "reviewer", "--workbench-review=", "workbench-review-revoke"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			base := t.TempDir()
			dir, private := filepath.Join(base, "workspace"), filepath.Join(base, "secrets")
			for _, d := range []string{dir, private} {
				if e := os.Mkdir(d, 0700); e != nil {
					t.Fatal(e)
				}
			}
			key := filepath.Join(private, "auth.json")
			if e := os.WriteFile(key, []byte(`{"username":"policy-fixture","password":"credential-fixture-only-private-signed-revoke"}`), 0600); e != nil {
				t.Fatal(e)
			}
			w, e := openSMBWorkbench(dir)
			if e != nil {
				t.Fatal(e)
			}
			defer w.Close()
			if e = w.WriteFile("/Data_Bench.bin", []byte{0, 250, 0, 44, 9, 39, 42}, 0600); e != nil {
				t.Fatal(e)
			}
			if e = w.Close(); e != nil {
				t.Fatal(e)
			}
			before, e := os.ReadFile(filepath.Join(dir, smbWorkspaceState))
			if e != nil {
				t.Fatal(e)
			}
			addr := rawFreeTCP4Address(t)
			_, port, _ := net.SplitHostPort(addr)
			args := []string{"smb-local", option + dir, "--credentials=" + key, "--port=" + port}
			cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, args...)...)
			cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
			if binary := os.Getenv("HAPPY_NATIVE_SMB_WITNESS_BINARY"); binary != "" {
				cmd = exec.CommandContext(ctx, binary, args...)
			}
			var server bytes.Buffer
			cmd.Stdout, cmd.Stderr = &server, &server
			if e = cmd.Start(); e != nil {
				t.Fatal(e)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			stopped := false
			defer func() {
				if !stopped {
					cmd.Process.Kill()
					<-done
				}
			}()
			for {
				c, e := net.DialTimeout("tcp4", addr, 100*time.Millisecond)
				if e == nil {
					c.Close()
					break
				}
				select {
				case err := <-done:
					stopped = true
					t.Fatalf("SMB did not start: %v %q", err, server.String())
				case <-ctx.Done():
					t.Fatal("SMB listener did not open")
				case <-time.After(20 * time.Millisecond):
				}
			}
			client := exec.CommandContext(ctx, witness, addr, key, mode)
			stdout, e := client.StdoutPipe()
			if e != nil {
				t.Fatal(e)
			}
			signal, e := client.StdinPipe()
			if e != nil {
				t.Fatal(e)
			}
			var clientError bytes.Buffer
			client.Stderr = &clientError
			if e = client.Start(); e != nil {
				t.Fatal(e)
			}
			waited := false
			defer func() {
				if !waited {
					client.Process.Kill()
					client.Wait()
				}
			}()
			output := bufio.NewScanner(stdout)
			if !output.Scan() || output.Text() != "signed session ready" {
				t.Fatal("independent signed client did not become ready")
			}
			if e = os.Remove(key); e != nil {
				t.Fatal(e)
			}
			select {
			case err := <-done:
				stopped = true
				if err == nil || !strings.Contains(server.String(), "smb_local_credentials_revoked") {
					t.Fatalf("did not report revocation: %v %q", err, server.String())
				}
			case <-time.After(3 * time.Second):
				t.Fatal("removing credential did not stop the original listener")
			}
			if c, e := net.DialTimeout("tcp4", addr, 100*time.Millisecond); e == nil {
				c.Close()
				t.Fatal("listener still admitted connections")
			}
			if _, e = signal.Write([]byte("check\n")); e != nil {
				t.Fatal(e)
			}
			signal.Close()
			closed := output.Scan() && output.Text() == "existing signed session closed"
			e = client.Wait()
			waited = true
			if !closed || e != nil {
				t.Fatalf("existing signed session not closed: %v %q", e, clientError.String())
			}
			after, e := os.ReadFile(filepath.Join(dir, smbWorkspaceState))
			if e != nil || !bytes.Equal(before, after) {
				t.Fatal("revocation changed stored workbench", e)
			}
		})
	}
}
