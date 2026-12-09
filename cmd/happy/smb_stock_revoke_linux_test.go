//go:build linux

package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNativeManagedSMBStockAccountRevocation(t *testing.T) {
	if os.Getenv("HAPPY_STOCK_SMBCLIENT") == "" {
		t.Skip("stock Samba client is required")
	}
	testNativeManagedSMBShares(t, smbNativeFixture{
		additional: true, separate: true, defaultReader: true, liveRevoke: true, stockDualRevoke: true,
	})
}

func stockSMBPeer(t *testing.T, ctx context.Context, addr, share, user, password, source string) (func(...string) *exec.Cmd, string, []byte) {
	t.Helper()
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host != "127.0.0.1" {
		t.Fatalf("fixture server is not loopback: %q", addr)
	}
	root := t.TempDir()
	auth, config := filepath.Join(root, "smb.auth"), filepath.Join(root, "smb.conf")
	if err := os.WriteFile(auth, []byte(fmt.Sprintf("username = %s\npassword = %s\ndomain = WORKGROUP\n", user, password)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, []byte("[global]\nworkgroup = WORKGROUP\nclient min protocol = SMB3_11\nclient max protocol = SMB3_11\nclient signing = mandatory\nname resolve order = host\ninterfaces = 127.0.0.1/8\nbind interfaces only = yes\n"), 0600); err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(source)
	if err != nil || len(want) == 0 {
		t.Fatalf("fixture file unavailable: %v", err)
	}
	client := func(extra ...string) *exec.Cmd {
		args := []string{"//127.0.0.1/" + share, "-I", host, "-p", port, "-s", config,
			"-A", auth, "--use-kerberos=off", "--client-protection=sign"}
		cmd := exec.CommandContext(ctx, os.Getenv("HAPPY_STOCK_SMBCLIENT"), append(args, extra...)...)
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "HOME="+root)
		return cmd
	}
	return client, root, want
}

func readRecoveredStockSMBPeer(t *testing.T, ctx context.Context, addr, share, user, password, source string) {
	t.Helper()
	client, root, want := stockSMBPeer(t, ctx, addr, share, user, password, source)
	log, err := client("-c", "get witness.bin recovered.bin").CombinedOutput()
	if err != nil {
		t.Fatalf("surviving signed client %s/%s failed: %v %s", user, share, err, log)
	}
	got, err := os.ReadFile(filepath.Join(root, "recovered.bin"))
	still, statErr := os.ReadFile(source)
	if err != nil || statErr != nil || !bytes.Equal(got, want) || !bytes.Equal(still, want) {
		t.Fatal("signed readback or original source bytes differ after restart")
	}
	t.Logf("surviving stock SMB3.11 signed peer %s/%s: exact original bytes after reviewed restart", user, share)
}

func startStockSMBRevocationPeer(t *testing.T, ctx context.Context, addr, share, user, password, source string) func() {
	t.Helper()
	client, root, want := stockSMBPeer(t, ctx, addr, share, user, password, source)
	peer := client()
	input, err := peer.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	peer.Stdout, peer.Stderr = &output, &output
	if err := peer.Start(); err != nil {
		t.Fatal(err)
	}
	joined := false
	t.Cleanup(func() {
		if !joined {
			_ = peer.Process.Kill()
			_ = peer.Wait()
		}
	})
	if _, err := io.WriteString(input, "get witness.bin before.bin\n"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		b, _ := os.ReadFile(filepath.Join(root, "before.bin"))
		if bytes.Equal(b, want) {
			break
		}
		if time.Now().After(deadline) {
			_ = input.Close()
			_ = peer.Process.Kill()
			err := peer.Wait()
			joined = true
			t.Fatalf("%s did not read exact bytes through its signed session: %v %s", user, err, output.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	return func() {
		t.Helper()
		if _, err := io.WriteString(input, "get witness.bin after.bin\nquit\n"); err != nil {
			t.Fatalf("could not ask the original %s stock client to read again: %v", user, err)
		}
		_ = input.Close()
		err := peer.Wait()
		joined = true
		if ctx.Err() != nil || !strings.Contains(output.String(), "NT_STATUS_CONNECTION_DISCONNECTED") {
			t.Fatalf("%s original stock session did not report a disconnected connection: %v %s", user, err, output.String())
		}
		if b, err := os.ReadFile(filepath.Join(root, "after.bin")); len(b) != 0 || (err != nil && !os.IsNotExist(err)) {
			t.Fatalf("%s original stock session returned %d post-revocation bytes: %v", user, len(b), err)
		}
		freshLog, err := client("-c", "get witness.bin fresh.bin").CombinedOutput()
		if err == nil || !bytes.Contains(freshLog, []byte("NT_STATUS_CONNECTION_REFUSED")) {
			t.Fatalf("%s fresh connection did not report listener refusal: %v %s", user, err, freshLog)
		}
		if _, err := os.Stat(filepath.Join(root, "fresh.bin")); !os.IsNotExist(err) {
			t.Fatalf("%s fresh client created a download: %v", user, err)
		}
		t.Logf("stock SMB3.11 signed peer %s/%s: exact bytes before; existing disconnected and new connection refused after", user, share)
	}
}
