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
	"strconv"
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

func assertRevokedStockSMBPeer(t *testing.T, ctx context.Context, addr, share, user, password, source string) {
	t.Helper()
	client, root, _ := stockSMBPeer(t, ctx, addr, share, user, password, source)
	log, err := client("-c", "get witness.bin revoked.bin").CombinedOutput()
	if err == nil || ctx.Err() != nil || !bytes.Contains(log, []byte("session setup failed: NT_STATUS_LOGON_FAILURE")) {
		t.Fatalf("removed SMB account must fail authentication on the restarted listener: %v %s", err, log)
	}
	if _, err := os.Stat(filepath.Join(root, "revoked.bin")); !os.IsNotExist(err) {
		t.Fatal("removed SMB account produced a local output file", err)
	}
	t.Log("removed stock SMB account refused at authentication after reviewed restart")
}

type stockSMBRevocationPeer struct {
	readAgain   func()
	checkClosed func()
}

// Check only this fixture's owned client. An interactive command that
// transparently reconnected would change the local TCP port or socket inode.
func stockSMBSessionSocket(t *testing.T, pid int, addr string) [2]string {
	t.Helper()
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host != "127.0.0.1" {
		t.Fatal("SMB fixture must use IPv4 loopback")
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join("/proc", strconv.Itoa(pid))
	entries, err := os.ReadDir(filepath.Join(root, "fd"))
	if err != nil {
		t.Fatal(err)
	}
	sockets := make(map[string]bool)
	for _, fd := range entries {
		link, err := os.Readlink(filepath.Join(root, "fd", fd.Name()))
		if err == nil && strings.HasPrefix(link, "socket:[") && strings.HasSuffix(link, "]") {
			sockets[link[len("socket:["):len(link)-1]] = true
		}
	}
	tcp, err := os.ReadFile(filepath.Join(root, "net", "tcp"))
	if err != nil {
		t.Fatal(err)
	}
	var found [2]string
	for _, line := range strings.Split(string(tcp), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 || fields[3] != "01" || !sockets[fields[9]] {
			continue
		}
		remote := fields[2]
		if remote != fmt.Sprintf("0100007F:%04X", number) && remote != fmt.Sprintf("7F000001:%04X", number) {
			continue
		}
		if found[0] != "" {
			t.Fatal("ambiguous SMB fixture TCP socket")
		}
		found = [2]string{fields[1], fields[9]}
	}
	if found[0] == "" {
		t.Fatal("expected one established SMB fixture TCP socket")
	}
	return found
}

func startStockSMBRevocationPeer(t *testing.T, ctx context.Context, addr, share, user, password, source string) stockSMBRevocationPeer {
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
	readExact := func(name string) {
		t.Helper()
		if _, err := io.WriteString(input, "get witness.bin "+name+"\n"); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(3 * time.Second)
		for {
			b, _ := os.ReadFile(filepath.Join(root, name))
			if bytes.Equal(b, want) {
				return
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
	}
	readExact("before.bin")
	original := stockSMBSessionSocket(t, peer.Process.Pid, addr)
	return stockSMBRevocationPeer{
		readAgain: func() {
			readExact("same-credential.bin")
			if stockSMBSessionSocket(t, peer.Process.Pid, addr) != original {
				t.Fatal("stock SMB client reconnected after unchanged credential replacement")
			}
		},
		checkClosed: func() {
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
		},
	}
}
