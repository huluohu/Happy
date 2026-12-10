package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

func newManagementCustodyProcess(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, args...)...)
	cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
	return cmd
}

func copyManagementCustodyFixture(t *testing.T, from, to string) {
	t.Helper()
	raw, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestManagementTLSStaticProcessAdmissionAndPlainDefault(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	different := filepath.Join(t.TempDir(), "different")
	for _, path := range []string{dir, different} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	policy, err := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned TLS process fixture","license":"CC0 fixture","entries":["blocked synthetic fixture"]}`))
	if err != nil {
		t.Fatal(err)
	}
	local, err := core.OpenLocalIdentity(filepath.Join(dir, "state.json"), policy)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := local.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "fixture-owner", DisplayName: "Owned TLS process fixture"}, "synthetic openwrt https custody passphrase")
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
	defer listener.Close()
	addr := listener.Addr().String()
	origin, bundle, ca, err := managementTLSCustodyPaths(dir, addr)
	if err != nil {
		t.Fatal(err)
	}
	_, publicA, _ := nativeManagementTLSFixture(t, dir, true)
	otherInput, publicB, _ := nativeManagementTLSFixture(t, different, true)
	copyManagementCustodyFixture(t, publicA, ca)
	base := []string{"--data=" + dir, "--listen=" + addr}
	https := append(append([]string{}, base...), "--management-origin="+origin, "--management-tls-input="+bundle, "--management-trust-ca")

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	if out, err := newManagementCustodyProcess(ctx, "management-tls-check", base[0], base[1]).CombinedOutput(); err != nil || len(out) != 0 {
		t.Fatal("owned local check was not a silent success", err)
	}
	// Keep the address occupied. A mistaken serve-first startup would get
	// an address-in-use error instead of the exact trust admission result.
	copyManagementCustodyFixture(t, otherInput, bundle)
	if out, err := newManagementCustodyProcess(ctx, https...).CombinedOutput(); err == nil || !bytes.Equal(out, []byte("management_tls_trust_invalid")) {
		t.Fatal("bundle switched after loader preflight must fail before bind")
	}
	copyManagementCustodyFixture(t, publicB, ca)
	// Now replace only the locally trusted anchor after a successful scan.
	if out, err := newManagementCustodyProcess(ctx, "management-tls-check", base[0], base[1]).CombinedOutput(); err != nil || len(out) != 0 {
		t.Fatal("owned replacement pair did not pass local check", err)
	}
	copyManagementCustodyFixture(t, publicA, ca)
	if out, err := newManagementCustodyProcess(ctx, https...).CombinedOutput(); err == nil || !bytes.Equal(out, []byte("management_tls_trust_invalid")) {
		t.Fatal("CA switched after local check must fail before bind")
	}
	if err := os.Remove(ca); err != nil {
		t.Fatal(err)
	}
	if out, err := newManagementCustodyProcess(ctx, https...).CombinedOutput(); err == nil || !bytes.Equal(out, []byte("management_tls_trust_invalid")) {
		t.Fatal("missing trust CA must fail before bind")
	}

	listener.Close()
	start := func(args []string) func() {
		t.Helper()
		child := newManagementCustodyProcess(ctx, args...)
		if err := child.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- child.Wait() }()
		var once sync.Once
		stop := func() {
			once.Do(func() {
				_ = child.Process.Signal(os.Interrupt)
				select {
				case <-done:
				case <-time.After(2 * time.Second):
					_ = child.Process.Kill()
					<-done
				}
			})
		}
		t.Cleanup(stop)
		return stop
	}
	waitReady := func(check func() error, notReady string) {
		t.Helper()
		until := time.Now().Add(8 * time.Second)
		for check() != nil {
			if time.Now().After(until) {
				t.Fatal(notReady)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	copyManagementCustodyFixture(t, publicB, ca)
	stopSecure := start(https)
	waitReady(func() error { return checkManagementHTTPS(addr, origin, ca) }, "correct scoped TLS material did not serve")
	if checkManagementHealth(addr) == nil {
		t.Fatal("explicit HTTPS startup also served cleartext management")
	}
	stopSecure()
	if err := os.Remove(ca); err != nil {
		t.Fatal(err)
	}
	_ = start(base)
	waitReady(func() error { return checkManagementHealth(addr) }, "default loopback HTTP is no longer ready without the TLS opt-in")
	if checkManagementHTTPS(addr, origin, publicA) == nil {
		t.Fatal("default loopback HTTP unexpectedly switched its transport")
	}
}
