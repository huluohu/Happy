package main

import (
	"context"
	"happy.local/happy/internal/core"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDeviceAuthorizationStartupDefaultOffAndExplicitHTTPS(t *testing.T) {
	if e := configureDeviceAuthorizationStartup(nil, false); e != nil {
		t.Fatal(e)
	}
	if e := configureDeviceAuthorizationStartup(nil, true); e == nil {
		t.Fatal("nil activated")
	}
	for _, tt := range []struct {
		origin, input, passOrigin, rp string
		valid                         bool
	}{
		{origin: "https://localhost:16666", input: "owned-private.json", passOrigin: "https://localhost:16666", rp: "localhost", valid: true},
		{},
		{origin: "http://localhost:16666", input: "owned-private.json", passOrigin: "http://localhost:16666", rp: "localhost"},
		{origin: "https://localhost:16666", passOrigin: "https://localhost:16666", rp: "localhost"},
		{origin: "https://localhost:16666", input: "owned-private.json", rp: "localhost"},
		{origin: "https://localhost:16666", input: "owned-private.json", passOrigin: "https://localhost:16667", rp: "localhost"},
		{origin: "https://localhost:16666", input: "owned-private.json", passOrigin: "https://localhost:16666", rp: "foreign.invalid"},
		{origin: "https://localhost:16666/", input: "owned-private.json", passOrigin: "https://localhost:16666/", rp: "localhost"},
	} {
		e := validateDeviceAuthorizationStartup(true, tt.origin, tt.input, tt.passOrigin, tt.rp)
		if (e == nil) != tt.valid {
			t.Fatalf("metadata %q: %v", tt.origin, e)
		}
	}
	g, e := core.Open(filepath.Join(t.TempDir(), "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	if e = configurePasskeyStartup(g, "https://localhost:16666", "localhost"); e != nil {
		t.Fatal(e)
	}
	if e = configureDeviceAuthorizationStartup(g, true); e == nil || g.DeviceAuthorizationOrigin() != "" {
		t.Fatal("bootstrap mode activated", e)
	}
}
func TestDeviceAuthorizationCLIClosedModesAndEmptyFlag(t *testing.T) {
	for _, value := range []string{"true", "false"} {
		for _, mode := range []struct{ arg, want string }{{"--healthcheck", "healthcheck_conflict"}, {"--recovery-inspect=owned", "recovery_inspection_conflict"}, {"--identity-action=initialize", "device_authorization_lifecycle_conflict"}, {"--identity-input=owned", "device_authorization_lifecycle_conflict"}, {"--identity-action=", "device_authorization_lifecycle_conflict"}} {
			t.Run(value+mode.arg, func(t *testing.T) {
				deviceCLIReject(t, []string{mode.arg, "--device-authorization=" + value}, mode.want)
			})
		}
	}
	deviceCLIReject(t, []string{"--device-authorization="}, "invalid boolean value")
	deviceCLIReject(t, []string{"--device-authorization=true"}, "device_authorization_configuration_invalid")
	deviceCLIReject(t, []string{"--device-authorization=true", "--passkey-origin=http://localhost:16666", "--passkey-rp-id=localhost"}, "device_authorization_configuration_invalid")
}
func deviceCLIReject(t *testing.T, args []string, want string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dir := filepath.Join(t.TempDir(), "must-not-open")
	argv := append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--", "--data=" + dir}, args...)
	cmd := exec.CommandContext(ctx, os.Args[0], argv...)
	cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
	out, e := cmd.CombinedOutput()
	if e == nil || !strings.Contains(string(out), want) {
		t.Fatalf("native admission %v: %v %s", args, e, out)
	}
	if _, e = os.Stat(dir); !os.IsNotExist(e) {
		t.Fatal("invalid startup performed state I/O", e)
	}
}

func TestDeviceAuthorizationCLIRejectsBareBoolTrailingValue(t *testing.T) {
	// The common argument gate rejects the trailing positional value before
	// device-specific checks, storage admission, or TLS loading.
	deviceCLIReject(t, []string{"--management-origin=https://localhost:16666", "--management-tls-input=must-not-open", "--passkey-origin=https://localhost:16666", "--passkey-rp-id=localhost", "--device-authorization", "false"}, "invalid_service_storage_arguments")
}
func TestDeviceAuthorizationNativeBootstrapDoesNotMintCredential(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private-state")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	input, _, _ := nativeManagementTLSFixture(t, dir)
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	bind := listener.Addr().String()
	_, port, _ := net.SplitHostPort(bind)
	listener.Close()
	origin := "https://localhost:" + port
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRcloneCLIHelperProcess$", "--", "--data="+dir, "--listen="+bind, "--management-origin="+origin, "--management-tls-input="+input, "--passkey-origin="+origin, "--passkey-rp-id=localhost", "--device-authorization=true")
	cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
	out, e := cmd.CombinedOutput()
	if e == nil || !strings.Contains(string(out), "device_authorization_formal_identity_required") {
		t.Fatal("bootstrap activated or wrong native admission", e, string(out))
	}
	for _, name := range []string{"access-token", "state.json"} {
		if _, e = os.Stat(filepath.Join(dir, name)); !os.IsNotExist(e) {
			t.Fatal("failed device bootstrap minted state/credential", name, e)
		}
	}
}
