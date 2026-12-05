package main

import (
	"context"
	"encoding/json"
	"happy.local/happy/internal/core"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func formalProfileWire(t *testing.T, dir string) map[string]any {
	t.Helper()
	return map[string]any{"version": 1, "listen": "127.0.0.1:16666", "bind": "0.0.0.0:16666", "managementNetwork": "172.30.0.0/24", "origin": "https://localhost:16666", "tlsInput": filepath.Join(dir, "management-tls.json"), "data": dir, "passwordPolicy": filepath.Join(dir, "policy.json")}
}
func formalProfileBytes(t *testing.T, m map[string]any) []byte {
	t.Helper()
	b, e := json.Marshal(m)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func formalProfileFixture(t *testing.T, enrolled bool) (string, []byte) {
	t.Helper()
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	policy := filepath.Join(dir, "policy.json")
	if e := os.WriteFile(policy, []byte(`{"version":1,"source":"owned formal profile fixture","license":"CC0 test","entries":["known rejected synthetic phrase"]}`), 0600); e != nil {
		t.Fatal(e)
	}
	if enrolled {
		input := filepath.Join(dir, "input.json")
		if e := os.WriteFile(input, []byte(`{"username":"profile-owner","displayName":"Profile fixture","newPassword":"synthetic formal container private phrase","confirmPassword":"synthetic formal container private phrase"}`), 0600); e != nil {
			t.Fatal(e)
		}
		if e := executeLocalIdentity(context.Background(), dir, "initialize", input, policy, io.Discard, func(context.Context, core.LocalIdentityPlan) bool { return true }); e != nil {
			t.Fatal(e)
		}
	}
	return dir, formalProfileBytes(t, formalProfileWire(t, dir))
}
func TestFormalContainerProfileClosedVersionedContract(t *testing.T) {
	dir := t.TempDir()
	good := formalProfileBytes(t, formalProfileWire(t, dir))
	if _, e := parseFormalContainerProfile(good); e != nil {
		t.Fatal("valid formal container profile rejected", e)
	}
	cases := map[string][]byte{"duplicate": append([]byte(`{"version":1,`), good[1:]...), "trailing": append(append([]byte{}, good...), []byte(` {}`)...), "array": []byte(`[]`), "oversize": []byte(strings.Repeat(" ", 16385))}
	for k := range formalProfileWire(t, dir) {
		m := formalProfileWire(t, dir)
		delete(m, k)
		cases["missing-"+k] = formalProfileBytes(t, m)
		m = formalProfileWire(t, dir)
		m[k] = nil
		cases["null-"+k] = formalProfileBytes(t, m)
	}
	for name, pair := range map[string][2]any{"version": {"version", 2}, "plaintext": {"origin", "http://localhost:16666"}, "port": {"origin", "https://localhost:16667"}, "network": {"managementNetwork", "0.0.0.0/0"}, "unmasked": {"managementNetwork", "172.30.0.4/24"}, "bind": {"bind", "127.0.0.1:16666"}, "no-bind": {"bind", ""}, "listen": {"listen", "localhost:16666"}, "relative": {"tlsInput", "relative"}, "unclean": {"data", "/private/../data"}, "empty-policy": {"passwordPolicy", ""}, "ai": {"localAI", true}, "cf": {"ddnsCloudflareInput", "/private/secret"}, "mcp": {"mcpStdio", true}, "identity": {"identityAction", "initialize"}} {
		m := formalProfileWire(t, dir)
		m[pair[0].(string)] = pair[1]
		cases[name] = formalProfileBytes(t, m)
	}
	for name, b := range cases {
		t.Run(name, func(t *testing.T) {
			if _, e := parseFormalContainerProfile(b); e == nil {
				t.Fatal("unsafe configuration accepted")
			}
		})
	}
}
func TestFormalContainerProfileMissingOwnerPrecedesTLSAndLeavesNoBootstrap(t *testing.T) {
	dir, b := formalProfileFixture(t, false)
	p, e := parseFormalContainerProfile(b)
	if e != nil {
		t.Fatal(e)
	}
	h, e := openFormalContainerProfile(p)
	if h != nil || e == nil || e.Error() != "formal_container_owner_required" {
		t.Fatal("missing owner did not fail before missing TLS", e)
	}
	for _, name := range []string{"state.json", "access-token", "state.json.identity-required"} {
		if _, e := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(e) {
			t.Fatal("failed startup wrote", name, e)
		}
	}
	// The real state lock must be released after failure.
	g, e := core.Open(filepath.Join(dir, "state.json"))
	if e != nil {
		t.Fatal("failed startup leaked state lock", e)
	}
	g.Close()
}
func TestFormalContainerProfilePendingAndCorruptStatePrecedeTLS(t *testing.T) {
	for _, kind := range []string{"pending", "corrupt"} {
		t.Run(kind, func(t *testing.T) {
			dir, b := formalProfileFixture(t, false)
			name := "state.json"
			value := []byte(`{"broken":`)
			if kind == "pending" {
				name += ".identity-pending"
				value = []byte("unfinished")
			}
			path := filepath.Join(dir, name)
			if e := os.WriteFile(path, value, 0600); e != nil {
				t.Fatal(e)
			}
			p, e := parseFormalContainerProfile(b)
			if e != nil {
				t.Fatal(e)
			}
			h, e := openFormalContainerProfile(p)
			if h != nil || e == nil || strings.Contains(e.Error(), "management_tls") {
				t.Fatal("identity corruption reached TLS", e)
			}
			after, e := os.ReadFile(path)
			if e != nil || string(after) != string(value) {
				t.Fatal("failure rewrote source")
			}
			if _, e := os.Lstat(filepath.Join(dir, "access-token")); !os.IsNotExist(e) {
				t.Fatal("bootstrap created")
			}
		})
	}
}
func TestFormalContainerProfileStrictPolicyAndZeroValue(t *testing.T) {
	if h, e := openFormalContainerProfile(formalContainerProfile{}); h != nil || e == nil {
		t.Fatal("zero profile accepted")
	}
	dir, b := formalProfileFixture(t, false)
	if e := os.WriteFile(filepath.Join(dir, "policy.json"), []byte(`{}`), 0600); e != nil {
		t.Fatal(e)
	}
	p, e := parseFormalContainerProfile(b)
	if e != nil {
		t.Fatal(e)
	}
	h, e := openFormalContainerProfile(p)
	if h != nil || e == nil || e.Error() != "password_policy_unavailable" {
		t.Fatal("invalid policy did not fail closed", e)
	}
	if _, e := os.Stat(filepath.Join(dir, "state.json.lock")); !os.IsNotExist(e) {
		t.Fatal("bad policy acquired state custody")
	}
}
func TestFormalContainerProfileRealOwnerTLSAndLockLifetime(t *testing.T) {
	dir, b := formalProfileFixture(t, true)
	p, e := parseFormalContainerProfile(b)
	if e != nil {
		t.Fatal(e)
	}
	// Owner accepted, but missing TLS must still fail and release the lock.
	if h, e := openFormalContainerProfile(p); h != nil || e == nil || e.Error() != "management_tls_unavailable" {
		t.Fatal("owner did not reach TLS custody", e)
	}
	nativeManagementTLSFixture(t, dir)
	before, e := os.ReadFile(filepath.Join(dir, "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	h, e := openFormalContainerProfile(p)
	if e != nil {
		t.Fatal("formal profile failed", e)
	}
	defer h.Close()
	if h.gateway.AuthenticationMode() != "local-account" || h.tls == nil {
		t.Fatal("missing formal resources")
	}
	if _, e := h.gateway.AuthenticateIdentity("profile-owner", "synthetic formal container private phrase", "formal-profile-test"); e != nil {
		t.Fatal(e)
	}
	if g, e := core.Open(filepath.Join(dir, "state.json")); e == nil {
		g.Close()
		t.Fatal("profile did not hold real state lock")
	}
	if _, e := os.Stat(filepath.Join(dir, "access-token")); !os.IsNotExist(e) {
		t.Fatal("formal startup created bootstrap")
	}
	after, e := os.ReadFile(filepath.Join(dir, "state.json"))
	if e != nil || string(after) != string(before) {
		t.Fatal("startup rewrote unchanged state")
	}
	h.Close()
	h.Close()
	g, e := core.Open(filepath.Join(dir, "state.json"))
	if e != nil {
		t.Fatal("close leaked lock", e)
	}
	g.Close()
}

// These are real-effect regressions for reused core behavior, not new RED claims.
func TestFormalContainerProfileDenialBeforeBusinessRestore(t *testing.T) {
	dir, b := formalProfileFixture(t, false)
	held, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := held.Addr().String()
	held.Close()
	raw := []byte(`{"schema":2,"version":0,"services":[{"name":"restore-proof","kind":"tcp","listen":"` + addr + `","target":"127.0.0.1:24499","enabled":true}],"jobs":[],"audit":[]}`)
	path := filepath.Join(dir, "state.json")
	if e := os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	p, e := parseFormalContainerProfile(b)
	if e != nil {
		t.Fatal(e)
	}
	if h, e := openFormalContainerProfile(p); h != nil || e == nil || e.Error() != "formal_container_owner_required" {
		t.Fatal("did not reach real formal gate", e)
	}
	after, e := os.ReadFile(path)
	if e != nil || string(after) != string(raw) {
		t.Fatal("denial saved state")
	}
	probe, e := net.Listen("tcp4", addr)
	if e != nil {
		t.Fatal("denial restored business listener", e)
	}
	probe.Close()
	// Positive control proves this exact persisted service is actually restorable.
	g, e := core.Open(path)
	if e != nil {
		t.Fatal("control cannot restore fixture", e)
	}
	defer g.Close()
	if probe, e := net.Listen("tcp4", addr); e == nil {
		probe.Close()
		t.Fatal("control did not occupy service port")
	}
}
func TestFormalContainerProfileExistingLockPrecedesTLS(t *testing.T) {
	dir, b := formalProfileFixture(t, true)
	g, e := core.Open(filepath.Join(dir, "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	p, e := parseFormalContainerProfile(b)
	if e != nil {
		g.Close()
		t.Fatal(e)
	}
	h, e := openFormalContainerProfile(p)
	g.Close()
	if h != nil || e == nil || e.Error() != "state_locked" {
		t.Fatal("competing lock did not precede TLS", e)
	}
	if h, e := openFormalContainerProfile(p); h != nil || e == nil || e.Error() != "management_tls_unavailable" {
		t.Fatal("released lock still refused before TLS", e)
	}
}
func TestFormalContainerProfileDoesNotChangeLegacyPolicyMode(t *testing.T) {
	dir, _ := formalProfileFixture(t, false)
	g, e := openGatewayWithPolicy(filepath.Join(dir, "state.json"), filepath.Join(dir, "missing-policy"))
	if e != nil {
		t.Fatal("legacy mode changed", e)
	}
	defer g.Close()
	if g.AuthenticationMode() != "bootstrap-token" {
		t.Fatal("legacy mode changed")
	}
}
