package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

// Opt-in dual-runtime witness. The mounted Vue app exchanges real HTTPS
// management traffic with the native process; the business path is real UDP.
func TestAssistantServiceActualVueNativeHTTPS(t *testing.T) {
	if os.Getenv("HAPPY_ASSISTANT_NATIVE_VUE") != "1" {
		t.Skip("enable the isolated native Vue/HTTPS witness")
	}
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	policy, err := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned assistant fixture","license":"CC0 test fixture","entries":["blocked synthetic password"]}`))
	if err != nil {
		t.Fatal(err)
	}
	local, err := core.OpenLocalIdentity(filepath.Join(dir, "state.json"), policy)
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	password := "synthetic isolated native assistant fixture"
	initial, err := local.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "startup-owner", DisplayName: "Native fixture owner"}, password)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = local.Execute(initial.ID, true); err != nil {
		t.Fatal(err)
	}
	local.Close()

	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	bind := tcp.Addr().String()
	_, port, err := net.SplitHostPort(bind)
	if err != nil {
		t.Fatal(err)
	}
	tcp.Close()
	origin := "https://localhost:" + port
	tlsPath, ca, roots := nativeManagementTLSFixture(t, dir)
	startNativeDeviceProcess(t, dir, bind, origin, tlsPath, "", roots)

	udp := func() *net.UDPConn {
		t.Helper()
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	listener := udp()
	listen := listener.LocalAddr().String()
	target := udp()
	listener.Close()
	go func() {
		buf := make([]byte, 256)
		for {
			n, peer, err := target.ReadFromUDP(buf)
			if err != nil {
				return
			}
			target.WriteToUDP(append([]byte("echo:"), buf[:n]...), peer)
		}
	}()

	owner := nativeDeviceHTTPClient(t, bind, origin, roots)
	owner.passwordLogin(t, password)
	var plan core.Plan
	if e := json.Unmarshal(owner.require(t, "/api/preview", core.Spec{Kind: "udp", Name: "native-udp", Listen: listen, Target: target.LocalAddr().String(), UDPIdleSeconds: 30, UDPMaxSessions: 2}), &plan); e != nil || plan.ID == "" {
		t.Fatal("actual disabled forward setup review", e)
	}
	owner.require(t, "/api/execute", map[string]any{"planId": plan.ID, "key": "k-" + strings.Repeat("b", 32), "confirm": true})
	u, err := url.Parse(origin)
	if err != nil {
		t.Fatal(err)
	}
	var cookies []string
	for _, cookie := range owner.client.Jar.Cookies(u) {
		cookies = append(cookies, cookie.Name+"="+cookie.Value)
	}
	if len(cookies) == 0 {
		t.Fatal("actual administrator login did not yield a session")
	}
	witness, err := filepath.Abs("../../web/tests/fixtures/assistant-native-https-witness.ts")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 26*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "--experimental-strip-types", witness)
	cmd.Env = append(os.Environ(), "ASSISTANT_FIXTURE_ORIGIN="+origin, "ASSISTANT_FIXTURE_CA="+ca, "ASSISTANT_FIXTURE_COOKIE="+strings.Join(cookies, "; "), "ASSISTANT_FIXTURE_SESSION="+owner.stamp, "ASSISTANT_FIXTURE_OWNER="+owner.owner, "ASSISTANT_FIXTURE_UDP="+listen)
	out, err := cmd.CombinedOutput()
	if err != nil || !bytes.Contains(out, []byte("native-vue-https-udp-cycle-ok")) {
		t.Fatalf("native Vue assistant witness: %v\n%s", err, out)
	}
	t.Log(strings.TrimSpace(string(out)))
}
