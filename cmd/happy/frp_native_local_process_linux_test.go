//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

func TestNativeManagedFRPLocalForwardsOwnedTCPAndStops(t *testing.T) {
	frps, frpc := os.Getenv("HAPPY_NATIVE_FRPS"), os.Getenv("HAPPY_NATIVE_FRPC")
	if frps == "" || frpc == "" {
		t.Skip("exact provisioned FRP runtime fixture required")
	}
	digest := func(path string) string {
		t.Helper()
		data, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		return fmt.Sprintf("%x", sha256.Sum256(data))
	}
	expected := []byte("verified owned relayed content\x00\xff")
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/owned-fixture" {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(expected)))
		w.Write(expected)
	}))
	defer target.Close()
	getPort := func(address string) int {
		t.Helper()
		_, p, e := net.SplitHostPort(address)
		if e != nil {
			t.Fatal(e)
		}
		n, e := strconv.Atoi(p)
		if e != nil {
			t.Fatal(e)
		}
		return n
	}
	local := rawFreeTCP4Address(t)
	control := rawFreeTCP4Address(t)
	for control == local {
		control = rawFreeTCP4Address(t)
	}
	relay := rawFreeTCP4Address(t)
	for relay == local || relay == control {
		relay = rawFreeTCP4Address(t)
	}
	base := t.TempDir()
	data, settings := filepath.Join(base, "data"), filepath.Join(base, "config")
	for _, p := range []string{data, settings} {
		if e := os.Mkdir(p, 0700); e != nil {
			t.Fatal(e)
		}
	}
	profile := filepath.Join(settings, "frp.json")
	setup := core.NativeFRPLocalProfile{Version: 1, ServerBinary: frps, ServerSHA256: digest(frps), ClientBinary: frpc, ClientSHA256: digest(frpc),
		ControlPort: getPort(control), RelayPort: getPort(relay), TargetPort: getPort(target.Listener.Addr().String()), Mode: "tcp", FastLink: true}
	raw, _ := json.Marshal(setup)
	if e := os.WriteFile(profile, raw, 0600); e != nil {
		t.Fatal(e)
	}
	ownCA := reloadCA(t, 1)
	input, _ := ownCA.material(t, 2, time.Now().Add(time.Hour))
	tlsPath := filepath.Join(data, "tls.json")
	if e := os.WriteFile(tlsPath, input, 0600); e != nil {
		t.Fatal(e)
	}
	policy, e := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"native local FRP fixture","license":"CC0","entries":["blocked synthetic password"]}`))
	if e != nil {
		t.Fatal(e)
	}
	keeper, e := core.OpenLocalIdentity(filepath.Join(data, "state.json"), policy)
	if e != nil {
		t.Fatal(e)
	}
	init, e := keeper.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "frp-owner", DisplayName: "FRP Owner"}, "trusted FRP fixture private passphrase")
	if e == nil {
		_, e = keeper.Execute(init.ID, true)
	}
	keeper.Close()
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 18*time.Second)
	defer cancel()
	serverName := "localhost"
	origin := "https://" + net.JoinHostPort(serverName, strconv.Itoa(getPort(local)))
	args := []string{"--data=" + data, "--listen=" + local, "--management-origin=" + origin, "--management-tls-input=" + tlsPath, "--frp-native-local-profile=" + profile}
	cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, args...)...)
	cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
	if bin := os.Getenv("HAPPY_NATIVE_FRP_WITNESS_BINARY"); bin != "" {
		cmd = exec.CommandContext(ctx, bin, args...)
	}
	logs, e := os.Create(filepath.Join(t.TempDir(), "native.log"))
	if e != nil {
		t.Fatal(e)
	}
	defer logs.Close()
	cmd.Stdout, cmd.Stderr = logs, logs
	if e := cmd.Start(); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			cancel()
			<-done
		}
		if t.Failed() {
			out, _ := os.ReadFile(logs.Name())
			t.Log(string(out))
		}
	}
	defer stop()
	roots := x509.NewCertPool()
	roots.AddCert(ownCA.cert)
	transports := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: serverName}, DialContext: func(ctx context.Context, _ string, address string) (net.Conn, error) {
		if address != net.JoinHostPort(serverName, strconv.Itoa(getPort(local))) {
			return nil, fmt.Errorf("unexpected management target")
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp4", local)
	}}
	defer transports.CloseIdleConnections()
	admin := &http.Client{Transport: transports, Timeout: 2 * time.Second}
	appAvailable := false
	started := time.Now()
	for time.Since(started) < 8*time.Second {
		res, e := admin.Get(origin + "/api/auth/mode")
		if e == nil {
			res.Body.Close()
			if res.StatusCode == 200 {
				appAvailable = true
				break
			}
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !appAvailable {
		t.Fatal("native FRP-enabled management server did not start")
	}
	payloadClient := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 800 * time.Millisecond}
	defer payloadClient.CloseIdleConnections()
	verifyTraffic := func() {
		t.Helper()
		started = time.Now()
		for time.Since(started) < 7*time.Second {
			res, e := payloadClient.Get("http://" + relay + "/owned-fixture")
			if e == nil {
				raw, err := io.ReadAll(io.LimitReader(res.Body, 1024))
				res.Body.Close()
				if err == nil && res.StatusCode == 200 && bytes.Equal(raw, expected) {
					return
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatal("no exact owned TCP forwarding through the native Happy process")
	}
	verifyTraffic()
	stop()
	for _, address := range []string{control, relay} {
		if c, e := net.DialTimeout("tcp4", address, 200*time.Millisecond); e == nil {
			c.Close()
			t.Fatal("managed child listener survived Happy shutdown")
		}
	}
	t.Log("real pinned FRP child processes forwarded exact owned bytes and exited with native Happy")
}

func TestManagedFRPSharedSupervisorReplacesOwnedConnector(t *testing.T) {
	frps, frpc := os.Getenv("HAPPY_NATIVE_FRPS"), os.Getenv("HAPPY_NATIVE_FRPC")
	if frps == "" || frpc == "" {
		t.Skip("exact provisioned FRP runtime fixture required")
	}
	hash := func(path string) string {
		t.Helper()
		b, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		return fmt.Sprintf("%x", sha256.Sum256(b))
	}
	marker := []byte("owned connector recovery fixture\x00\xff")
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(marker) }))
	defer target.Close()
	number := func(addr string) int { _, s, _ := net.SplitHostPort(addr); n, _ := strconv.Atoi(s); return n }
	port, targetPort := number(rawFreeTCP4Address(t)), number(target.Listener.Addr().String())
	for port == targetPort {
		port = number(rawFreeTCP4Address(t))
	}
	relay := number(rawFreeTCP4Address(t))
	for relay == port || relay == targetPort {
		relay = number(rawFreeTCP4Address(t))
	}
	profile := core.NativeFRPLocalProfile{Version: 1, ServerBinary: frps, ServerSHA256: hash(frps), ClientBinary: frpc, ClientSHA256: hash(frpc),
		ControlPort: port, RelayPort: relay, TargetPort: targetPort, Mode: "tcp", FastLink: true}
	seen := make(chan *os.Process, 4)
	ctx, done := context.WithTimeout(t.Context(), 18*time.Second)
	defer done()
	runtime, e := startManagedFRPLocalObserved(ctx, profile, func(role string, child *os.Process) {
		if role == "frpc" {
			seen <- child
		}
	})
	if e != nil {
		t.Fatal(e)
	}
	defer runtime.Close()
	receive := func() *os.Process {
		t.Helper()
		select {
		case child := <-seen:
			return child
		case <-time.After(5 * time.Second):
			t.Fatal("missing managed connector")
			return nil
		}
	}
	relayClient := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 800 * time.Millisecond}
	verify := func() {
		t.Helper()
		until := time.Now().Add(6 * time.Second)
		for time.Now().Before(until) {
			r, e := relayClient.Get("http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(relay)))
			if e == nil {
				b, e := io.ReadAll(io.LimitReader(r.Body, 1024))
				r.Body.Close()
				if e == nil && r.StatusCode == 200 && bytes.Equal(b, marker) {
					return
				}
			}
			time.Sleep(40 * time.Millisecond)
		}
		t.Fatal("managed supervisor did not recover exact bytes")
	}
	first := receive()
	verify()
	if e := first.Signal(syscall.SIGKILL); e != nil {
		t.Fatal(e)
	}
	if second := receive(); second.Pid == first.Pid {
		t.Fatal("managed worker was not replaced")
	}
	verify()
}
