package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"happy.local/happy/internal/core"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
	"time"
)

func formalRunnerFixture(t *testing.T, enrolled bool) (formalContainerProfile, net.Listener, string) {
	t.Helper()
	dir, _ := formalProfileFixture(t, enrolled)
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { l.Close() })
	_, port, _ := net.SplitHostPort(l.Addr().String())
	m := formalProfileWire(t, dir)
	m["listen"] = l.Addr().String()
	m["bind"] = "0.0.0.0:" + port
	m["origin"] = "https://localhost:" + port
	p, e := parseFormalContainerProfile(formalProfileBytes(t, m))
	if e != nil {
		t.Fatal(e)
	}
	return p, l, dir
}
func formalOwnedBinder(t *testing.T, p formalContainerProfile, l net.Listener) func(string, string) (net.Listener, error) {
	t.Helper()
	return func(network, address string) (net.Listener, error) {
		if network != "tcp4" || address != p.bind {
			t.Errorf("production bind intent changed")
		}
		return l, nil
	}
}
func assertFormalRunnerReleased(t *testing.T, p formalContainerProfile, l net.Listener) {
	t.Helper()
	probe, e := net.Listen("tcp4", l.Addr().String())
	if e != nil {
		t.Fatal("listener not released", e)
	}
	probe.Close()
	g, e := core.Open(filepath.Join(p.data, "state.json"))
	if e != nil {
		t.Fatal("state lock not released", e)
	}
	g.Close()
	if _, e := os.Stat(filepath.Join(p.data, "access-token")); !os.IsNotExist(e) {
		t.Fatal("bootstrap created")
	}
}
func TestFormalContainerRunnerOwnedHTTPSLoginLogoutCleanup(t *testing.T) {
	p, l, dir := formalRunnerFixture(t, true)
	_, ca, roots := nativeManagementTLSFixture(t, dir)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- serveFormalContainer(ctx, p, formalOwnedBinder(t, p, l), fstest.MapFS{"index.html": {Data: []byte("owned-formal-ui")}})
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("runner failed to stop")
		}
	}()
	// Only the real owned loopback listener is used. No wildcard syscall occurs.
	deadline := time.After(5 * time.Second)
	ready := false
	for !ready {
		select {
		case e := <-done:
			done <- e
			t.Fatal("runner exited before readiness", e)
		case <-deadline:
			t.Fatal("readiness timeout")
		default:
		}
		if checkManagementHTTPS(p.listen, p.origin, ca) == nil {
			ready = true
		} else {
			time.Sleep(10 * time.Millisecond)
		}
	}
	jar, _ := cookiejar.New(nil)
	transport := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: "localhost"}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", p.listen)
	}}
	defer transport.CloseIdleConnections()
	c := &dockerContainerClient{client: &http.Client{Jar: jar, Transport: transport, Timeout: 2 * time.Second}, origin: p.origin}
	if status, _ := c.call(t, "/api/state", nil); status != 401 {
		t.Fatal("unauthenticated state admitted", status)
	}
	c.login(t, "profile-owner", "synthetic formal container private phrase")
	// The old console keeps its own address; the root belongs to the new one.
	if raw := c.ok(t, "/legacy/", nil); string(raw) != "owned-formal-ui" {
		t.Fatal("the legacy UI is not served under /legacy")
	}
	for _, path := range []string{"/api/assistant/local/descriptor", "/api/ddns/cloudflare/descriptor", "/api/mcp/grants"} {
		var d struct{ Available bool }
		if e := json.Unmarshal(c.ok(t, path, nil), &d); e != nil || d.Available {
			t.Fatal("native-only capability enabled", path, e)
		}
	}
	req, _ := http.NewRequest("GET", p.origin+"/health/ready", nil)
	req.Host = p.listen
	res, e := c.client.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatal("Host alias admitted")
	}
	req, _ = http.NewRequest("POST", p.origin+"/api/logout", nil)
	req.Header.Set("Origin", "https://wrong.invalid")
	res, e = c.client.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatal("wrong Origin admitted")
	}
	c.ok(t, "/api/logout", map[string]any{})
	if status, _ := c.call(t, "/api/state", nil); status != 401 {
		t.Fatal("logout retained authority", status)
	}
	cancel()
	select {
	case e := <-done:
		done <- e
		if e != nil {
			t.Fatal("normal stop failed", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("normal stop timed out")
	}
	assertFormalRunnerReleased(t, p, l)
}
func TestFormalContainerRunnerPrebindAndOwnerFailureOrdering(t *testing.T) {
	p, l, _ := formalRunnerFixture(t, false)
	calls := 0
	binder := func(n, a string) (net.Listener, error) { calls++; return nil, errors.New("private-marker") }
	if e := serveFormalContainer(context.Background(), p, binder, nil); e == nil || e.Error() != "formal_container_listener_unavailable" || calls != 1 {
		t.Fatal("bind failure order/diagnostic", e, calls)
	}
	if _, e := os.Stat(filepath.Join(p.data, "state.json.lock")); !os.IsNotExist(e) {
		t.Fatal("bind failure opened state")
	}
	if e := serveFormalContainer(context.Background(), p, formalOwnedBinder(t, p, l), nil); e == nil || e.Error() != "formal_container_owner_required" {
		t.Fatal("owner gate not reached after prebind", e)
	}
	if _, e := os.Stat(filepath.Join(p.data, "state.json")); !os.IsNotExist(e) {
		t.Fatal("owner failure saved state")
	}
	assertFormalRunnerReleased(t, p, l)
}

type formalFailAccept struct{ net.Listener }

func (l formalFailAccept) Accept() (net.Conn, error) {
	return nil, errors.New("private-listener-marker")
}
func TestFormalContainerRunnerServeFailureAndCancelledInput(t *testing.T) {
	p, l, dir := formalRunnerFixture(t, true)
	nativeManagementTLSFixture(t, dir)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	calls := 0
	binder := func(n, a string) (net.Listener, error) { calls++; return l, nil }
	if e := serveFormalContainer(ctx, p, binder, nil); e == nil || e.Error() != "formal_container_cancelled" || calls != 0 {
		t.Fatal("cancelled startup touched listener", e)
	}
	if e := serveFormalContainer(context.Background(), p, func(n, a string) (net.Listener, error) { return formalFailAccept{l}, nil }, nil); e == nil || e.Error() != "formal_container_serve_unavailable" {
		t.Fatal("serve failure leaked diagnostic", e)
	}
	assertFormalRunnerReleased(t, p, l)
}

func TestFormalContainerRunnerInvalidInputsNeverBind(t *testing.T) {
	p, l, _ := formalRunnerFixture(t, false)
	calls := 0
	bind := func(string, string) (net.Listener, error) { calls++; return l, nil }
	if e := serveFormalContainer(nil, p, bind, nil); e == nil || e.Error() != "formal_container_startup_invalid" {
		t.Fatal("nil context admitted", e)
	}
	if e := serveFormalContainer(context.Background(), p, nil, nil); e == nil || e.Error() != "formal_container_startup_invalid" {
		t.Fatal("nil binder admitted", e)
	}
	if e := serveFormalContainer(context.Background(), formalContainerProfile{}, bind, nil); e == nil || e.Error() != "formal_container_profile_invalid" {
		t.Fatal("invalid profile admitted", e)
	}
	if calls != 0 {
		t.Fatal("invalid startup bound socket")
	}
}

func TestFormalContainerRunnerBinderCancellationAndNilResult(t *testing.T) {
	p, l, _ := formalRunnerFixture(t, false)
	if e := serveFormalContainer(context.Background(), p, func(string, string) (net.Listener, error) { return nil, nil }, nil); e == nil || e.Error() != "formal_container_listener_unavailable" {
		t.Fatal("nil listener escaped", e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if e := serveFormalContainer(ctx, p, func(string, string) (net.Listener, error) { cancel(); return l, nil }, nil); e == nil || e.Error() != "formal_container_cancelled" {
		t.Fatal("postbind cancellation reached custody", e)
	}
	if _, e := os.Stat(filepath.Join(p.data, "state.json.lock")); !os.IsNotExist(e) {
		t.Fatal("cancelled bind still opened state")
	}
	probe, e := net.Listen("tcp4", l.Addr().String())
	if e != nil {
		t.Fatal("cancelled bind leaked listener", e)
	}
	probe.Close()
}
