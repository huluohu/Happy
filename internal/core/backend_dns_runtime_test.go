package core

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestBackendDNSRuntimeLiteralDialTTLAndCanceledLease(t *testing.T) {
	p := newBackendDNSPeer(t)
	s := backendDNSSpec(t, p)
	s.BackendDNS.Addresses = []string{"127.0.0.1"}
	var revoked atomic.Int64
	guard := newBackendDNSRuntime(s, func() { revoked.Add(1) })
	defer guard.close()
	guard.start()
	if e := guard.ensure(context.Background()); e != nil {
		t.Fatal(e)
	}
	before := p.queries()
	if e := guard.ensure(context.Background()); e != nil || p.queries() != before {
		t.Fatal("cache not reused", e)
	}
	deadline := time.Now().Add(3 * time.Second)
	for p.queries() == before && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if p.queries() == before || revoked.Load() != 0 {
		t.Fatal("TTL not revalidated", revoked.Load())
	}
	p.change([]string{"127.0.0.1", "127.0.0.2"}, 1, "")
	deadline = time.Now().Add(3 * time.Second)
	for revoked.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if revoked.Load() != 1 || guard.ensure(context.Background()) == nil {
		t.Fatal("unsafe DNS did not latch", guard.diagnostic())
	}
	p.change([]string{"127.0.0.1"}, 2, "")
	if guard.ensure(context.Background()) == nil {
		t.Fatal("DNS healed without new approval")
	}
	if _, e := guard.dial(context.Background(), "tcp", "upstream.test:19090"); e == nil {
		t.Fatal("canceled dial resurrected")
	}
}

func TestBackendDNSActualPinnedTLSHostPoolWSSAndFailureRecovery(t *testing.T) {
	p := newBackendDNSPeer(t)
	echo := websocketFixture(t)
	defer echo.Close()
	var contacts atomic.Int64
	public, key := frontendNamedMaterial(t, "upstream.test")
	pair, e := tls.X509KeyPair(public, key)
	if e != nil {
		t.Fatal(e)
	}
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		contacts.Add(1)
		if r.Header.Get("Upgrade") != "" {
			echo.Config.Handler.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == "/redirect" {
			w.Header().Set("Location", "http://management.invalid:16666/")
			w.WriteHeader(302)
			return
		}
		fmt.Fprint(w, r.Host)
	}))
	backend.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	backend.Config.ErrorLog = log.New(io.Discard, "", 0)
	backend.StartTLS()
	defer backend.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(backend.URL, "https://"))
	s := backendDNSSpec(t, p)
	s.Target = "upstream.test:" + port
	s.Enabled = true
	s.BackendDNS.Addresses = []string{"127.0.0.1"}
	s.UpstreamScheme = "https"
	s.TLSRootPEM = string(public)
	s.WebSocket = true
	s.WebSocketMaxSeconds = 30
	f, e := newForward(s, make(chan struct{}, 128))
	if e != nil {
		t.Fatal(e)
	}
	defer f.close()
	f.start()
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	get := func(path string) int {
		r, e := client.Get("http://" + s.Listen + path)
		if e != nil {
			t.Fatal(e)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		if r.StatusCode == 200 && string(b) != s.Target {
			t.Fatal("original Host lost", string(b))
		}
		return r.StatusCode
	}
	if get("/") != 200 || get("/redirect") != 302 {
		t.Fatal("pinned HTTPS/302 flow")
	}
	if contacts.Load() != 2 {
		t.Fatal("upstream redirect followed")
	}
	wrong := copySpec(s)
	wrong.Listen = freeAddress(t)
	wrong.Target = "other.test:" + port
	bad, e := newForward(wrong, make(chan struct{}, 128))
	if e != nil {
		t.Fatal(e)
	}
	bad.start()
	beforeWrong := contacts.Load()
	rejected, e := client.Get("http://" + wrong.Listen + "/")
	if e != nil {
		bad.close()
		t.Fatal(e)
	}
	io.Copy(io.Discard, rejected.Body)
	rejected.Body.Close()
	if rejected.StatusCode != 502 || contacts.Load() != beforeWrong || bad.httpDiagnostics().Code != "upstream_tls_failed" {
		bad.close()
		t.Fatal("DNS target hostname was not verified", rejected.StatusCode)
	}
	bad.close()
	c, reader, response := dialWebSocket(t, s, "http://"+s.Listen, wsKey)
	defer c.Close()
	if response.StatusCode != 101 {
		t.Fatal(response.StatusCode)
	}
	wildcardEcho(t, c, reader)
	before := contacts.Load()
	p.change(nil, 1, "nxdomain")
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, e := reader.ReadByte(); e == nil {
		t.Fatal("old WSS survived DNS failure")
	}
	if get("/after") < 500 || contacts.Load() != before {
		t.Fatal("failed DNS reached pooled upstream")
	}
	if f.healthy() {
		t.Fatal("failed DNS still healthy")
	}
	p.change([]string{"127.0.0.1"}, 2, "")
	if get("/restored-without-approval") < 500 {
		t.Fatal("latched route reopened")
	}
	f.close()
	fresh, e := newForward(s, make(chan struct{}, 128))
	if e != nil {
		t.Fatal(e)
	}
	defer fresh.close()
	fresh.start()
	if get("/fresh-approved") != 200 {
		t.Fatal("fresh policy failed")
	}
}

func TestBackendDNSGatewayFailureStopFreshApprovalRestart(t *testing.T) {
	p := newBackendDNSPeer(t)
	g, owner, _ := accessGateway(t)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "approved") }))
	defer backend.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(backend.URL, "http://"))
	s := backendDNSSpec(t, p)
	s.Target = "upstream.test:" + port
	apply := func(v Spec, key string) Spec {
		plan, e := g.Preview(owner, v)
		if e != nil {
			t.Fatal(key, e)
		}
		j, e := g.Execute(owner, plan.ID, key)
		if e != nil || j.Status != "succeeded" {
			t.Fatal(key, j, e)
		}
		return plan.After
	}
	plan, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if e = g.Cancel(owner, plan.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, plan.ID, "cancel-dns"); e == nil {
		t.Fatal("canceled plan executed")
	}
	s.Enabled = true
	s = apply(s, "enable-dns")
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil}}
	defer client.CloseIdleConnections()
	get := func() int {
		r, e := client.Get("http://" + s.Listen + "/")
		if e != nil {
			t.Fatal(e)
		}
		defer r.Body.Close()
		io.Copy(io.Discard, r.Body)
		return r.StatusCode
	}
	if get() != 200 {
		t.Fatal("actual DNS route unavailable")
	}
	p.change(nil, 1, "nxdomain")
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		state, _ := g.Snapshot(owner)
		if state.Runtime[s.Name] == "failed" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if get() < 500 {
		t.Fatal("failed DNS forwarded")
	}
	state, _ := g.Snapshot(owner)
	if state.HTTPDiagnostics[s.Name].BackendDNS == nil || state.HTTPDiagnostics[s.Name].BackendDNS.Code == "backend_dns_checked" {
		t.Fatal("missing scoped diagnostic")
	}
	p.change([]string{"127.0.0.1"}, 2, "")
	if _, e = g.Preview(owner, s); e == nil || e.Error() != "backend_dns_requires_stop" {
		t.Fatal("failed service skipped stop", e)
	}
	s.Enabled = false
	before := p.queries()
	s = apply(s, "stop-failed-dns")
	if p.queries() != before {
		t.Fatal("stop required resolution")
	}
	s.Enabled = true
	s = apply(s, "fresh-dns-approval")
	if get() != 200 {
		t.Fatal("fresh approved route failed")
	}
	path := g.path
	g.Close()
	p.change([]string{"127.0.0.2"}, 2, "")
	g, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	if get() < 500 {
		t.Fatal("restart accepted changed DNS")
	}
	owner, e = g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "dns-final-owner")
	if e != nil {
		t.Fatal(e)
	}
	state, _ = g.Snapshot(owner)
	if state.Schema != 9 {
		t.Fatal("DNS schema lost")
	}
}

func TestBackendDNSUnknownWritesNeverReplay(t *testing.T) {
	for _, after := range []bool{false, true} {
		for at := 1; at <= 3; at++ {
			t.Run(fmt.Sprintf("%d-%t", at, after), func(t *testing.T) {
				p := newBackendDNSPeer(t)
				g, owner, _ := accessGateway(t)
				backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "synthetic") }))
				defer backend.Close()
				_, port, _ := net.SplitHostPort(strings.TrimPrefix(backend.URL, "http://"))
				s := backendDNSSpec(t, p)
				s.Target = "upstream.test:" + port
				s.Enabled = true
				plan, e := g.Preview(owner, s)
				if e != nil {
					t.Fatal(e)
				}
				g.writer = &failingWriter{path: g.path, at: at, after: after}
				_, e = g.Execute(owner, plan.ID, "dns-unknown-write")
				code(t, e, "outcome_unknown")
				if c, e := net.DialTimeout("tcp", s.Listen, 100*time.Millisecond); e == nil {
					c.Close()
					t.Fatal("unknown DNS listener alive")
				}
				path := g.path
				g.Close()
				reopened, e := Open(path)
				if e != nil {
					t.Fatal(e)
				}
				defer reopened.Close()
				if at == 3 && after {
					// Disk confirms the original operation succeeded. Startup revalidates
					// the same approved set, without executing or minting another job.
					before := len(reopened.state.Jobs)
					client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil}}
					response, e := client.Get("http://" + s.Listen + "/")
					if e != nil {
						t.Fatal(e)
					}
					io.Copy(io.Discard, response.Body)
					response.Body.Close()
					client.CloseIdleConnections()
					if response.StatusCode != 200 || len(reopened.state.Jobs) != before || reopened.state.Jobs[before-1].Status != "succeeded" {
						t.Fatal("confirmed receipt did not resume same-set policy")
					}
				} else if c, e := net.DialTimeout("tcp", s.Listen, 100*time.Millisecond); e == nil {
					c.Close()
					t.Fatal("unresolved DNS approval replay after unknown")
				}
			})
		}
	}
}

func TestBackendDNSWaitingRequestHonorsItsDeadline(t *testing.T) {
	peer := newBackendDNSPeer(t)
	spec := backendDNSSpec(t, peer)
	spec.BackendDNS.Addresses = []string{"127.0.0.1"}
	resolver := newBackendDNSRuntime(spec, nil)
	defer resolver.close()
	if err := resolver.ensure(t.Context()); err != nil {
		t.Fatal(err)
	}
	peer.change(nil, 2, "timeout")
	before := peer.queries()
	refreshCtx, stopRefresh := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = resolver.verify(refreshCtx, true)
	}()
	defer func() { stopRefresh(); <-done }()
	ready := time.Now().Add(500 * time.Millisecond)
	for peer.queries() == before && time.Now().Before(ready) {
		time.Sleep(time.Millisecond)
	}
	if peer.queries() == before {
		t.Fatal("owned refresh never entered DNS I/O")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	waiter := make(chan error, 1)
	go func() { waiter <- resolver.ensure(ctx) }()
	select {
	case err := <-waiter:
		if err != context.DeadlineExceeded {
			t.Fatalf("waiting request returned %v", err)
		}
	case <-time.After(300 * time.Millisecond):
		t.Fatal("client deadline did not interrupt wait for a separate DNS refresh")
	}
	select {
	case <-done:
		t.Fatal("cancelling one waiting client stopped the independent refresh")
	default:
	}
	if peer.queries() != before+1 {
		t.Fatal("waiting client issued a DNS query")
	}
}
