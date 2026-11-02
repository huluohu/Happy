package core

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func backendDNSReviewSetup(t *testing.T) (*Gateway, Principal, Spec, *backendDNSPeer, []byte, []byte) {
	t.Helper()
	peer := newBackendDNSPeer(t)
	g, owner, _ := accessGateway(t)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "owned-upstream") }))
	t.Cleanup(backend.Close)
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(backend.URL, "http://"))
	s := backendDNSSpec(t, peer)
	s.Target = "upstream.test:" + port
	s.Enabled = true
	_, frontPort, _ := net.SplitHostPort(s.Listen)
	s.HTTPHost = "business.test:" + frontPort
	public, key := frontendSyntheticMaterial(t)
	plan, e := g.PreviewPublicCertificate(owner, "server-cert", string(public), true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, plan.ID, "dns-review-cert"); e != nil {
		t.Fatal(e)
	}
	p, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if j, e := g.Execute(owner, p.ID, "dns-review-enable"); e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	return g, owner, p.After, peer, public, key
}
func backendDNSWaitBlocked(t *testing.T, g *Gateway, owner Principal, name string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		s, _ := g.Snapshot(owner)
		if s.Runtime[name] == "failed" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("DNS did not latch")
}
func backendDNSReviewTLSStatus(t *testing.T, s Spec, public []byte, path string) int {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(public)
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "business.test", MinVersion: tls.VersionTLS12}}}
	defer client.CloseIdleConnections()
	r, _ := http.NewRequest("GET", "https://"+s.Listen+path, nil)
	r.Host = s.HTTPHost
	response, e := client.Do(r)
	if e != nil {
		return 0
	}
	defer response.Body.Close()
	io.Copy(io.Discard, response.Body)
	return response.StatusCode
}

func TestBackendDNSReviewOutstandingPlanCannotReviveLatchedRuntime(t *testing.T) {
	g, owner, s, peer, _, _ := backendDNSReviewSetup(t)
	plan, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	peer.change(nil, 2, "nxdomain")
	backendDNSWaitBlocked(t, g, owner, s.Name)
	peer.change([]string{"127.0.0.1"}, 2, "")
	j, e := g.Execute(owner, plan.ID, "dns-old-healthy-plan")
	if e == nil && j.Status == "succeeded" {
		t.Fatal("outstanding plan revived latched DNS without stop")
	}
}
func TestBackendDNSReviewLoopbackApprovalSingleUseAfterFailedPreflight(t *testing.T) {
	peer := newBackendDNSPeer(t)
	g, owner, _ := accessGateway(t)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "synthetic") }))
	defer backend.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(backend.URL, "http://"))
	s := backendDNSSpec(t, peer)
	s.Target = "upstream.test:" + port
	s.Enabled = true
	plan, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	peer.change([]string{"127.0.0.2"}, 2, "")
	original, e := g.Execute(owner, plan.ID, "dns-first-key")
	if e != nil || original.Status != "failed" {
		t.Fatal(original, e)
	}
	peer.change([]string{"127.0.0.1"}, 2, "")
	same, e := g.Execute(owner, plan.ID, "dns-first-key")
	if e != nil || same.ID != original.ID {
		t.Fatal("lost original failed receipt", e)
	}
	_, e = g.Execute(owner, plan.ID, "dns-second-key")
	code(t, e, "approval_consumed")
}
func TestBackendDNSReviewFrontendRebuildKeepsLatchAndSibling(t *testing.T) {
	g, owner, s, peer, public, key := backendDNSReviewSetup(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "sibling") }))
	defer up.Close()
	sibling := Spec{Name: "dns-review-sibling", Kind: "http", Listen: s.Listen, Target: strings.TrimPrefix(up.URL, "http://"), HTTPHost: s.HTTPHost, HTTPPathPrefix: "/other", Enabled: true}
	p, e := g.Preview(owner, sibling)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, p.ID, "dns-review-sibling"); e != nil {
		t.Fatal(e)
	}
	frontendApprove(t, g, owner, s, key)
	if backendDNSReviewTLSStatus(t, s, public, "/") != 200 {
		t.Fatal("initial TLS DNS route failed")
	}
	peer.change(nil, 2, "nxdomain")
	backendDNSWaitBlocked(t, g, owner, s.Name)
	peer.change([]string{"127.0.0.1"}, 2, "")
	state, _ := g.Snapshot(owner)
	stop, e := g.PreviewFrontendTLS(owner, FrontendTLSDraft{Listen: s.Listen, Version: state.Version, Enabled: false, Lock: true})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteFrontendTLS(owner, stop.ID, "dns-review-tls-stop"); e != nil {
		t.Fatal(e)
	}
	frontendApprove(t, g, owner, s, key)
	if backendDNSReviewTLSStatus(t, s, public, "/") == 200 {
		t.Fatal("TLS rebuild cleared latched DNS")
	}
	if backendDNSReviewTLSStatus(t, s, public, "/other") != 200 {
		t.Fatal("blocked DNS prevented healthy sibling TLS")
	}
	state, _ = g.Snapshot(owner)
	if state.HTTPDiagnostics[s.Name].BackendDNS == nil {
		t.Fatal("rebuild hid DNS failure reason")
	}
}
func TestBackendDNSReviewFrontendApprovalCannotResumeUnresolvedJob(t *testing.T) {
	g, owner, s, _, public, key := backendDNSReviewSetup(t)
	plan, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	g.writer = &failingWriter{path: g.path, at: 2, after: true}
	_, e = g.Execute(owner, plan.ID, "dns-review-unknown")
	code(t, e, "outcome_unknown")
	path := g.path
	g.Close()
	g, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	owner, e = g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "dns-review-restart")
	if e != nil {
		t.Fatal(e)
	}
	frontendApprove(t, g, owner, s, key)
	if backendDNSReviewTLSStatus(t, s, public, "/") == 200 {
		t.Fatal("frontend approval resumed unresolved DNS service")
	}
	state, _ := g.Snapshot(owner)
	if state.Runtime[s.Name] != "failed" {
		t.Fatal("unresolved DNS not visibly blocked", state.Runtime)
	}
}
func TestBackendDNSReviewRejectsDNSAndMixedForwardingCycles(t *testing.T) {
	peer := newBackendDNSPeer(t)
	a := backendDNSSpec(t, peer)
	a.Listen = "127.0.0.1:18080"
	a.Target = "b.test:18081"
	a.Enabled = true
	a.BackendDNS.Addresses = []string{"127.0.0.1"}
	b := copySpec(a)
	b.Name = "second"
	b.Listen = "127.0.0.1:18081"
	b.Target = "a.test:18080"
	code(t, validateServices([]Spec{a, b}), "forward_cycle")
	b.BackendDNS = nil
	b.Target = "127.0.0.1:18080"
	code(t, validateServices([]Spec{a, b}), "forward_cycle")
}

// Inject only the timing window; DNS and persistence remain real owned resources.
type backendDNSReviewWriter struct {
	delegate stateWriter
	once     bool
	pause    func()
}

func (w *backendDNSReviewWriter) Save(s diskState) error {
	if !w.once {
		w.once = true
		w.pause()
	}
	return w.delegate.Save(s)
}
func TestBackendDNSReviewExecuteRechecksLatchAfterPreflightWindow(t *testing.T) {
	g, owner, s, peer, _, _ := backendDNSReviewSetup(t)
	plan, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	original := g.forwards[s.Name]
	g.writer = &backendDNSReviewWriter{delegate: g.writer, pause: func() {
		peer.change(nil, 2, "nxdomain")
		deadline := time.Now().Add(3 * time.Second)
		for original.backendDNS.healthy() && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if original.backendDNS.healthy() {
			t.Fatal("DNS did not fail inside execution window")
		}
		peer.change([]string{"127.0.0.1"}, 2, "")
	}}
	j, e := g.Execute(owner, plan.ID, "dns-between-check-and-preflight")
	if e != nil || j.Status != "failed" || j.Code != "backend_dns_requires_stop" {
		t.Fatal("post-preflight stop guard missing", j, e)
	}
	if g.forwards[s.Name] != original || original.healthy() {
		t.Fatal("execution replaced failed DNS runtime")
	}
}

func TestBackendDNSReviewStatusReadDoesNotWaitForResolverIO(t *testing.T) {
	peer := newBackendDNSPeer(t)
	s := backendDNSSpec(t, peer)
	s.BackendDNS.Addresses = []string{"127.0.0.1"}
	guard := newBackendDNSRuntime(s, nil)
	defer guard.close()
	if e := guard.ensure(context.Background()); e != nil {
		t.Fatal(e)
	}
	before := peer.queries()
	peer.change(nil, 2, "timeout")
	finished := make(chan struct{})
	go func() { defer close(finished); guard.verify(context.Background(), true) }()
	deadline := time.Now().Add(time.Second)
	for peer.queries() == before && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if peer.queries() == before {
		t.Fatal("owned query did not begin")
	}
	start := time.Now()
	guard.diagnostic()
	guard.healthy()
	elapsed := time.Since(start)
	<-finished
	if elapsed > 200*time.Millisecond {
		t.Fatal("status read blocked on DNS I/O", elapsed)
	}
}
