package core

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

func grpcTLSConfigured(t *testing.T) (*Gateway, Principal, Spec, []byte, []byte) {
	t.Helper()
	g, p := grpcGatewayFixture(t)
	target, root := grpcTestUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status")
		io.Copy(grpcFlushWriter{w, http.NewResponseController(w)}, r.Body)
		w.Header().Set("Grpc-Status", "0")
	}))
	cert, key := frontendSyntheticMaterial(t)
	cp, e := g.PreviewPublicCertificate(p, "grpc-front-cert", string(cert), true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, cp.ID, "grpc-cert"); e != nil {
		t.Fatal(e)
	}
	s := grpcTestSpec(t, target, root)
	_, port, _ := net.SplitHostPort(s.Listen)
	s.FrontendProtocol = "https"
	s.HTTPHost = net.JoinHostPort("business.test", port)
	grpcGatewayApply(t, g, p, s, "grpc-tls-disabled")
	st, e := g.Snapshot(p)
	if e != nil {
		t.Fatal(e)
	}
	m, e := g.StageFrontendTLSMaterial(p, "grpc-front-cert", st.Version, key)
	if e != nil {
		t.Fatal(e)
	}
	plan, e := g.PreviewFrontendTLS(p, FrontendTLSDraft{Listen: s.Listen, Certificate: "grpc-front-cert", MaterialID: m.ID, Enabled: true, Version: st.Version})
	if e != nil {
		t.Fatal(e)
	}
	if len(plan.TLS.Services) != 1 || plan.TLS.Services[0] != s.Name || plan.TLS.Hosts[0] != "business.test" {
		t.Fatal("TLS review lost grpc binding", plan.TLS)
	}
	j, e := g.ExecuteFrontendTLS(p, plan.ID, "grpc-bind-tls")
	if e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	s.Enabled = true
	grpcGatewayApply(t, g, p, s, "grpc-tls-enable")
	return g, p, s, cert, key
}
func grpcTLSConn(t *testing.T, s Spec, cert []byte) *http.ClientConn {
	t.Helper()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		t.Fatal("roots")
	}
	p := new(http.Protocols)
	p.SetHTTP2(true)
	tr := &http.Transport{Protocols: p, Proxy: nil, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "business.test", MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", s.Listen)
	}}
	cc, e := tr.NewClientConn(grpcCtx(t), "https", s.HTTPHost)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { cc.Close(); tr.CloseIdleConnections() })
	return cc
}
func TestGRPCFrontendTLSApprovedGateway(t *testing.T) {
	g, p, s, cert, _ := grpcTLSConfigured(t)
	cc := grpcTLSConn(t, s, cert)
	req, e := http.NewRequestWithContext(grpcCtx(t), "POST", "https://"+s.HTTPHost+"/fixture.Service/Method", bytes.NewReader(grpcRuntimeFrame("hello")))
	if e != nil {
		t.Fatal(e)
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Te", "trailers")
	resp, e := cc.RoundTrip(req)
	if e != nil {
		t.Fatal(e)
	}
	_, e = io.ReadAll(resp.Body)
	resp.Body.Close()
	if e != nil || grpcRuntimeStatus(resp) != "0" || resp.TLS == nil || resp.TLS.NegotiatedProtocol != "h2" {
		t.Fatal("dual TLS RPC", e, resp.Trailer)
	}
	view, e := g.ReadFrontendTLS(p)
	if e != nil || len(view.Items) != 1 || view.Items[0].Status != "active" {
		t.Fatal("TLS active projection", view, e)
	}
	path := g.path
	g.Close()
	reopened, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	if reopened.runtime[s.Name] == "listening" {
		t.Fatal("RAM restart silently served")
	}
	c, e := net.DialTimeout("tcp", s.Listen, 50*time.Millisecond)
	if e == nil {
		c.Close()
		t.Fatal("locked restart opened listener")
	}
}
func TestGRPCFrontendTLSStrictSpec(t *testing.T) {
	s := validGRPCSpec()
	s.FrontendProtocol = "https"
	s.HTTPHost = "business.test:23001"
	if e := validateGRPCSpec(s); e != nil {
		t.Fatal("TLS existing-field pair rejected", e)
	}
	for _, host := range []string{"Business.test:23001", "business.test.:23001", "*.business.test:23001", "business.test:23002", "127.0.0.1:23001", "business.test:023001", "user@business.test:23001", "business.test"} {
		bad := s
		bad.HTTPHost = host
		if validateGRPCSpec(bad) == nil {
			t.Fatal("invalid TLS authority", host)
		}
	}
	bad := s
	bad.FrontendProtocol = ""
	if validateGRPCSpec(bad) == nil {
		t.Fatal("plaintext with TLS authority")
	}
	bad = s
	bad.HTTPHost = ""
	if validateGRPCSpec(bad) == nil {
		t.Fatal("TLS without authority")
	}
}

func TestGRPCFrontendTLSAuthorityAndALPN(t *testing.T) {
	_, _, s, cert, _ := grpcTLSConfigured(t)
	cc := grpcTLSConn(t, s, cert)
	req, _ := http.NewRequestWithContext(grpcCtx(t), "POST", "https://"+s.Listen+"/fixture.Service/Method", nil)
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Te", "trailers")
	resp, e := cc.RoundTrip(req)
	if e != nil {
		t.Fatal(e)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if grpcRuntimeStatus(resp) != "13" {
		t.Fatal("unapproved authority accepted")
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(cert)
	for _, alpn := range [][]string{nil, {"http/1.1"}} {
		c, e := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", s.Listen, &tls.Config{RootCAs: roots, ServerName: "business.test", MinVersion: tls.VersionTLS12, NextProtos: alpn})
		if e == nil {
			c.SetReadDeadline(time.Now().Add(time.Second))
			var b [1]byte
			_, e = c.Read(b[:])
			c.Close()
			if e == nil {
				t.Fatal("non-h2 TLS accepted")
			}
			if n, ok := e.(net.Error); ok && n.Timeout() {
				t.Fatal("non-h2 connection not rejected")
			}
		}
	}
}
func TestGRPCFrontendTLSProviderRevocationJoinsActive(t *testing.T) {
	g, _, s, cert, _ := grpcTLSConfigured(t)
	rt := g.forwards[s.Name].grpc
	cc := grpcTLSConn(t, s, cert)
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()
	req, _ := http.NewRequestWithContext(grpcCtx(t), "POST", "https://"+s.HTTPHost+"/fixture.Service/Method", pr)
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Te", "trailers")
	outcome := make(chan grpcTestOutcome, 1)
	go func() { resp, e := cc.RoundTrip(req); outcome <- grpcTestOutcome{resp, e} }()
	one := grpcRuntimeFrame("one")
	if _, e := pw.Write(one); e != nil {
		t.Fatal(e)
	}
	resp := grpcTestAwaitResponse(t, outcome)
	grpcTestReadFrame(t, resp.Body, one)
	if e := rt.frontend.provider.lock(rt.frontend.policy.MaterialID); e != nil {
		t.Fatal(e)
	}
	grpcWait(t, func() bool { rt.mu.Lock(); defer rt.mu.Unlock(); return rt.closed })
	if _, e := io.ReadAll(resp.Body); e == nil {
		t.Fatal("revoked TLS stream cleanly succeeded")
	}
	rt.closeAndWait()
	rt.mu.Lock()
	calls, fronts := len(rt.calls), len(rt.fronts)
	rt.mu.Unlock()
	if calls != 0 || fronts != 0 || len(rt.global) != 0 {
		t.Fatal("revoked TLS resource ownership retained", calls, fronts, len(rt.global))
	}
}
func TestGRPCFrontendTLSUncertainPersistsFailClosed(t *testing.T) {
	for at := 1; at <= 3; at++ {
		t.Run(fmt.Sprint(at), func(t *testing.T) {
			g, p, s, _, _ := grpcTLSConfigured(t)
			st, _ := g.Snapshot(p)
			plan, e := g.PreviewFrontendTLS(p, FrontendTLSDraft{Listen: s.Listen, Certificate: "grpc-front-cert", Enabled: true, Version: st.Version})
			if e != nil {
				t.Fatal(e)
			}
			rt := g.forwards[s.Name].grpc
			g.writer = &failingWriter{path: g.path, at: at, after: true}
			if _, e = g.ExecuteFrontendTLS(p, plan.ID, "uncertain-grpc-tls"); e == nil || e.Error() != "outcome_unknown" {
				t.Fatal("uncertainty lost", e)
			}
			if !g.state.WriteBlocked {
				t.Fatal("write uncertainty unfenced")
			}
			rt.closeAndWait()
			c, e := net.DialTimeout("tcp", s.Listen, 50*time.Millisecond)
			if e == nil {
				c.Close()
				t.Fatal("uncertain TLS listener remained reachable")
			}
		})
	}
}

func TestGRPCFrontendTLSCertificateDisableStopsListener(t *testing.T) {
	g, p, s, cert, _ := grpcTLSConfigured(t)
	rt := g.forwards[s.Name].grpc
	plan, e := g.PreviewPublicCertificate(p, "grpc-front-cert", string(cert), false)
	if e != nil {
		t.Fatal(e)
	}
	job, e := g.Execute(p, plan.ID, "disable-bound-grpc-cert")
	if e != nil || job.Status != "succeeded" {
		t.Fatal(job, e)
	}
	if rt.healthy() {
		t.Fatal("disabling the approved certificate retained live grpc TLS listener")
	}
	c, e := net.DialTimeout("tcp", s.Listen, 50*time.Millisecond)
	if e == nil {
		c.Close()
		t.Fatal("disabled certificate listener reachable")
	}
}
