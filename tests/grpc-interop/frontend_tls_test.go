package interop

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	pb "google.golang.org/grpc/interop/grpc_testing"
	"google.golang.org/grpc/status"
	"happy.local/happy/internal/core"
)

func frontendCertificate(t *testing.T) ([]byte, []byte) {
	t.Helper()
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, e)
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), DNSNames: []string{"front.fixture"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, template, template, &k.PublicKey, k)
	must(t, e)
	key, e := x509.MarshalPKCS8PrivateKey(k)
	must(t, e)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})
}
func (m *manager) publicCertificate(name string, cert []byte) {
	m.t.Helper()
	var p core.Plan
	m.request("POST", "/api/certificates/preview", map[string]any{"name": name, "pem": string(cert), "enabled": true}, &p, 200)
	var j core.Job
	m.request("POST", "/api/execute", map[string]any{"planId": p.ID, "key": "public-" + name, "confirm": true}, &j, 200)
	if j.Status != "succeeded" {
		m.t.Fatal("certificate inventory failed", j)
	}
}
func (m *manager) frontendTLS(spec core.Spec, name string, key []byte, enabled, lock bool, label string) core.Job {
	m.t.Helper()
	var state core.State
	m.request("GET", "/api/state", nil, &state, 200)
	material := struct {
		ID string `json:"id"`
	}{}
	if enabled && key != nil {
		m.request("POST", "/api/http/tls/material", map[string]any{"certificate": name, "version": state.Version, "keyPEM": string(key)}, &material, 200)
	}
	var plan core.FrontendTLSPlan
	m.request("POST", "/api/http/tls/preview", core.FrontendTLSDraft{HTTPHosts: []string{}, RedirectHosts: []string{}, Listen: spec.Listen, Certificate: name, MaterialID: material.ID, Enabled: enabled, Lock: lock, Version: state.Version}, &plan, 200)
	if len(plan.TLS.Services) != 1 || plan.TLS.Services[0] != spec.Name {
		m.t.Fatal("TLS approval lost grpc service", plan.TLS)
	}
	var j core.Job
	m.request("POST", "/api/http/tls/execute", map[string]any{"planId": plan.ID, "key": label, "confirm": true}, &j, 200)
	if j.Status != "succeeded" || j.PlanID != plan.ID || j.Digest != plan.Digest {
		m.t.Fatal("unbound TLS receipt", j)
	}
	return j
}
func tlsGeneratedClient(t *testing.T, spec core.Spec, cert []byte) pb.TestServiceClient {
	t.Helper()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		t.Fatal("invalid public fixture")
	}
	// Authority includes the approved port. Credentials derive TLS verification/SNI
	// from that authority; the dialer only maps this test hostname to owned loopback.
	cc, e := grpc.NewClient("passthrough:///"+spec.HTTPHost, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12})), grpc.WithDisableRetry(), grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", spec.Listen)
	}))
	must(t, e)
	t.Cleanup(func() { cc.Close() })
	return pb.NewTestServiceClient(cc)
}
func TestOfficialGeneratedClientDualTLSCertificateLifecycle(t *testing.T) {
	owner := t
	pair, upstreamRoot := cert(t)
	upstreamStats := new(connectionStats)
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	must(t, e)
	b := &backend{t: t}
	gs := grpc.NewServer(grpc.StatsHandler(upstreamStats), grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2"}})))
	pb.RegisterTestServiceServer(gs, b)
	done := make(chan struct{})
	go func() { defer close(done); gs.Serve(l) }()
	t.Cleanup(func() { gs.Stop(); <-done })
	path := filepath.Join(t.TempDir(), "state.json")
	seed(t, path)
	g, e := core.Open(path)
	must(t, e)
	t.Cleanup(func() { g.Close() })
	m := manage(t, g)
	leaf, key := frontendCertificate(t)
	m.publicCertificate("front-one", leaf)
	spec := core.Spec{Name: "dual-tls", Kind: "grpc", Listen: address(t), Target: l.Addr().String(), FrontendProtocol: "https", GRPC: &core.GRPCPolicy{Version: "loopback-h2-v1", MaxRPCSeconds: 3, MaxConcurrentRPCs: 8, ServerName: "interop.fixture", RootPEM: upstreamRoot}}
	_, port, _ := net.SplitHostPort(spec.Listen)
	spec.HTTPHost = net.JoinHostPort("front.fixture", port)
	m.apply(spec, "dual-create-disabled")
	m.frontendTLS(spec, "front-one", key, true, false, "bind-front-one")
	spec.Enabled = true
	m.apply(spec, "dual-enable")
	if upstreamStats.begins.Load() != 0 {
		t.Fatal("TLS approval/enable dialed upstream")
	}
	c := tlsGeneratedClient(owner, spec, leaf)
	t.Run("verified_dual_tls_all_streams", func(t *testing.T) {
		unary(t, c, "double TLS protobuf")
		upload, e := c.StreamingInputCall(rpcContext(t))
		must(t, e)
		must(t, upload.Send(&pb.StreamingInputCallRequest{Payload: &pb.Payload{Body: []byte("hello")}}))
		result, e := upload.CloseAndRecv()
		must(t, e)
		if result.AggregatedPayloadSize != 5 {
			t.Fatal("dual TLS client stream", result)
		}
		download, e := c.StreamingOutputCall(rpcContext(t), &pb.StreamingOutputCallRequest{})
		must(t, e)
		for _, want := range []string{"one", "two", "three"} {
			got, e := download.Recv()
			must(t, e)
			if string(got.GetPayload().GetBody()) != want {
				t.Fatal("dual TLS server stream", got)
			}
		}
		if _, e = download.Recv(); e != io.EOF {
			t.Fatal(e)
		}
		s := bidi(t, c, rpcContext(t))
		must(t, s.CloseSend())
		if _, e = s.Recv(); e != io.EOF {
			t.Fatal(e)
		}
	})
	t.Run("dual_tls_cancel_deadline_and_sibling", func(t *testing.T) {
		ctx, cancel := context.WithCancel(rpcContext(t))
		stream := bidi(t, c, ctx)
		cancel()
		if _, e := stream.Recv(); status.Code(e) != codes.Canceled {
			t.Fatal(e)
		}
		wait(t, func() bool { return b.active.Load() == 0 })
		unary(t, c, "dual TLS sibling")
		ctx, timeout := context.WithTimeout(rpcContext(t), 80*time.Millisecond)
		defer timeout()
		_, e := c.UnaryCall(ctx, &pb.SimpleRequest{Payload: &pb.Payload{Body: []byte("deadline")}})
		if status.Code(e) != codes.DeadlineExceeded {
			t.Fatal(e)
		}
		wait(t, func() bool { return b.active.Load() == 0 })
	})
	t.Run("active_certificate_replacement", func(t *testing.T) {
		s := bidi(t, c, rpcContext(t))
		next, nextKey := frontendCertificate(t)
		m.publicCertificate("front-two", next)
		m.frontendTLS(spec, "front-two", nextKey, true, false, "replace-front-two")
		if _, e = s.Recv(); e == nil || e == io.EOF {
			t.Fatal("old TLS stream survived replacement", e)
		}
		wait(t, func() bool { return b.active.Load() == 0 })
		c = tlsGeneratedClient(owner, spec, next)
		unary(t, c, "new certificate")
		// Original roots may not silently trust the new independently generated leaf.
		old := tlsGeneratedClient(owner, spec, leaf)
		ctx, cancel := context.WithTimeout(rpcContext(t), 150*time.Millisecond)
		defer cancel()
		if _, e := old.UnaryCall(ctx, &pb.SimpleRequest{}); e == nil {
			t.Fatal("old roots accepted replacement")
		}
		leaf, key = next, nextKey
	})
	t.Run("approved_lock_aborts_and_restaging_recovers", func(t *testing.T) {
		s := bidi(t, c, rpcContext(t))
		m.frontendTLS(spec, "front-two", nil, false, true, "lock-front-two")
		if _, e = s.Recv(); e == nil || e == io.EOF {
			t.Fatal("TLS lock did not abort active stream", e)
		}
		wait(t, func() bool { return b.active.Load() == 0 })
		m.frontendTLS(spec, "front-two", key, true, false, "recover-front-two")
		c = tlsGeneratedClient(owner, spec, leaf)
		unary(t, c, "recovered")
	})
	t.Run("restart_locks_without_plaintext_downgrade", func(t *testing.T) {
		before := upstreamStats.begins.Load()
		g.Close()
		g, e = core.Open(path)
		must(t, e)
		m = manage(owner, g)
		var v core.FrontendTLSState
		m.request("GET", "/api/http/tls", nil, &v, 200)
		if len(v.Items) != 1 || v.Items[0].Status != "locked" || v.Items[0].MaterialAvailable {
			t.Fatal("RAM material unexpectedly survived", v)
		}
		raw, e := net.DialTimeout("tcp", spec.Listen, 100*time.Millisecond)
		if e == nil {
			raw.Close()
			t.Fatal("restart opened TLS or plaintext listener without material")
		}
		if upstreamStats.begins.Load() != before {
			t.Fatal("locked reopen dialed upstream")
		}
		m.frontendTLS(spec, "front-two", key, true, false, "restage-after-reopen")
		c = tlsGeneratedClient(owner, spec, leaf)
		unary(t, c, "restored after restart")
	})
	t.Run("approved_certificate_inventory_disable_aborts_active", func(t *testing.T) {
		stream := bidi(t, c, rpcContext(t))
		var plan core.Plan
		m.request("POST", "/api/certificates/preview", map[string]any{"name": "front-two", "pem": string(leaf), "enabled": false}, &plan, 200)
		var job core.Job
		m.request("POST", "/api/execute", map[string]any{"planId": plan.ID, "key": "disable-front-two", "confirm": true}, &job, 200)
		if job.Status != "succeeded" {
			t.Fatal("certificate disable failed", job)
		}
		if _, e := stream.Recv(); e == nil || e == io.EOF {
			t.Fatal("disabled inventory certificate kept active stream", e)
		}
		wait(t, func() bool { return b.active.Load() == 0 })
	})
	if upstreamStats.rpcs.Load() != 13 || upstreamStats.begins.Load() != 13 {
		t.Fatal("unexpected dual TLS upstream dispatch/replay", upstreamStats.rpcs.Load(), upstreamStats.begins.Load())
	}
	t.Logf("real grpc-go client verified frontend CA/name+h2 and independent upstream CA/name+h2; observed upstream RPC=%d connections=%d", upstreamStats.rpcs.Load(), upstreamStats.begins.Load())
}
