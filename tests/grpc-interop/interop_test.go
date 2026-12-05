// This independent module uses the official grpc-go generated interoperability
// stubs and protobuf implementation. It never substitutes hand-written HTTP/2
// frames for a gRPC client. The identity seed is synthetic, not enrollment proof.
package interop

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	pb "google.golang.org/grpc/interop/grpc_testing"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/stats"
	"google.golang.org/grpc/status"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/server"
)

func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func wait(t *testing.T, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatal("owned resource did not terminate")
		}
		time.Sleep(time.Millisecond)
	}
}
func address(t *testing.T) string {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	must(t, e)
	a := l.Addr().String()
	must(t, l.Close())
	return a
}
func rpcContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer synthetic-business", "cookie", "synthetic-management-cookie", "x-happy-session", "synthetic-management-session", "forwarded", "for=synthetic", "x-repeat", "one", "x-repeat", "two", "x-data-bin", string([]byte{0, 1, 255})))
}
func cert(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, e)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"interop.fixture"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	must(t, e)
	keyDER, e := x509.MarshalPKCS8PrivateKey(key)
	must(t, e)
	root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pair, e := tls.X509KeyPair(root, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	must(t, e)
	return pair, string(root)
}

type connectionStats struct{ begins, rpcs atomic.Int32 }

func (*connectionStats) TagRPC(c context.Context, _ *stats.RPCTagInfo) context.Context { return c }
func (s *connectionStats) HandleRPC(_ context.Context, v stats.RPCStats) {
	if _, ok := v.(*stats.Begin); ok {
		s.rpcs.Add(1)
	}
}
func (*connectionStats) TagConn(c context.Context, _ *stats.ConnTagInfo) context.Context { return c }
func (s *connectionStats) HandleConn(_ context.Context, v stats.ConnStats) {
	if _, ok := v.(*stats.ConnBegin); ok {
		s.begins.Add(1)
	}
}

type backend struct {
	pb.UnimplementedTestServiceServer
	t             *testing.T
	active, calls atomic.Int32
}

func (b *backend) observe(ctx context.Context) func() {
	b.active.Add(1)
	b.calls.Add(1)
	md, _ := metadata.FromIncomingContext(ctx)
	if !reflect.DeepEqual(md.Get("authorization"), []string{"Bearer synthetic-business"}) || !reflect.DeepEqual(md.Get("x-repeat"), []string{"one", "two"}) || !reflect.DeepEqual(md.Get("x-data-bin"), []string{string([]byte{0, 1, 255})}) {
		b.t.Errorf("business metadata changed: key count=%d", len(md))
	}
	for _, k := range []string{"cookie", "x-happy-session", "forwarded"} {
		if len(md.Get(k)) != 0 {
			b.t.Errorf("management identity forwarded: %s", k)
		}
	}
	p, ok := peer.FromContext(ctx)
	if !ok {
		b.t.Error("missing authenticated peer")
	} else if info, ok := p.AuthInfo.(credentials.TLSInfo); !ok || info.State.NegotiatedProtocol != "h2" || info.State.ServerName != "interop.fixture" || info.State.Version < tls.VersionTLS12 {
		b.t.Error("verified TLS/h2 peer absent")
	}
	must(b.t, grpc.SendHeader(ctx, metadata.Pairs("x-server", "one", "x-server", "two", "x-server-bin", string([]byte{255, 0}), "set-cookie", "synthetic-upstream", "x-happy-session", "synthetic-upstream")))
	must(b.t, grpc.SetTrailer(ctx, metadata.Pairs("x-trailer-bin", string([]byte{0, 255}), "set-cookie", "synthetic-tail", "x-happy-session", "synthetic-tail")))
	return func() { b.active.Add(-1) }
}
func (b *backend) UnaryCall(ctx context.Context, r *pb.SimpleRequest) (*pb.SimpleResponse, error) {
	defer b.observe(ctx)()
	if d, ok := ctx.Deadline(); !ok || time.Until(d) > 3*time.Second {
		b.t.Error("proxy policy deadline did not reach real grpc-go server")
	}
	if string(r.GetPayload().GetBody()) == "deadline" {
		if d, ok := ctx.Deadline(); !ok || time.Until(d) > 100*time.Millisecond {
			b.t.Error("caller deadline replaced by policy deadline")
		}
	}
	switch string(r.GetPayload().GetBody()) {
	case "deadline":
		<-ctx.Done()
		return nil, status.FromContextError(ctx.Err()).Err()
	case "denied":
		return nil, status.Error(codes.PermissionDenied, "explicit denial: 日本語 %")
	}
	return &pb.SimpleResponse{Payload: r.Payload}, nil
}
func (b *backend) StreamingInputCall(s grpc.ClientStreamingServer[pb.StreamingInputCallRequest, pb.StreamingInputCallResponse]) error {
	defer b.observe(s.Context())()
	var size int32
	for {
		r, e := s.Recv()
		if e == io.EOF {
			return s.SendAndClose(&pb.StreamingInputCallResponse{AggregatedPayloadSize: size})
		}
		if e != nil {
			return e
		}
		size += int32(len(r.GetPayload().GetBody()))
	}
}
func (b *backend) StreamingOutputCall(r *pb.StreamingOutputCallRequest, s grpc.ServerStreamingServer[pb.StreamingOutputCallResponse]) error {
	defer b.observe(s.Context())()
	for _, v := range []string{"one", "two", "three"} {
		if e := s.Send(&pb.StreamingOutputCallResponse{Payload: &pb.Payload{Body: []byte(v)}}); e != nil {
			return e
		}
	}
	return nil
}
func (b *backend) FullDuplexCall(s grpc.BidiStreamingServer[pb.StreamingOutputCallRequest, pb.StreamingOutputCallResponse]) error {
	defer b.observe(s.Context())()
	for {
		r, e := s.Recv()
		if e == io.EOF {
			return nil
		}
		if e != nil {
			return e
		}
		if string(r.GetPayload().GetBody()) == "early-denied" {
			return status.Error(codes.PermissionDenied, "early denied")
		}
		if e = s.Send(&pb.StreamingOutputCallResponse{Payload: r.Payload}); e != nil {
			return e
		}
	}
}

// Seed only an isolated temporary synthetic identity image. Real password
// verification, HTTP login, issued sessions and management approvals follow.
func seed(t *testing.T, path string) {
	t.Helper()
	g, e := core.Open(path)
	must(t, e)
	g.Close()
	password, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic interop password")
	must(t, e)
	book, e := identity.NewBook(identity.Account{Username: "fixture-owner", DisplayName: "Interop fixture", Role: "owner"}, password)
	must(t, e)
	raw, e := os.ReadFile(path)
	must(t, e)
	var state map[string]json.RawMessage
	must(t, json.Unmarshal(raw, &state))
	state["schema"] = json.RawMessage("3")
	state["identity"], e = book.MarshalPrivate()
	must(t, e)
	raw, e = json.Marshal(state)
	must(t, e)
	must(t, os.WriteFile(path+".identity-required", []byte("happy-identity-required-v1\n"), 0600))
	must(t, os.WriteFile(path, raw, 0600))
}

type manager struct {
	t    *testing.T
	base string
	c    *http.Client
}

func manage(t *testing.T, g *core.Gateway) *manager {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	must(t, e)
	hs := &http.Server{Handler: server.New(g, "synthetic-unused-bootstrap", l.Addr().String(), nil), ReadHeaderTimeout: time.Second}
	done := make(chan struct{})
	go func() { defer close(done); hs.Serve(l) }()
	t.Cleanup(func() { hs.Close(); <-done })
	jar, e := cookiejar.New(nil)
	must(t, e)
	m := &manager{t, "http://" + l.Addr().String(), &http.Client{Jar: jar, Timeout: 5 * time.Second}}
	m.request("GET", "/api/auth/mode", nil, nil, 200)
	m.request("POST", "/api/login", map[string]string{"username": "fixture-owner", "password": "synthetic interop password"}, nil, 200)
	return m
}
func (m *manager) request(method, path string, value, out any, want int, optionalHeaders ...http.Header) {
	m.t.Helper()
	raw, e := json.Marshal(value)
	must(m.t, e)
	r, e := http.NewRequest(method, m.base+path, bytes.NewReader(raw))
	must(m.t, e)
	r.Header.Set("Origin", m.base)
	r.Header.Set("Content-Type", "application/json")
	for _, headers := range optionalHeaders {
		for k, list := range headers {
			for _, value := range list {
				r.Header.Add(k, value)
			}
		}
	}
	resp, e := m.c.Do(r)
	must(m.t, e)
	defer resp.Body.Close()
	raw, e = io.ReadAll(resp.Body)
	must(m.t, e)
	if resp.StatusCode != want {
		m.t.Fatalf("%s %s status=%d want=%d body=%s", method, path, resp.StatusCode, want, raw)
	}
	if out != nil {
		must(m.t, json.Unmarshal(raw, out))
	}
}
func (m *manager) apply(s core.Spec, key string) core.Job {
	m.t.Helper()
	var p core.Plan
	m.request("POST", "/api/preview", s, &p, 200)
	if p.Operation != "" || p.After.Name != s.Name {
		m.t.Fatal("wrong approval")
	}
	var j core.Job
	m.request("POST", "/api/execute", map[string]any{"planId": p.ID, "key": key, "confirm": true}, &j, 200)
	if j.Status != "succeeded" || j.PlanID != p.ID || j.Digest != p.Digest || j.Operation != "" {
		m.t.Fatalf("unbound receipt: %+v", j)
	}
	return j
}
func newClient(t *testing.T, a string) (pb.TestServiceClient, *connectionStats) {
	t.Helper()
	st := new(connectionStats)
	cc, e := grpc.NewClient("passthrough:///"+a, grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithDisableRetry(), grpc.WithStatsHandler(st))
	must(t, e)
	t.Cleanup(func() { cc.Close() })
	return pb.NewTestServiceClient(cc), st
}
func checkMetadata(t *testing.T, h, tr metadata.MD) {
	t.Helper()
	if !reflect.DeepEqual(h.Get("x-server"), []string{"one", "two"}) || !reflect.DeepEqual(h.Get("x-server-bin"), []string{string([]byte{255, 0})}) || !reflect.DeepEqual(tr.Get("x-trailer-bin"), []string{string([]byte{0, 255})}) {
		t.Fatalf("response metadata changed: headers=%v trailers=%v", h, tr)
	}
	for _, md := range []metadata.MD{h, tr} {
		for _, k := range []string{"set-cookie", "x-happy-session"} {
			if len(md.Get(k)) != 0 {
				t.Fatalf("private response metadata %s", k)
			}
		}
	}
}
func unary(t *testing.T, c pb.TestServiceClient, value string) {
	t.Helper()
	var h, tr metadata.MD
	r, e := c.UnaryCall(rpcContext(t), &pb.SimpleRequest{Payload: &pb.Payload{Body: []byte(value)}}, grpc.Header(&h), grpc.Trailer(&tr))
	must(t, e)
	if string(r.GetPayload().GetBody()) != value {
		t.Fatal("protobuf payload changed")
	}
	checkMetadata(t, h, tr)
}
func bidi(t *testing.T, c pb.TestServiceClient, ctx context.Context) grpc.BidiStreamingClient[pb.StreamingOutputCallRequest, pb.StreamingOutputCallResponse] {
	t.Helper()
	s, e := c.FullDuplexCall(ctx)
	must(t, e)
	must(t, s.Send(&pb.StreamingOutputCallRequest{Payload: &pb.Payload{Body: []byte("first")}}))
	r, e := s.Recv()
	must(t, e)
	if string(r.GetPayload().GetBody()) != "first" {
		t.Fatal("bidi response required before half-close")
	}
	return s
}
func TestOfficialGeneratedClientThroughManagedGateway(t *testing.T) {
	pair, root := cert(t)
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	must(t, e)
	b := &backend{t: t}
	upstreamStats := new(connectionStats)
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
	spec := core.Spec{Name: "official-interop", Kind: "grpc", Listen: address(t), Target: l.Addr().String(), GRPC: &core.GRPCPolicy{Version: "loopback-h2-v1", MaxRPCSeconds: 3, MaxConcurrentRPCs: 8, ServerName: "interop.fixture", RootPEM: root}}
	m.apply(spec, "create-disabled")
	spec.Enabled = true
	m.apply(spec, "enable")
	if b.calls.Load() != 0 || upstreamStats.begins.Load() != 0 {
		t.Fatal("configuration dialed or invoked upstream")
	}
	c, front := newClient(t, spec.Listen)
	t.Run("unary_metadata_protobuf", func(t *testing.T) { unary(t, c, "actual protobuf: 日本語") })
	t.Run("client_streaming", func(t *testing.T) {
		s, e := c.StreamingInputCall(rpcContext(t))
		must(t, e)
		for _, v := range []string{"one", "three", "four"} {
			must(t, s.Send(&pb.StreamingInputCallRequest{Payload: &pb.Payload{Body: []byte(v)}}))
		}
		r, e := s.CloseAndRecv()
		must(t, e)
		if r.AggregatedPayloadSize != 12 {
			t.Fatal(r)
		}
		h, e := s.Header()
		must(t, e)
		checkMetadata(t, h, s.Trailer())
	})
	t.Run("server_streaming", func(t *testing.T) {
		s, e := c.StreamingOutputCall(rpcContext(t), &pb.StreamingOutputCallRequest{})
		must(t, e)
		for _, v := range []string{"one", "two", "three"} {
			r, e := s.Recv()
			must(t, e)
			if string(r.GetPayload().GetBody()) != v {
				t.Fatal(r)
			}
		}
		if _, e = s.Recv(); e != io.EOF {
			t.Fatal("terminal", e)
		}
		h, e := s.Header()
		must(t, e)
		checkMetadata(t, h, s.Trailer())
	})
	t.Run("bidi_live_before_halfclose", func(t *testing.T) {
		s := bidi(t, c, rpcContext(t))
		must(t, s.Send(&pb.StreamingOutputCallRequest{Payload: &pb.Payload{Body: []byte("second")}}))
		r, e := s.Recv()
		must(t, e)
		if string(r.GetPayload().GetBody()) != "second" {
			t.Fatal(r)
		}
		must(t, s.CloseSend())
		if _, e = s.Recv(); e != io.EOF {
			t.Fatal(e)
		}
		h, e := s.Header()
		must(t, e)
		checkMetadata(t, h, s.Trailer())
	})
	t.Run("status_message", func(t *testing.T) {
		_, e := c.UnaryCall(rpcContext(t), &pb.SimpleRequest{Payload: &pb.Payload{Body: []byte("denied")}})
		if status.Code(e) != codes.PermissionDenied || status.Convert(e).Message() != "explicit denial: 日本語 %" {
			t.Fatal(e)
		}
	})
	t.Run("unimplemented_routing", func(t *testing.T) {
		_, e := c.UnimplementedCall(rpcContext(t), &pb.Empty{})
		if status.Code(e) != codes.Unimplemented {
			t.Fatal(e)
		}
	})
	t.Run("early_final_without_halfclose", func(t *testing.T) {
		s, e := c.FullDuplexCall(rpcContext(t))
		must(t, e)
		must(t, s.Send(&pb.StreamingOutputCallRequest{Payload: &pb.Payload{Body: []byte("early-denied")}}))
		_, e = s.Recv()
		if status.Code(e) != codes.PermissionDenied {
			t.Fatal(e)
		}
		unary(t, c, "after-early")
	})
	t.Run("deadline", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(rpcContext(t), 80*time.Millisecond)
		defer cancel()
		_, e := c.UnaryCall(ctx, &pb.SimpleRequest{Payload: &pb.Payload{Body: []byte("deadline")}})
		if status.Code(e) != codes.DeadlineExceeded {
			t.Fatal(e)
		}
		wait(t, func() bool { return b.active.Load() == 0 })
		unary(t, c, "after-deadline")
	})
	t.Run("cancel_sibling_same_front_connection", func(t *testing.T) {
		ctx, cancel := context.WithCancel(rpcContext(t))
		s := bidi(t, c, ctx)
		cancel()
		_, e := s.Recv()
		if status.Code(e) != codes.Canceled {
			t.Fatal(e)
		}
		wait(t, func() bool { return b.active.Load() == 0 })
		unary(t, c, "sibling")
		if front.begins.Load() != 1 {
			t.Fatalf("cancellation reconnected frontend: %d", front.begins.Load())
		}
	})
	t.Run("active_exact_stop_reopen_close", func(t *testing.T) {
		s := bidi(t, c, rpcContext(t))
		spec.Enabled = false
		m.apply(spec, "exact-stop")
		_, e := s.Recv()
		if e == nil || e == io.EOF {
			t.Fatal("stop falsely succeeded", e)
		}
		wait(t, func() bool { return b.active.Load() == 0 })
		before := b.calls.Load()
		g.Close()
		g, e = core.Open(path)
		must(t, e)
		m = manage(t, g)
		var state core.State
		m.request("GET", "/api/state", nil, &state, 200)
		if state.Runtime[spec.Name] != "stopped" || b.calls.Load() != before {
			t.Fatal("stopped reopen invoked upstream")
		}
		// A generated client must see UNAVAILABLE for an untrusted TLS name,
		// without any application RPC reaching the authenticated backend.
		spec.GRPC.ServerName = "wrong.fixture"
		spec.Enabled = true
		m.apply(spec, "enable-wrong-name")
		wrong, _ := newClient(t, spec.Listen)
		_, err := wrong.UnaryCall(rpcContext(t), &pb.SimpleRequest{})
		if status.Code(err) != codes.Unavailable || b.calls.Load() != before {
			t.Fatal("TLS name failure did not fail closed", err)
		}
		spec.Enabled = false
		m.apply(spec, "stop-wrong-name")
		spec.GRPC.ServerName = "interop.fixture"
		spec.Enabled = true
		m.apply(spec, "re-enable")
		if b.calls.Load() != before {
			t.Fatal("enable preflight invoked RPC")
		}
		c2, _ := newClient(t, spec.Listen)
		s = bidi(t, c2, rpcContext(t))
		g.Close()
		_, e = s.Recv()
		if e == nil || e == io.EOF {
			t.Fatal("Close falsely succeeded", e)
		}
		wait(t, func() bool { return b.active.Load() == 0 })
	})
	if b.calls.Load() != 13 || upstreamStats.rpcs.Load() != 14 || upstreamStats.begins.Load() != 14 {
		t.Fatalf("unexpected RPC/replay count: implemented=%d total=%d TLS connections=%d", b.calls.Load(), upstreamStats.rpcs.Load(), upstreamStats.begins.Load())
	}
	t.Logf("official grpc-go generated-client matrix complete; implemented RPC count=%d; initial frontend connections=%d; total RPC/TLS connections=%d", b.calls.Load(), front.begins.Load(), upstreamStats.begins.Load())
}
