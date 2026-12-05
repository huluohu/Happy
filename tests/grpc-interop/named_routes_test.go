package interop

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	pb "google.golang.org/grpc/interop/grpc_testing"
	"google.golang.org/grpc/status"
	"happy.local/happy/internal/core"
)

const routedPrimary = "grpc.testing.TestService"
const routedSecondary = "grpc.health.v1.Health"

func liveRoutesManager(t *testing.T, directory, binary string) (*manager, func()) {
	t.Helper()
	host := address(t)
	_, port, err := net.SplitHostPort(host)
	must(t, err)
	base := "https://localhost:" + port
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey)
	must(t, err)
	root, err = x509.ParseCertificate(rootDER)
	must(t, err)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"localhost"}, NotBefore: root.NotBefore, NotAfter: root.NotAfter, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, root, &leafKey.PublicKey, rootKey)
	must(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	must(t, err)
	certificates := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})...)
	material, err := json.Marshal(map[string]string{"certificatePEM": string(certificates), "privateKeyPEM": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))})
	must(t, err)
	defer clear(material)
	defer clear(keyDER)
	path := filepath.Join(directory, "tls.json")
	must(t, os.WriteFile(path, material, 0600))
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	t.Cleanup(cancel)
	proc := exec.CommandContext(ctx, binary, "--data="+directory, "--listen="+host, "--management-origin="+base, "--management-tls-input="+path)
	log, err := os.Create(filepath.Join(directory, "native-process.log"))
	must(t, err)
	proc.Stdout, proc.Stderr = log, log
	t.Cleanup(func() { log.Close() })
	must(t, proc.Start())
	var finish sync.Once
	stop := func() {
		finish.Do(func() {
			_ = proc.Process.Signal(os.Interrupt)
			_ = proc.Wait()
		})
	}
	t.Cleanup(func() {
		stop()
		if t.Failed() {
			if output, err := os.ReadFile(log.Name()); err == nil {
				t.Logf("native Happy: %s", output)
			}
		}
	})
	roots := x509.NewCertPool()
	roots.AddCert(root)
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp4", host)
		},
	}
	t.Cleanup(transport.CloseIdleConnections)
	jar, err := cookiejar.New(nil)
	must(t, err)
	client := &http.Client{Transport: transport, Jar: jar, Timeout: 5 * time.Second}
	wait(t, func() bool {
		got, err := client.Get(base + "/api/auth/mode")
		if err != nil {
			return false
		}
		got.Body.Close()
		return got.StatusCode == 200
	})
	m := &manager{t, base, client}
	m.request("POST", "/api/login", map[string]string{"username": "fixture-owner", "password": "synthetic interop password"}, nil, 200)
	return m, stop
}

func routedUpstream(t *testing.T, primary bool) (string, string, *connectionStats) {
	t.Helper()
	pair, root := cert(t)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	samples := new(connectionStats)
	s := grpc.NewServer(grpc.StatsHandler(samples), grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2"}})))
	if primary {
		pb.RegisterTestServiceServer(s, &backend{t: t})
	}
	h := health.NewServer()
	h.SetServingStatus(routedPrimary, healthpb.HealthCheckResponse_SERVING)
	h.SetServingStatus(routedSecondary, healthpb.HealthCheckResponse_NOT_SERVING)
	healthpb.RegisterHealthServer(s, h)
	done := make(chan struct{})
	go func() { defer close(done); s.Serve(l) }()
	t.Cleanup(func() {
		s.Stop()
		<-done
	})
	return l.Addr().String(), root, samples
}

func TestOfficialGeneratedClientsRouteByExactServiceWithDistinctTLS(t *testing.T) {
	primaryTarget, primaryRoot, primaryStats := routedUpstream(t, true)
	secondaryTarget, secondaryRoot, secondaryStats := routedUpstream(t, false)
	data := filepath.Join(t.TempDir(), "private")
	must(t, os.Mkdir(data, 0700))
	path := filepath.Join(data, "state.json")
	seed(t, path)
	bin := os.Getenv("HAPPY_GRPC_WITNESS_BINARY")
	var m *manager
	var stopNative func()
	if bin == "" {
		g, err := core.Open(path)
		must(t, err)
		t.Cleanup(func() { g.Close() })
		m = manage(t, g)
	} else {
		m, stopNative = liveRoutesManager(t, data, bin)
	}
	spec := core.Spec{Name: "named-interop", Kind: "grpc", Listen: address(t), Target: primaryTarget, GRPC: &core.GRPCPolicy{
		Version: "loopback-h2-v1", MaxRPCSeconds: 3, MaxConcurrentRPCs: 8, ServerName: "interop.fixture", RootPEM: primaryRoot,
		PrimaryService: routedPrimary, ServiceRoutes: []core.GRPCServiceRoute{
			{Service: routedSecondary, Target: secondaryTarget, ServerName: "interop.fixture", RootPEM: secondaryRoot},
		},
	}}
	m.apply(spec, "create-named-disabled")
	spec.Enabled = true
	m.apply(spec, "enable-named")
	if primaryStats.begins.Load() != 0 || secondaryStats.begins.Load() != 0 {
		t.Fatal("review or enable dialed upstream")
	}
	client, err := grpc.NewClient("passthrough:///"+spec.Listen, grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithDisableRetry())
	must(t, err)
	t.Cleanup(func() { client.Close() })
	primary, secondary := pb.NewTestServiceClient(client), healthpb.NewHealthClient(client)
	unary(t, primary, "only the primary upstream")
	got, err := secondary.Check(rpcContext(t), &healthpb.HealthCheckRequest{Service: routedSecondary})
	must(t, err)
	if got.Status != healthpb.HealthCheckResponse_NOT_SERVING {
		t.Fatal(got)
	}
	var unknown pb.Empty
	err = client.Invoke(rpcContext(t), "/grpc.testing.testService/EmptyCall", &pb.Empty{}, &unknown)
	if status.Code(err) != codes.Unimplemented || primaryStats.begins.Load() != 1 || secondaryStats.begins.Load() != 1 {
		t.Fatalf("unmapped service was not refused before dial: %v %d %d", err, primaryStats.begins.Load(), secondaryStats.begins.Load())
	}
	if bin != "" {
		var authority struct {
			Version uint64 `json:"version"`
			Session string `json:"sessionStamp"`
			Owner   string `json:"ownerStamp"`
		}
		m.request("GET", "/api/state", nil, &authority, 200)
		headers := http.Header{"X-Happy-Session": {authority.Session}, "X-Happy-Owner": {authority.Owner}}
		for _, probe := range []struct{ service, want string }{{routedPrimary, "serving"}, {routedSecondary, "not_serving"}} {
			var result core.GRPCHealthResult
			m.request("POST", "/api/grpc/upstream-health", map[string]any{"name": spec.Name, "version": authority.Version, "service": probe.service}, &result, 200, headers)
			if result.Status != probe.want {
				t.Fatalf("probe %s returned %s, want %s", probe.service, result.Status, probe.want)
			}
		}
		before := [2]int32{primaryStats.begins.Load(), secondaryStats.begins.Load()}
		m.request("POST", "/api/grpc/upstream-health", map[string]any{"name": spec.Name, "version": authority.Version, "service": "other.Unknown"}, nil, 400, headers)
		if before != [2]int32{primaryStats.begins.Load(), secondaryStats.begins.Load()} {
			t.Fatal("unapproved health call reached a backend")
		}
	}
	spec.Enabled = false
	m.apply(spec, "stop-named")
	spec.GRPC.ServiceRoutes[0].RootPEM = primaryRoot
	m.apply(spec, "replace-named-secondary-with-wrong-trust")
	spec.Enabled = true
	m.apply(spec, "enable-named-with-wrong-secondary-trust")
	if _, err = secondary.Check(rpcContext(t), &healthpb.HealthCheckRequest{Service: routedSecondary}); status.Code(err) != codes.Unavailable {
		t.Fatalf("secondary accepted the other route's CA: %v", err)
	}
	unary(t, primary, "primary retains independent trust")
	spec.Enabled = false
	m.apply(spec, "final-stop-named")
	if stopNative != nil {
		spec.GRPC.ServiceRoutes[0].RootPEM = secondaryRoot
		m.apply(spec, "restore-qualified-secondary-trust")
		stopNative()
		m, _ = liveRoutesManager(t, data, bin)
		var saved core.State
		m.request("GET", "/api/state", nil, &saved, 200)
		found := false
		for _, current := range saved.Services {
			if current.Name == spec.Name {
				found = !current.Enabled && current.GRPC != nil && current.GRPC.PrimaryService == routedPrimary &&
					len(current.GRPC.ServiceRoutes) == 1 && current.GRPC.ServiceRoutes[0] == spec.GRPC.ServiceRoutes[0]
			}
		}
		if !found {
			t.Fatal("native restart lost the exact stopped named route configuration")
		}
		spec.Enabled = true
		m.apply(spec, "activate-restored-routing")
		fresh, err := grpc.NewClient("passthrough:///"+spec.Listen, grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithDisableRetry())
		must(t, err)
		defer fresh.Close()
		unary(t, pb.NewTestServiceClient(fresh), "restored primary")
		result, err := healthpb.NewHealthClient(fresh).Check(rpcContext(t), &healthpb.HealthCheckRequest{Service: routedSecondary})
		must(t, err)
		if result.Status != healthpb.HealthCheckResponse_NOT_SERVING {
			t.Fatal("restored secondary reported unexpected health", result)
		}
		spec.Enabled = false
		m.apply(spec, "stop-restored-routing")
	}
}
