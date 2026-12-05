package core

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"testing"
)

func TestGRPCNamedServiceRoutesAreApprovedAndNeverFallThrough(t *testing.T) {
	g, owner := grpcGatewayFixture(t)
	reply := func(m string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, e := io.Copy(io.Discard, r.Body); e != nil {
				t.Error(e)
			}
			w.Header().Set("Content-Type", "application/grpc")
			w.Header().Set("Trailer", "Grpc-Status")
			w.Write(grpcRuntimeFrame(m))
			w.Header().Set("Grpc-Status", "0")
		})
	}
	mainTarget, mainRoot, mainCalls := grpcGatewayUpstream(t, reply("first"))
	alternateTarget, alternateRoot, alternateCalls := grpcGatewayUpstream(t, reply("other"))
	s := grpcTestSpec(t, mainTarget, mainRoot)
	s.Enabled = true
	policy := map[string]any{
		"version": s.GRPC.Version, "maxRPCSeconds": s.GRPC.MaxRPCSeconds, "maxConcurrentRPCs": s.GRPC.MaxConcurrentRPCs,
		"serverName": s.GRPC.ServerName, "rootPEM": s.GRPC.RootPEM, "primaryService": "vendor.Primary",
		"serviceRoutes": []map[string]any{{"service": "vendor.Other", "target": alternateTarget, "serverName": s.GRPC.ServerName, "rootPEM": alternateRoot}},
	}
	wire, _ := json.Marshal(policy)
	if err := json.Unmarshal(wire, s.GRPC); err != nil {
		t.Fatalf("named service policy must be admitted: %v", err)
	}
	plan, err := g.Preview(owner, s)
	if err != nil {
		t.Fatal(err)
	}
	job, err := g.Execute(owner, plan.ID, "grpc-named-route")
	if err != nil || job.Status != "succeeded" {
		t.Fatal(job, err)
	}
	cc := grpcTestConn(t, s.Listen)
	request := func(method, wantBody, wantStatus string) {
		t.Helper()
		request := grpcTestAsyncRequest(t, cc, s.Listen, method, bytes.NewReader(grpcRuntimeFrame("echo")))
		response := grpcTestAwaitResponse(t, request)
		if wantBody != "" {
			grpcTestReadFrame(t, response.Body, grpcRuntimeFrame(wantBody))
		}
		raw, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || len(raw) != 0 {
			t.Fatal(method, raw, err)
		}
		status := response.Trailer.Get("Grpc-Status")
		if status == "" {
			status = response.Header.Get("Grpc-Status")
		}
		if status != wantStatus {
			t.Fatalf("%s status %s, want %s", method, status, wantStatus)
		}
	}
	request("/vendor.Primary/Find", "first", "0")
	request("/vendor.Other/Find", "other", "0")
	request("/vendor.OtherExtra/Find", "", "12")
	request("/vendor.other/Find", "", "12")
	if mainCalls.Load() != 1 || alternateCalls.Load() != 1 {
		t.Fatalf("unexpected upstream connection totals: %d, %d", mainCalls.Load(), alternateCalls.Load())
	}
}

func TestGRPCPrivateUpstreamPinsBothRoutesAndProtectsManagement(t *testing.T) {
	listen := "127.0.0.1:22000"
	s := grpcTestSpec(t, "127.0.0.1:22001", "")
	s.Listen = listen
	p := map[string]any{
		"version": "private-upstream-h2-v1", "maxRPCSeconds": 3, "maxConcurrentRPCs": 5,
		"serverName": "primary.fixture", "upstreamCIDR": "192.168.24.0/24",
		"primaryService": "corp.Primary",
		"serviceRoutes": []map[string]any{
			{"service": "corp.Remote", "target": "192.168.24.12:19333", "serverName": "remote.fixture"},
		},
	}
	wire, _ := json.Marshal(p)
	if err := json.Unmarshal(wire, s.GRPC); err != nil || validateGRPCSpec(s) != nil {
		t.Fatalf("explicit pinned private upstream rejected: %v %v", err, validateGRPCSpec(s))
	}
	if err := validateNetworkDeployment(s, true, netip.Prefix{}); err == nil {
		t.Fatal("container without an isolated management network enabled private routing")
	}
	if err := validateNetworkDeployment(s, false, netip.MustParsePrefix("192.168.24.128/25")); err == nil {
		t.Fatal("approved upstream range overlapped reserved management network")
	}
	if err := validateManagementPort(s, 19333); err == nil {
		t.Fatal("named route could reach management's port")
	}
	s.Enabled = true
	intermediate := Spec{Name: "intermediate", Kind: "tcp", Listen: "127.0.0.1:19333", Target: "127.0.0.1:19334", Enabled: true}
	if err := validatePrivateManagementChains([]Spec{s, intermediate}, 19334); err == nil {
		t.Fatal("named route could reach management through a forwarding chain")
	}
	for _, target := range []string{"192.168.25.12:19333", "8.8.8.8:19333", "169.254.169.254:19333", "remote.fixture:19333", "127.0.0.1:22001", listen} {
		bad := copySpec(s)
		bad.GRPC.ServiceRoutes[0].Target = target
		if err := validateGRPCSpec(bad); err == nil {
			t.Fatalf("out-of-policy target accepted: %s", target)
		}
	}
}

func TestGRPCPrivateTLSIngressPinsSocketPeerAndReservesManagement(t *testing.T) {
	s := grpcTestSpec(t, "127.0.0.1:22611", "")
	s.Listen = "192.168.88.21:22610"
	s.FrontendProtocol = "https"
	s.HTTPHost = "grpc.fixture:22610"
	raw, _ := json.Marshal(map[string]any{
		"version": "loopback-h2-v1", "maxRPCSeconds": 3, "maxConcurrentRPCs": 4, "serverName": "other.fixture",
		"frontendSourceCIDRs": []string{"192.168.88.22/32"},
	})
	if err := json.Unmarshal(raw, s.GRPC); err != nil || validateGRPCSpec(s) != nil {
		t.Fatalf("approved private HTTPS gRPC ingress rejected: %v %v", err, validateGRPCSpec(s))
	}
	if err := validateNetworkDeployment(s, false, netip.MustParsePrefix("192.168.88.22/32")); err == nil {
		t.Fatal("management peers were admitted as gRPC clients")
	}
	for _, mutate := range []func(*Spec){
		func(s *Spec) { s.FrontendProtocol = "" },
		func(s *Spec) { s.Listen = "0.0.0.0:22610" },
		func(s *Spec) { s.Listen = "127.0.0.1:22610" },
		func(s *Spec) { s.HTTPHost = "grpc.fixture:22611" },
	} {
		test := copySpec(s)
		mutate(&test)
		if validateGRPCSpec(test) == nil {
			t.Fatal("invalid private listener accepted", test.Listen, test.FrontendProtocol)
		}
	}
}
