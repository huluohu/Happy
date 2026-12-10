//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/server"
)

func TestManagedVisitorReadinessIsSeparateAndOptIn(t *testing.T) {
	ctx := context.Background()
	m, err := openManagedFRPVisitor(ctx, t.TempDir(), "/unused/frpc", "", 16666)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	var p server.FRPVisitorProfile
	if err := json.Unmarshal([]byte(`{"probeSHA256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`), &p); err != nil {
		t.Fatal(err)
	}
	m.profile = &p
	m.state = "running"
	raw, err := json.Marshal(m.View())
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got["state"] != "running" || got["readiness"] != "unverified" {
		t.Fatalf("process startup is not readiness: %s", raw)
	}
}

func TestManagedVisitorProvesOwnedTargetForOnlyTheCurrentRun(t *testing.T) {
	frps, frpc := os.Getenv("HAPPY_NATIVE_FRPS"), os.Getenv("HAPPY_NATIVE_FRPC")
	if frps == "" || frpc == "" {
		t.Skip("exact provisioned FRP runtime fixture required")
	}
	digest := func(path string) string {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%x", sha256.Sum256(raw))
	}
	ctx, cancel := context.WithTimeout(t.Context(), 32*time.Second)
	defer cancel()
	const response = "owned readiness fixture"
	var available atomic.Bool
	var requests atomic.Int64
	available.Store(true)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/happy-frp-readiness" {
			http.NotFound(w, r)
			return
		}
		requests.Add(1)
		if !available.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		fmt.Fprint(w, response)
	}))
	defer target.Close()
	ports := []net.Listener{}
	for range 4 {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ports = append(ports, l)
		defer l.Close()
	}

	now := time.Now()
	caPub, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Owned FRP readiness fixture"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, caPub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	asPEM := func(kind string, der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
	}
	base := server.FRPVisitorProfile{RelayIP: "127.0.0.1", RelayPort: ports[0].Addr().(*net.TCPAddr).Port,
		CA: asPEM("CERTIFICATE", caDER), Token: strings.Repeat("a", 64), VisitorSecret: strings.Repeat("b", 64)}
	withRole := func(serial int64, eku x509.ExtKeyUsage) server.FRPVisitorProfile {
		t.Helper()
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{eku}}
		if eku == x509.ExtKeyUsageServerAuth {
			leaf.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		}
		certDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, pub, caKey)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		p := base
		p.Certificate, p.PrivateKey = asPEM("CERTIFICATE", certDER), asPEM("PRIVATE KEY", keyDER)
		return p
	}
	relayProfile := withRole(2, x509.ExtKeyUsageServerAuth)
	connectorProfile := withRole(3, x509.ExtKeyUsageClientAuth)
	connectorProfile.TargetPort = target.Listener.Addr().(*net.TCPAddr).Port
	visitorProfile := withRole(4, x509.ExtKeyUsageClientAuth)
	visitorProfile.VisitorPort = ports[1].Addr().(*net.TCPAddr).Port
	visitorProfile.ProbeSHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(response)))
	passiveProfile := visitorProfile
	passiveProfile.ProbeSHA256 = ""
	passiveProfile.VisitorPort = ports[2].Addr().(*net.TCPAddr).Port
	passiveProfile.RelayPort = ports[3].Addr().(*net.TCPAddr).Port
	for _, port := range ports {
		port.Close()
	}
	if os.Getenv("HAPPY_FRP_MANAGED_BROWSER") != "" {
		t.Run("owner_browser_dashboard", func(t *testing.T) {
			testManagedFRPDashboardOwnerBrowser(t, frps, frpc, digest, relayProfile, connectorProfile, visitorProfile, passiveProfile, &available, &requests, false)
		})
		t.Run("owner_browser_configures_primary", func(t *testing.T) {
			testManagedFRPDashboardOwnerBrowser(t, frps, frpc, digest, relayProfile, connectorProfile, visitorProfile, passiveProfile, &available, &requests, true)
		})
		return
	}
	root := t.TempDir()
	open := func(bin, role, file string) *managedFRPVisitor {
		t.Helper()
		m, err := openManagedFRPClientRole(ctx, root, bin, digest(bin), role, file, 16666)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(m.Close)
		return m
	}
	relayCredentials := t.TempDir()
	if err := os.Chmod(relayCredentials, 0700); err != nil {
		t.Fatal(err)
	}
	for name, raw := range visitorMaterial(relayProfile) {
		if name != "visitor-secret" {
			if err := os.WriteFile(filepath.Join(relayCredentials, name), raw, 0600); err != nil {
				t.Fatal(err)
			}
		}
		clear(raw)
	}
	relayCtx, stopRelay := context.WithCancel(ctx)
	relayDone := make(chan error, 1)
	relay := managedFRPVisitor{role: "relay", binary: frps, digest: digest(frps)}
	go func() {
		relayDone <- runFRPPeerWithRelayGrant(relayCtx, relay.args(relayProfile, relayCredentials), io.Discard, frps, relayProfile.VisitorSecret)
	}()
	defer func() {
		stopRelay()
		if err := <-relayDone; err != nil {
			t.Error("owned relay:", err)
		}
	}()
	connector := open(frpc, "connector", managedFRPConnectorFile)
	visitor := open(frpc, "visitor", managedFRPVisitorFile)
	apply := func(m *managedFRPVisitor, action string, p server.FRPVisitorProfile) server.FRPVisitorView {
		t.Helper()
		v, err := m.Change(server.FRPVisitorCommand{Action: action, Revision: m.View().Revision, Confirm: true, Profile: p})
		if err != nil {
			t.Fatalf("%s %s: %v", m.role, action, err)
		}
		return v
	}
	for _, step := range []struct {
		worker  *managedFRPVisitor
		profile server.FRPVisitorProfile
	}{
		{connector, connectorProfile}, {visitor, visitorProfile},
	} {
		if v := apply(step.worker, "save", step.profile); v.ReadinessValidForMS != 0 {
			t.Fatalf("save started a probe: %+v", v)
		}
		if v := apply(step.worker, "start", server.FRPVisitorProfile{}); v.ReadinessValidForMS != 0 {
			t.Fatalf("starting a process claimed fresh proof: %+v", v)
		}
	}
	waitFor := func(want string) {
		t.Helper()
		expiry := time.Now().Add(8 * time.Second)
		for time.Now().Before(expiry) && ctx.Err() == nil {
			v := visitor.View()
			if v.State == "running" && v.Readiness == want && v.ReadinessValidForMS > 0 && v.ReadinessValidForMS <= 3000 {
				return
			}
			time.Sleep(40 * time.Millisecond)
		}
		t.Fatalf("no fresh %s: %+v", want, visitor.View())
	}
	waitFor("probe-match")
	available.Store(false)
	waitFor("probe-failed")
	available.Store(true)
	waitFor("probe-match")
	if v := apply(visitor, "stop", server.FRPVisitorProfile{}); v.State != "stopped" || v.Readiness != "unverified" || v.ReadinessValidForMS != 0 {
		t.Fatalf("stop retained proof: %+v", v)
	}
	if v := apply(visitor, "start", server.FRPVisitorProfile{}); v.Readiness != "unverified" || v.ReadinessValidForMS != 0 {
		t.Fatalf("restart inherited proof: %+v", v)
	}
	waitFor("probe-match")
	if connector.View().Readiness != "" {
		t.Fatal("visitor proof leaked to another role")
	}
	apply(visitor, "stop", server.FRPVisitorProfile{})
	probe := visitorProfile.ProbeSHA256
	visitorProfile.ProbeSHA256 = ""
	apply(visitor, "save", visitorProfile)
	count := requests.Load()
	apply(visitor, "start", server.FRPVisitorProfile{})
	waitFor("listener-bound")
	if requests.Load() != count {
		t.Fatal("listener-only evidence sent a request to the target")
	}
	apply(visitor, "stop", server.FRPVisitorProfile{})
	visitorProfile.ProbeSHA256 = probe
	apply(visitor, "save", visitorProfile)
	visitor.Close()
	reopen := open(frpc, "visitor", managedFRPVisitorFile)
	if v := reopen.View(); v.State != "stopped" || v.Readiness != "unverified" || v.ProbeSHA256 != visitorProfile.ProbeSHA256 || v.ReadinessValidForMS != 0 {
		t.Fatalf("reopen lost preference or retained old observation: %+v", v)
	}
}
