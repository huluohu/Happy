package core

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func frontendPeer(t *testing.T, listen string, cert []byte) string {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(cert)
	c, e := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", listen, &tls.Config{RootCAs: roots, ServerName: "business.test", MinVersion: tls.VersionTLS12})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	return certificateHash(c.ConnectionState().PeerCertificates[0].Raw)
}
func TestFrontendTLSReplacementPersistenceFaultWindows(t *testing.T) {
	for _, after := range []bool{false, true} {
		for at := 1; at <= 3; at++ {
			t.Run(fmt.Sprintf("save-%d-after-%t", at, after), func(t *testing.T) {
				g, p, s, cert, key := frontendConfiguredGateway(t)
				frontendApprove(t, g, p, s, key)
				state, _ := g.Snapshot(p)
				plan, e := g.PreviewFrontendTLS(p, FrontendTLSDraft{Listen: s.Listen, Certificate: "server-cert", Enabled: true, Version: state.Version})
				if e != nil {
					t.Fatal(e)
				}
				g.writer = &failingWriter{path: g.path, at: at, after: after}
				_, e = g.ExecuteFrontendTLS(p, plan.ID, "uncertain-tls")
				code(t, e, "outcome_unknown")
				if !g.state.WriteBlocked {
					t.Fatal("uncertain save did not fence")
				}
				frontendPeer(t, s.Listen, cert)
				if _, e = g.PreviewFrontendTLS(p, FrontendTLSDraft{Listen: s.Listen, Certificate: "server-cert", Enabled: true, Version: g.state.Version}); e == nil {
					t.Fatal("uncertainty allowed a fresh mutation")
				}
				disk, e := os.ReadFile(g.path)
				if e != nil {
					t.Fatal(e)
				}
				if strings.Contains(string(disk), "PRIVATE KEY") {
					t.Fatal("private material persisted")
				}
				path := g.path
				g.Close()
				reopened, e := Open(path)
				if e != nil {
					t.Fatal(e)
				}
				defer reopened.Close()
				fresh, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "fault-reopen")
				if e != nil {
					t.Fatal(e)
				}
				if c, e := net.DialTimeout("tcp", s.Listen, 100*time.Millisecond); e == nil {
					c.Close()
					t.Fatal("restart used material or plaintext without fresh import")
				}
				replay, e := reopened.ExecuteFrontendTLS(fresh, plan.ID, "uncertain-tls")
				if at == 1 && !after {
					if e == nil || e.Error() != "plan_missing" {
						t.Fatal("fabricated absent intent", replay, e)
					}
				} else if e != nil || replay.PlanID != plan.ID {
					t.Fatal("original durable receipt lost", replay, e)
				}
				if c, e := net.DialTimeout("tcp", s.Listen, 100*time.Millisecond); e == nil {
					c.Close()
					t.Fatal("receipt replay reactivated listener")
				}
			})
		}
	}
}
func TestFrontendTLSIndependentApprovalCancellationAndConcurrency(t *testing.T) {
	g, p, s, _, key := frontendConfiguredGateway(t)
	state, _ := g.Snapshot(p)
	m, e := g.StageFrontendTLSMaterial(p, "server-cert", state.Version, key)
	if e != nil {
		t.Fatal(e)
	}
	other, e := g.AuthenticateIdentity("second-owner", "synthetic persistent identity fixture", "different-owner")
	if e != nil {
		t.Fatal(e)
	}
	d := FrontendTLSDraft{Listen: s.Listen, Certificate: "server-cert", MaterialID: m.ID, Enabled: true, Version: state.Version}
	if _, e = g.PreviewFrontendTLS(other, d); e == nil {
		t.Fatal("other owner adopted staged private reference")
	}
	plan, e := g.PreviewFrontendTLS(p, d)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteFrontendTLS(other, plan.ID, "foreign-owner"); e == nil {
		t.Fatal("foreign owner consumed approval")
	}
	if e = g.CancelFrontendTLS(other, plan.ID); e == nil {
		t.Fatal("foreign owner cancelled approval")
	}
	if e = g.CancelFrontendTLS(p, plan.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteFrontendTLS(p, plan.ID, "cancelled-tls"); e == nil {
		t.Fatal("cancelled approval executed")
	}
	plan, e = g.PreviewFrontendTLS(p, d)
	if e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	results := make(chan Job, 2)
	errors := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			j, e := g.ExecuteFrontendTLS(p, plan.ID, "one-commit")
			results <- j
			errors <- e
		}()
	}
	wg.Wait()
	close(results)
	close(errors)
	for e := range errors {
		if e != nil {
			t.Fatal(e)
		}
	}
	id := ""
	for j := range results {
		if j.Status != "succeeded" || id != "" && id != j.ID {
			t.Fatal("duplicate dispatch", j)
		}
		id = j.ID
	}
	if e = g.CancelFrontendTLS(p, plan.ID); e == nil {
		t.Fatal("consumed action presented as cancellable preview")
	}
	scoped := other
	scoped.Scoped = true
	scoped.ServiceNames = map[string]bool{s.Name: true}
	if _, e = g.ReadFrontendTLS(scoped); e == nil {
		t.Fatal("scoped principal read listener-global policy")
	}
	if _, e = g.StageFrontendTLSMaterial(scoped, "server-cert", g.state.Version, key); e == nil {
		t.Fatal("scoped principal staged listener-global material")
	}
}

func TestFrontendTLSTicketsCannotRetainOldCertificateAfterRotation(t *testing.T) {
	g, p, s, cert, key := frontendConfiguredGateway(t)
	frontendApprove(t, g, p, s, key)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(cert)
	config := &tls.Config{RootCAs: roots, ServerName: "business.test", MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, ClientSessionCache: tls.NewLRUClientSessionCache(4)}
	handshake := func() tls.ConnectionState {
		c, e := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", s.Listen, config)
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", s.HTTPHost)
		io.Copy(io.Discard, c)
		return c.ConnectionState()
	}
	handshake()
	cert2, key2 := frontendSyntheticMaterial(t)
	cp, e := g.PreviewPublicCertificate(p, "replacement-cert", string(cert2), true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, cp.ID, "second-public"); e != nil {
		t.Fatal(e)
	}
	roots.AppendCertsFromPEM(cert2)
	state, _ := g.Snapshot(p)
	m, e := g.StageFrontendTLSMaterial(p, "replacement-cert", state.Version, key2)
	if e != nil {
		t.Fatal(e)
	}
	plan, e := g.PreviewFrontendTLS(p, FrontendTLSDraft{Listen: s.Listen, Certificate: "replacement-cert", MaterialID: m.ID, Enabled: true, Version: state.Version})
	if e != nil {
		t.Fatal(e)
	}
	if j, e := g.ExecuteFrontendTLS(p, plan.ID, "rotate-with-cache"); e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	actual := handshake()
	parsed, _ := parsePublicCertificates(cert2)
	if actual.DidResume || certificateHash(actual.PeerCertificates[0].Raw) != certificateHash(parsed[0].Raw) {
		t.Fatal("new connection reused old material through TLS session resumption")
	}
}
func TestFrontendTLSRepeatedRotationRetiresUnreferencedMaterial(t *testing.T) {
	g, p, s, _, key := frontendConfiguredGateway(t)
	frontendApprove(t, g, p, s, key)
	for i := 0; i < 20; i++ {
		frontendApprove(t, g, p, s, key)
	}
	for _, entry := range g.frontendTLSProvider.entries {
		if entry.public.ID != g.state.TLSListeners[0].MaterialID && entry.public.Expires.After(time.Now().Add(7*time.Second)) {
			t.Fatal("superseded sealed key retained for its full certificate lifetime")
		}
	}
}
func TestFrontendTLSCandidateExpiryDuringSavePreservesConfirmedPolicy(t *testing.T) {
	g, p, s, cert, key := frontendConfiguredGateway(t)
	frontendApprove(t, g, p, s, key)
	previous, _ := g.frontendPolicyLocked(s.Listen)
	now := time.Now()
	candidateKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(99), DNSNames: []string{"business.test"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(40 * time.Second), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, template, template, &candidateKey.PublicKey, candidateKey)
	if e != nil {
		t.Fatal(e)
	}
	public := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	raw, e := x509.MarshalPKCS8PrivateKey(candidateKey)
	if e != nil {
		t.Fatal(e)
	}
	private := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})
	cp, e := g.PreviewPublicCertificate(p, "soon-expired", string(public), true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, cp.ID, "short-public"); e != nil {
		t.Fatal(e)
	}
	state, _ := g.Snapshot(p)
	m, e := g.StageFrontendTLSMaterial(p, "soon-expired", state.Version, private)
	if e != nil {
		t.Fatal(e)
	}
	plan, e := g.PreviewFrontendTLS(p, FrontendTLSDraft{Listen: s.Listen, Certificate: "soon-expired", MaterialID: m.ID, Enabled: true, Version: state.Version})
	if e != nil {
		t.Fatal(e)
	}
	g.writer = &frontendClockWriter{g: g, delegate: g.writer, at: 2, future: now.Add(time.Minute)}
	j, e := g.ExecuteFrontendTLS(p, plan.ID, "expires-during-save")
	if e != nil || j.Status != "failed" {
		t.Fatal(j, e)
	}
	if current, _ := g.frontendPolicyLocked(s.Listen); current.MaterialID != previous.MaterialID {
		t.Fatal("failed candidate replaced confirmed listener policy")
	}
	g.mu.Lock()
	g.syncHTTPListenersLocked()
	g.mu.Unlock()
	frontendPeer(t, s.Listen, cert)
}
