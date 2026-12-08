package core

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"testing"
	"time"
)

func frontendNamedMaterial(t *testing.T, host string) ([]byte, []byte) {
	return frontendNamedMaterialLifetime(t, host, time.Hour)
}
func frontendNamedMaterialLifetime(t *testing.T, host string, lifetime time.Duration, extraHosts ...string) ([]byte, []byte) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(82), DNSNames: append([]string{host}, extraHosts...), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(lifetime), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})
}
func frontendSNISetup(t *testing.T) (*Gateway, Principal, Spec, [][]byte, [][]byte, FrontendTLSDraft) {
	t.Helper()
	return frontendSNISetupWithSecond(t, false)
}

func frontendSNISetupWithSecond(t *testing.T, enableSecond bool) (*Gateway, Principal, Spec, [][]byte, [][]byte, FrontendTLSDraft) {
	t.Helper()
	g, p, a, first, key := frontendConfiguredGateway(t)
	second, key2 := frontendNamedMaterial(t, "second.test")
	cp, e := g.PreviewPublicCertificate(p, "second-cert", string(second), true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, cp.ID, "second-public"); e != nil {
		t.Fatal(e)
	}
	b := a
	b.Name = "beta"
	_, port, _ := net.SplitHostPort(a.Listen)
	b.HTTPHost = net.JoinHostPort("second.test", port)
	b.Enabled = enableSecond
	bp, e := g.Preview(p, b)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, bp.ID, "second-rule"); e != nil {
		t.Fatal(e)
	}
	state, _ := g.Snapshot(p)
	entries := []FrontendTLSCertificateDraft{}
	for i, name := range []string{"server-cert", "second-cert"} {
		keys := [][]byte{key, key2}
		m, e := g.StageFrontendTLSMaterial(p, name, state.Version, keys[i])
		if e != nil {
			t.Fatal(e)
		}
		entries = append(entries, FrontendTLSCertificateDraft{Certificate: name, MaterialID: m.ID, Hosts: []string{[]string{"business.test", "second.test"}[i]}})
	}
	return g, p, a, [][]byte{first, second}, [][]byte{key, key2}, FrontendTLSDraft{Listen: a.Listen, Enabled: true, Version: state.Version, Certificates: entries}
}
func TestFrontendSNIExactSetCoverageAndActualIdentities(t *testing.T) {
	g, p, a, certs, _, d := frontendSNISetup(t)
	invalid := []FrontendTLSDraft{}
	for _, kind := range []string{"duplicate", "uncovered", "wrong-cert", "unused", "mixed-legacy"} {
		v := d
		v.Certificates = append([]FrontendTLSCertificateDraft{}, d.Certificates...)
		switch kind {
		case "duplicate":
			v.Certificates[1].Hosts = []string{"business.test"}
		case "uncovered":
			v.Certificates = v.Certificates[:1]
		case "wrong-cert":
			v.Certificates[0].Hosts = []string{"second.test"}
			v.Certificates[1].Hosts = []string{"business.test"}
		case "unused":
			v.Certificates[0].Hosts = []string{"business.test", "unused.test"}
		case "mixed-legacy":
			v.Certificate = "server-cert"
		}
		invalid = append(invalid, v)
	}
	for _, v := range invalid {
		if _, e := g.PreviewFrontendTLS(p, v); e == nil {
			t.Fatal("invalid set approved", v)
		}
	}
	plan, e := g.PreviewFrontendTLS(p, d)
	if e != nil {
		t.Fatal(e)
	}
	if len(plan.TLS.Certificates) != 2 || len(plan.TLS.Services) != 2 {
		t.Fatal("incomplete public review", plan.TLS)
	}
	j, e := g.ExecuteFrontendTLS(p, plan.ID, "sni-approve")
	if e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	if g.state.Schema != 5 {
		t.Fatal("multi certificate policy did not prevent old binary downgrade")
	}
	for i, host := range []string{"business.test", "second.test"} {
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(certs[i])
		c, e := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", a.Listen, &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12})
		if e != nil {
			t.Fatal(host, e)
		}
		if c.ConnectionState().PeerCertificates[0].VerifyHostname(host) != nil {
			t.Fatal("wrong selected identity")
		}
		c.Close()
	}
	for _, name := range []string{"unknown.test", ""} {
		c, e := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", a.Listen, &tls.Config{InsecureSkipVerify: true, ServerName: name, MinVersion: tls.VersionTLS12})
		if e == nil {
			c.Close()
			t.Fatal("unknown/empty SNI accepted", name)
		}
	}
	state, _ := g.Snapshot(p)
	if _, e = g.PreviewFrontendTLS(p, FrontendTLSDraft{Listen: a.Listen, Certificate: "server-cert", Enabled: true, Version: state.Version}); e == nil {
		t.Fatal("legacy update dropped a certificate sibling")
	}
	disk, e := load(g.path)
	if e != nil || disk.Schema != 5 || len(disk.TLSListeners) != 2 {
		t.Fatal("schema5 read", e)
	}
	if len(g.frontendPoliciesLocked(a.Listen)) != 2 {
		t.Fatal("group missing")
	}
}

// Overlapping SANs never create first-match/default precedence: only the explicit map selects.
func TestFrontendSNIOverlappingSANsUseExplicitMapping(t *testing.T) {
	g, p, a, _, _, d := frontendSNISetup(t)
	certs := make([][]byte, 2)
	keys := make([][]byte, 2)
	for i, name := range []string{"server-cert", "second-cert"} {
		certs[i], keys[i] = frontendNamedMaterialLifetime(t, "business.test", time.Hour, "second.test")
		cp, e := g.PreviewPublicCertificate(p, name, string(certs[i]), true)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = g.Execute(p, cp.ID, fmt.Sprintf("overlap-public-%d", i)); e != nil {
			t.Fatal(e)
		}
	}
	state, _ := g.Snapshot(p)
	d.Version = state.Version
	for i := range d.Certificates {
		m, e := g.StageFrontendTLSMaterial(p, d.Certificates[i].Certificate, state.Version, keys[i])
		if e != nil {
			t.Fatal(e)
		}
		d.Certificates[i].MaterialID = m.ID
	}
	// Reverse order to ensure the first SAN match cannot win.
	d.Certificates[0], d.Certificates[1] = d.Certificates[1], d.Certificates[0]
	plan, e := g.PreviewFrontendTLS(p, d)
	if e != nil {
		t.Fatal(e)
	}
	if j, e := g.ExecuteFrontendTLS(p, plan.ID, "overlap-map"); e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	for i, host := range []string{"business.test", "second.test"} {
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(certs[i])
		c, e := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", a.Listen, &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12})
		if e != nil {
			t.Fatal(host, e)
		}
		leaf, _ := pem.Decode(certs[i])
		if string(c.ConnectionState().PeerCertificates[0].Raw) != string(leaf.Bytes) {
			t.Fatal("implicit SAN precedence", host)
		}
		c.Close()
	}
}

func TestFrontendSNIHostCannotFrontAnotherApprovedIdentity(t *testing.T) {
	g, p, a, certs, _, d := frontendSNISetup(t)
	plan, e := g.PreviewFrontendTLS(p, d)
	if e != nil {
		t.Fatal(e)
	}
	if j, e := g.ExecuteFrontendTLS(p, plan.ID, "fronting-setup"); e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certs[0])
	c, e := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", a.Listen, &tls.Config{RootCAs: roots, ServerName: "business.test", MinVersion: tls.VersionTLS12})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	_, port, _ := net.SplitHostPort(a.Listen)
	fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: second.test:%s\r\nConnection: close\r\n\r\n", port)
	response, e := http.ReadResponse(bufio.NewReader(c), nil)
	if e != nil {
		t.Fatal(e)
	}
	defer response.Body.Close()
	if response.StatusCode != 421 {
		t.Fatal("cross-SNI request routed under another certificate identity", response.StatusCode)
	}
}

func TestFrontendSNIComparisonOnlyASCIICase(t *testing.T) {
	for _, name := range []string{"BUSINESS.TEST", "business.test", "business.test."} {
		if !frontendSNIEqual(name, "business.test") {
			t.Fatal("valid ASCII case rejected")
		}
	}
	for _, name := range []string{"buſineſs.test", "business.test..", "", "foreign.test"} {
		if frontendSNIEqual(name, "business.test") {
			t.Fatal("nonexact/Unicode SNI alias accepted", name)
		}
	}
}
func TestFrontendSNICompleteReplacementHasSeparateStagingBudget(t *testing.T) {
	cert, key := frontendSyntheticMaterial(t)
	provider, e := newFrontendTLSProvider()
	if e != nil {
		t.Fatal(e)
	}
	defer provider.close()
	now := time.Now()
	for i := 1; i <= 16; i++ {
		binding := frontendTLSMaterialBinding{Owner: "fixture", Certificate: "public", Revision: uint64(i)}
		m, e := provider.stage(binding, cert, key, now)
		if e != nil {
			t.Fatal(e)
		}
		if e = provider.activate(m.ID, binding, now); e != nil {
			t.Fatal(e)
		}
	}
	for i := 0; i < 16; i++ {
		if _, e = provider.stage(frontendTLSMaterialBinding{Owner: "fixture", Certificate: "public", Revision: 17}, cert, key, now); e != nil {
			t.Fatal("current complete set exhausted replacement staging", e)
		}
	}
	if _, e = provider.stage(frontendTLSMaterialBinding{Owner: "fixture", Certificate: "public", Revision: 17}, cert, key, now); e == nil {
		t.Fatal("unbounded candidate staging")
	}
}

func TestFrontendSNIGroupUnknownSavesAndRestartNeverReplay(t *testing.T) {
	for _, after := range []bool{false, true} {
		for at := 1; at <= 3; at++ {
			t.Run(fmt.Sprintf("%d-%t", at, after), func(t *testing.T) {
				g, p, a, certs, keys, d := frontendSNISetup(t)
				first, e := g.PreviewFrontendTLS(p, d)
				if e != nil {
					t.Fatal(e)
				}
				if j, e := g.ExecuteFrontendTLS(p, first.ID, "initial-group"); e != nil || j.Status != "succeeded" {
					t.Fatal(j, e)
				}
				before := g.frontendPoliciesLocked(a.Listen)
				state, _ := g.Snapshot(p)
				d.Version = state.Version
				for i := range d.Certificates {
					m, e := g.StageFrontendTLSMaterial(p, d.Certificates[i].Certificate, state.Version, keys[i])
					if e != nil {
						t.Fatal(e)
					}
					d.Certificates[i].MaterialID = m.ID
				}
				plan, e := g.PreviewFrontendTLS(p, d)
				if e != nil {
					t.Fatal(e)
				}
				g.writer = &failingWriter{path: g.path, at: at, after: after}
				_, e = g.ExecuteFrontendTLS(p, plan.ID, "uncertain-group")
				code(t, e, "outcome_unknown")
				if !g.state.WriteBlocked {
					t.Fatal("group not fenced")
				}
				frontendPeer(t, a.Listen, certs[0])
				current := g.httpListeners[a.Listen].frontendTLS.Load()
				if at < 3 && current.policy.Revision != before[0].Revision {
					t.Fatal("partial set published before desired save")
				}
				path := g.path
				g.Close()
				reopened, e := Open(path)
				if e != nil {
					t.Fatal(e)
				}
				defer reopened.Close()
				fresh, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "group-reopen")
				if e != nil {
					t.Fatal(e)
				}
				if c, e := net.DialTimeout("tcp", a.Listen, 100*time.Millisecond); e == nil {
					c.Close()
					t.Fatal("SNI group restarted without source")
				}
				j, e := reopened.ExecuteFrontendTLS(fresh, plan.ID, "uncertain-group")
				if at == 1 && !after {
					if e == nil || e.Error() != "plan_missing" {
						t.Fatal("fabricated absent group receipt", j, e)
					}
				} else if e != nil || j.PlanID != plan.ID {
					t.Fatal("lost original group receipt", j, e)
				}
				if c, e := net.DialTimeout("tcp", a.Listen, 100*time.Millisecond); e == nil {
					c.Close()
					t.Fatal("group receipt reactivated listener")
				}
			})
		}
	}
}
func TestFrontendSNIReviewAliasAndSchemaPreservation(t *testing.T) {
	g, p, a, _, _, d := frontendSNISetup(t)
	plan, e := g.PreviewFrontendTLS(p, d)
	if e != nil {
		t.Fatal(e)
	}
	plan.TLS.Certificates[0].Hosts[0] = "foreign.test"
	d.Certificates[0].Hosts[0] = "foreign.test"
	if j, e := g.ExecuteFrontendTLS(p, plan.ID, "detached-group"); e != nil || j.Status != "succeeded" {
		t.Fatal("caller changed sealed group", j, e)
	}
	public, e := g.ReadFrontendTLS(p)
	if e != nil || len(public.Items) != 1 || len(public.Items[0].Certificates) != 2 {
		t.Fatal(public, e)
	}
	public.Items[0].Certificates[0].Hosts[0] = "foreign.test"
	change, e := g.PreviewAccountChange(p, AccountDraft{Operation: "profile", DisplayName: "Synthetic SNI owner"}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteAccountChange(p, change.ID, "profile-with-sni"); e != nil {
		t.Fatal(e)
	}
	snapshot, e := g.Snapshot(p)
	if e != nil {
		t.Fatal(e)
	}
	spec := a
	spec.Enabled = false
	ordinary, e := g.Preview(p, spec)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, ordinary.ID, "stop-sni-rule"); e != nil {
		t.Fatal(e)
	}
	disk, e := load(g.path)
	if e != nil || disk.Schema != 5 || len(disk.TLSListeners) != 2 {
		t.Fatal("ordinary write dropped group schema", e)
	}
	raw, e := os.ReadFile(g.path)
	if e != nil {
		t.Fatal(e)
	}
	if report := inspectRecoveryState(raw); report.Format == "invalid" {
		t.Fatal("schema5 inspection", report)
	}
	bad := clone(disk)
	bad.TLSListeners[1].Hosts = append([]string{}, bad.TLSListeners[0].Hosts...)
	if validFrontendTLSPolicies(bad) {
		t.Fatal("duplicate persisted SNI")
	}
	bad = clone(disk)
	bad.TLSListeners[1].Pending = !bad.TLSListeners[1].Pending
	if validFrontendTLSPolicies(bad) {
		t.Fatal("partially pending persisted group")
	}
	bad = clone(disk)
	bad.Schema = 4
	if validFrontendTLSPolicies(bad) {
		t.Fatal("old schema allowed a certificate group")
	}
	if snapshot.Schema != 5 {
		t.Fatal("public schema not current")
	}
}

func TestFrontendSNICandidateExpiryPreservesWholeConfirmedGroup(t *testing.T) {
	for _, at := range []int{1, 2} {
		t.Run(fmt.Sprint(at), func(t *testing.T) {
			g, p, a, certs, _, d := frontendSNISetup(t)
			first, e := g.PreviewFrontendTLS(p, d)
			if e != nil {
				t.Fatal(e)
			}
			if j, e := g.ExecuteFrontendTLS(p, first.ID, "known-good-group"); e != nil || j.Status != "succeeded" {
				t.Fatal(j, e)
			}
			previous := g.frontendPoliciesLocked(a.Listen)
			now := time.Now()
			public, key := frontendNamedMaterialLifetime(t, "business.test", 40*time.Second)
			cp, e := g.PreviewPublicCertificate(p, "short-cert", string(public), true)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = g.Execute(p, cp.ID, "short-public"); e != nil {
				t.Fatal(e)
			}
			state, _ := g.Snapshot(p)
			m, e := g.StageFrontendTLSMaterial(p, "short-cert", state.Version, key)
			if e != nil {
				t.Fatal(e)
			}
			d = FrontendTLSDraft{Listen: a.Listen, Version: state.Version, Enabled: true, Certificates: []FrontendTLSCertificateDraft{{Certificate: "short-cert", MaterialID: m.ID, Hosts: []string{"business.test"}}, {Certificate: "second-cert", Hosts: []string{"second.test"}}}}
			plan, e := g.PreviewFrontendTLS(p, d)
			if e != nil {
				t.Fatal(e)
			}
			g.writer = &frontendClockWriter{g: g, delegate: g.writer, at: at, future: now.Add(time.Minute)}
			j, e := g.ExecuteFrontendTLS(p, plan.ID, "group-expiry-save")
			if e != nil || j.Status != "failed" {
				t.Fatal(j, e)
			}
			after := g.frontendPoliciesLocked(a.Listen)
			if len(after) != len(previous) {
				t.Fatal("lost sibling binding")
			}
			for i := range after {
				if after[i].MaterialID != previous[i].MaterialID || after[i].Certificate != previous[i].Certificate || after[i].Revision != previous[i].Revision {
					t.Fatal("failed candidate partly replaced confirmed group")
				}
			}
			g.mu.Lock()
			g.syncHTTPListenersLocked()
			g.mu.Unlock()
			frontendPeer(t, a.Listen, certs[0])
			roots := x509.NewCertPool()
			roots.AppendCertsFromPEM(certs[1])
			c, e := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", a.Listen, &tls.Config{RootCAs: roots, ServerName: "second.test", MinVersion: tls.VersionTLS12})
			if e != nil {
				t.Fatal("sibling certificate lost after failed replacement", e)
			}
			c.Close()
		})
	}

}
