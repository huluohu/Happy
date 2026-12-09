package core

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFrontendFileAutoReplacesOnlyPinnedNewerPair(t *testing.T) {
	g, p, s, _, originalKey := frontendConfiguredGateway(t)
	frontendApprove(t, g, p, s, originalKey)
	dir := filepath.Dir(g.path)
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	if !g.ConfigureFrontendManualCustody() {
		t.Fatal("private mode refused")
	}
	source := filepath.Join(dir, "certificate-sources", "proxy")
	if e := os.MkdirAll(source, 0700); e != nil {
		t.Fatal(e)
	}
	now := g.now()
	capem, _, ca, cak := frontendFileTestMaterial(t, now, 1, 12*time.Hour, "", nil, nil)
	a, ak, al, _ := frontendFileTestMaterial(t, now, 2, time.Hour, "business.test", ca, cak)
	b, bk, bl, _ := frontendFileTestMaterial(t, now, 3, 2*time.Hour, "business.test", ca, cak)
	c, ck, _, _ := frontendFileTestMaterial(t, now, 4, 3*time.Hour, "business.test", ca, cak)
	rogue, _, rca, rk := frontendFileTestMaterial(t, now, 5, 12*time.Hour, "", nil, nil)
	r, rkey, _, _ := frontendFileTestMaterial(t, now, 6, 4*time.Hour, "business.test", rca, rk)
	write := func(name string, v []byte) {
		t.Helper()
		if e := os.WriteFile(filepath.Join(source, name), v, 0600); e != nil {
			t.Fatal(e)
		}
	}
	command := func(action, token string, auto bool) (FrontendFileSourceReply, error) {
		t.Helper()
		v, e := g.ReadFrontendTLS(p)
		if e != nil {
			t.Fatal(e)
		}
		return g.ManageFrontendFileSource(p, FrontendFileSourceCommand{Listen: s.Listen, Source: "proxy", Version: v.Version, Action: action, Review: token, Confirm: action != "preview", Automatic: auto})
	}
	expect := func(leaf *x509.Certificate) {
		t.Helper()
		g.mu.Lock()
		defer g.mu.Unlock()
		row, ok := g.frontendPolicyLocked(s.Listen)
		if !ok || row.LeafSHA256 != certificateHash(leaf.Raw) {
			t.Fatalf("expected accepted leaf %d, got %s", leaf.SerialNumber, row.LeafSHA256)
		}
	}
	write("fullchain.pem", append(a, capem...))
	write("privkey.pem", ak)
	preview, e := command("preview", "", true)
	if e != nil || preview.Review == nil || preview.Review.TrustAnchor != certificateHash(ca.Raw) {
		t.Fatal("missing proposed pinned CA", e)
	}
	if _, e = command("install", preview.Review.Token, true); e != nil {
		t.Fatal(e)
	}
	expect(al)
	write("fullchain.pem", append(b, capem...))
	g.checkFrontendFileSources()
	expect(al)
	path := g.path
	g.Close()
	g, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(g.Close)
	if !g.ConfigureFrontendManualCustody() {
		t.Fatal("recreated custody refused")
	}
	p, e = g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "auto-recreated")
	if e != nil {
		t.Fatal(e)
	}
	g.checkFrontendFileSources()
	expect(al)
	write("privkey.pem", bk)
	g.checkFrontendFileSources()
	expect(bl)
	write("fullchain.pem", append(r, rogue...))
	write("privkey.pem", rkey)
	g.checkFrontendFileSources()
	expect(bl)
	write("fullchain.pem", append(a, capem...))
	write("privkey.pem", ak)
	g.checkFrontendFileSources()
	expect(bl)
	readPaused := func(want bool) {
		t.Helper()
		state, err := g.ReadFrontendTLS(p)
		if err != nil || len(state.Items) != 1 || state.Items[0].FileAutomaticPaused != want {
			t.Fatalf("automatic source pause=%v, snapshot=%+v err=%v", want, state.Items, err)
		}
	}
	readPaused(false)
	if e = os.Rename(source, source+"-old"); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(source, 0700); e != nil {
		t.Fatal(e)
	}
	write("fullchain.pem", append(c, capem...))
	write("privkey.pem", ck)
	readPaused(true)
	g.checkFrontendFileSources()
	expect(bl)
	if e = os.RemoveAll(source); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(source+"-old", source); e != nil {
		t.Fatal(e)
	}
	readPaused(false)
	if _, e = command("disable-auto", "", false); e != nil {
		t.Fatal(e)
	}
	write("fullchain.pem", append(c, capem...))
	write("privkey.pem", ck)
	g.checkFrontendFileSources()
	expect(bl)
}

func frontendFileTestMaterial(t *testing.T, now time.Time, serial int64, ttl time.Duration, host string, parent *x509.Certificate, sign *ecdsa.PrivateKey) ([]byte, []byte, *x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(ttl), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature}
	if parent == nil {
		tmpl.IsCA = true
		tmpl.KeyUsage |= x509.KeyUsageCertSign
		parent = tmpl
		sign = k
	} else {
		tmpl.DNSNames = []string{host}
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, parent, k.Public(), sign)
	if e != nil {
		t.Fatal(e)
	}
	crt, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	enc, e := x509.MarshalPKCS8PrivateKey(k)
	if e != nil {
		t.Fatal(e)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: enc}), crt, k
}

func TestFrontendFileAutoSamePortSNIIndependentAfterRestart(t *testing.T) {
	g, owner, site, _, _, draft := frontendSNISetupWithSecond(t, true)
	plan, err := g.PreviewFrontendTLS(owner, draft)
	if err != nil {
		t.Fatal(err)
	}
	if job, err := g.ExecuteFrontendTLS(owner, plan.ID, "owned-sni-directory-baseline"); err != nil || job.Status != "succeeded" {
		t.Fatal(job, err)
	}
	path := g.path
	dir := filepath.Dir(path)
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if !g.ConfigureFrontendManualCustody() {
		t.Fatal("private certificate custody was refused")
	}

	now := g.now()
	caPEM, _, ca, caKey := frontendFileTestMaterial(t, now, 100, 12*time.Hour, "", nil, nil)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	hosts := []string{"business.test", "second.test"}
	sources := []string{"first", "second"}
	oldLeaves := make([]*x509.Certificate, 2)
	nextLeaves := make([]*x509.Certificate, 2)
	nextCerts, nextKeys := make([][]byte, 2), make([][]byte, 2)
	put := func(i int, name string, data []byte) {
		t.Helper()
		folder := filepath.Join(dir, "certificate-sources", sources[i])
		if err := os.MkdirAll(folder, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(folder, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for i, host := range hosts {
		oldCert, oldKey, oldLeaf, _ := frontendFileTestMaterial(t, now, int64(101+i), time.Hour, host, ca, caKey)
		nextCert, nextKey, nextLeaf, _ := frontendFileTestMaterial(t, now, int64(103+i), 2*time.Hour, host, ca, caKey)
		oldLeaves[i], nextLeaves[i] = oldLeaf, nextLeaf
		nextCerts[i], nextKeys[i] = append(nextCert, caPEM...), nextKey
		put(i, "fullchain.pem", append(oldCert, caPEM...))
		put(i, "privkey.pem", oldKey)
		snap, err := g.ReadFrontendTLS(owner)
		if err != nil {
			t.Fatal(err)
		}
		cmd := FrontendFileSourceCommand{Listen: site.Listen, Host: host, Source: sources[i], Version: snap.Version, Action: "preview", Automatic: true}
		review, err := g.ManageFrontendFileSource(owner, cmd)
		if err != nil || review.Review == nil || review.Review.TrustAnchor != certificateHash(ca.Raw) {
			t.Fatal(host, "source review failed", err)
		}
		cmd.Action, cmd.Review, cmd.Confirm = "install", review.Review.Token, true
		if _, err = g.ManageFrontendFileSource(owner, cmd); err != nil {
			t.Fatal(host, err)
		}
	}
	expect := func(stage string, want ...*x509.Certificate) {
		t.Helper()
		for i, host := range hosts {
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", site.Listen,
				&tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12})
			if err != nil {
				t.Fatalf("%s: %s TLS handshake: %v", stage, host, err)
			}
			got := certificateHash(conn.ConnectionState().PeerCertificates[0].Raw)
			conn.Close()
			if got != certificateHash(want[i].Raw) {
				t.Errorf("%s: %s wrong leaf, want serial %s", stage, host, want[i].SerialNumber)
			}
		}
	}
	expect("initial approved pairs", oldLeaves...)
	// First source has a complete new pair; second still has the old key.
	put(0, "fullchain.pem", nextCerts[0])
	put(0, "privkey.pem", nextKeys[0])
	put(1, "fullchain.pem", nextCerts[1])
	g.checkFrontendFileSources()
	expect("first rotated, second unreadable", nextLeaves[0], oldLeaves[1])

	g.Close()
	g, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	if !g.ConfigureFrontendManualCustody() {
		t.Fatal("recreated certificate custody was refused")
	}
	expect("restored before source poll", nextLeaves[0], oldLeaves[1])
	g.checkFrontendFileSources()
	expect("restored and second still unreadable", nextLeaves[0], oldLeaves[1])

	put(1, "privkey.pem", nextKeys[1])
	g.checkFrontendFileSources()
	expect("second recovered without changing first", nextLeaves...)
}
