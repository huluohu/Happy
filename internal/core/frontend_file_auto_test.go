package core

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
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
	create := func(serial int64, ttl time.Duration, host string, parent *x509.Certificate, sign *ecdsa.PrivateKey) ([]byte, []byte, *x509.Certificate, *ecdsa.PrivateKey) {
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
	capem, _, ca, cak := create(1, 12*time.Hour, "", nil, nil)
	a, ak, al, _ := create(2, time.Hour, "business.test", ca, cak)
	b, bk, bl, _ := create(3, 2*time.Hour, "business.test", ca, cak)
	c, ck, _, _ := create(4, 3*time.Hour, "business.test", ca, cak)
	rogue, _, rca, rk := create(5, 12*time.Hour, "", nil, nil)
	r, rkey, _, _ := create(6, 4*time.Hour, "business.test", rca, rk)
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
