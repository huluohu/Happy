package core

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFrontendFileSourceMixedPairRestartAndExactRefresh(t *testing.T) {
	g, p, s, cert, key := frontendConfiguredGateway(t)
	frontendApprove(t, g, p, s, key)
	path := g.path
	if e := os.Chmod(filepath.Dir(path), 0700); e != nil {
		t.Fatal(e)
	}
	if !g.ConfigureFrontendManualCustody() {
		t.Fatal("private mode refused")
	}
	b, k := frontendSyntheticMaterial(t)
	source := filepath.Join(filepath.Dir(path), "certificate-sources", "proxy")
	if e := os.MkdirAll(source, 0700); e != nil {
		t.Fatal(e)
	}
	write := func(name string, material []byte) {
		t.Helper()
		if e := os.WriteFile(filepath.Join(source, name), material, 0600); e != nil {
			t.Fatal(e)
		}
	}
	cmd := func(g *Gateway, p Principal, a, token string) (FrontendFileSourceReply, error) {
		t.Helper()
		snap, e := g.ReadFrontendTLS(p)
		if e != nil {
			t.Fatal(e)
		}
		return g.ManageFrontendFileSource(p, FrontendFileSourceCommand{Listen: s.Listen, Source: "proxy", Version: snap.Version, Action: a, Review: token, Confirm: a == "install"})
	}
	preview := func(g *Gateway, p Principal) string {
		t.Helper()
		r, e := cmd(g, p, "preview", "")
		if e != nil || r.Review == nil {
			t.Fatal("cannot review pair", e)
		}
		return r.Review.Token
	}
	probe := func(c []byte) {
		t.Helper()
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(c)
		d := tls.Dialer{Config: &tls.Config{RootCAs: roots, ServerName: "business.test", MinVersion: tls.VersionTLS12}}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		conn, e := d.DialContext(ctx, "tcp", s.Listen)
		if e != nil {
			t.Fatal("expected fresh trusted handshake", e)
		}
		conn.Close()
	}
	reopen := func() (*Gateway, Principal) {
		t.Helper()
		g, e := Open(path)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(g.Close)
		if !g.ConfigureFrontendManualCustody() {
			t.Fatal("recreate policy refused")
		}
		p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "recreated-file-source")
		if e != nil {
			t.Fatal(e)
		}
		return g, p
	}
	write("fullchain.pem", cert)
	write("privkey.pem", key)
	first := preview(g, p)
	if _, e := cmd(g, p, "install", first); e != nil {
		t.Fatal(e)
	}
	probe(cert)
	write("fullchain.pem", b)
	if _, e := cmd(g, p, "preview", ""); e == nil {
		t.Fatal("mixed source approved")
	}
	g.Close()
	g, p = reopen()
	probe(cert)
	write("privkey.pem", k)
	second := preview(g, p)
	write("fullchain.pem", cert)
	if _, e := cmd(g, p, "install", second); e == nil {
		t.Fatal("changed pair activated with stale review")
	}
	probe(cert)
	write("fullchain.pem", b)
	if e := os.Rename(filepath.Join(source, "privkey.pem"), filepath.Join(source, "key-original")); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("key-original", filepath.Join(source, "privkey.pem")); e != nil {
		t.Fatal(e)
	}
	if _, e := cmd(g, p, "preview", ""); e == nil {
		t.Fatal("symlink accepted")
	}
	if e := os.Remove(filepath.Join(source, "privkey.pem")); e != nil {
		t.Fatal(e)
	}
	if e := os.Rename(filepath.Join(source, "key-original"), filepath.Join(source, "privkey.pem")); e != nil {
		t.Fatal(e)
	}
	token := preview(g, p)
	g.writer = &failingWriter{path: path, at: 1}
	if _, e := cmd(g, p, "install", token); e == nil || e.Error() != "outcome_unknown" {
		t.Fatal("durable state fault", e)
	}
	g.Close()
	g, p = reopen()
	probe(cert)
	if _, e := cmd(g, p, "install", preview(g, p)); e != nil {
		t.Fatal(e)
	}
	probe(b)
	write("fullchain.pem", cert)
	write("privkey.pem", key)
	g.Close()
	g, _ = reopen()
	probe(b)
}
