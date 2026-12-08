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

func TestFrontendManualCustodyExactRestartAndRevocation(t *testing.T) {
	g, p, spec, cert, key := frontendConfiguredGateway(t)
	frontendApprove(t, g, p, spec, key)
	if e := os.Chmod(filepath.Dir(g.path), 0700); e != nil {
		t.Fatal(e)
	}
	if !g.ConfigureFrontendManualCustody() {
		t.Fatal("eligible local private state not admitted")
	}
	read := func(g *Gateway, p Principal) FrontendTLSState {
		t.Helper()
		s, err := g.ReadFrontendTLS(p)
		if err != nil || len(s.Items) != 1 {
			t.Fatal(s, err)
		}
		return s
	}
	request := func(g *Gateway, p Principal, cmd FrontendManualCustodyCommand, key []byte) FrontendManualCustodyReply {
		t.Helper()
		r, err := g.ManageFrontendManualCustody(p, cmd, key)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	tlsAvailable := func(expect bool) {
		t.Helper()
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(cert)
		dial := tls.Dialer{Config: &tls.Config{RootCAs: roots, ServerName: "business.test", MinVersion: tls.VersionTLS12}}
		ctx, cancel := contextWithFrontendDeadline()
		defer cancel()
		c, err := dial.DialContext(ctx, "tcp", spec.Listen)
		if c != nil {
			c.Close()
		}
		if (err == nil) != expect {
			t.Fatalf("TLS availability=%v, expected %v", err, expect)
		}
	}
	requestVersion := read(g, p).Version
	preview := request(g, p, FrontendManualCustodyCommand{Action: "preview", Listen: spec.Listen, Version: requestVersion}, nil)
	install := FrontendManualCustodyCommand{Action: "install", Listen: spec.Listen, Version: requestVersion, Review: preview.Review.Token, Confirm: true}
	_, wrong := frontendSyntheticMaterial(t)
	if _, e := g.ManageFrontendManualCustody(p, install, wrong); e == nil {
		t.Fatal("wrong key accepted")
	}
	p2, e := g.AuthenticateIdentity("second-owner", "synthetic persistent identity fixture", "second-custody-session")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ManageFrontendManualCustody(p2, install, key); e == nil {
		t.Fatal("review accepted across actors")
	}
	request(g, p, install, key)
	if !read(g, p).Items[0].ManualRetained {
		t.Fatal("owner approval was not durable")
	}
	path := g.path
	slot := filepath.Join(filepath.Dir(path), frontendManualDirectory, frontendManualSlot(spec.Listen))
	raw, e := os.ReadFile(slot)
	if e != nil || len(raw) == 0 {
		t.Fatal("no encrypted record", e)
	}
	if string(raw) == string(key) {
		t.Fatal("raw PEM written")
	}
	g.Close()
	reopen := func() (*Gateway, Principal) {
		t.Helper()
		g, e := Open(path)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(g.Close)
		if !g.ConfigureFrontendManualCustody() {
			t.Fatal("reopen did not admit private storage")
		}
		p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "owner-reopened")
		if e != nil {
			t.Fatal(e)
		}
		return g, p
	}
	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)-1] ^= 1
	if e = os.WriteFile(slot, tampered, 0600); e != nil {
		t.Fatal(e)
	}
	g, p = reopen()
	tlsAvailable(false)
	g.Close()
	if e = os.WriteFile(slot, raw, 0600); e != nil {
		t.Fatal(e)
	}
	g, p = reopen()
	tlsAvailable(true)
	requestVersion = read(g, p).Version
	preview = request(g, p, FrontendManualCustodyCommand{Action: "preview-remove", Listen: spec.Listen, Version: requestVersion}, nil)
	request(g, p, FrontendManualCustodyCommand{Action: "remove", Listen: spec.Listen, Version: requestVersion, Review: preview.Review.Token, Confirm: true}, nil)
	if read(g, p).Items[0].ManualRetained {
		t.Fatal("custody still authorized")
	}
	g.Close()
	if e = os.WriteFile(slot, raw, 0600); e != nil {
		t.Fatal(e)
	}
	g, p = reopen()
	tlsAvailable(false)
}

func contextWithFrontendDeadline() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 2*time.Second)
}
