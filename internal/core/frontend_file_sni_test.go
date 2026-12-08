package core

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFrontendFileSNIRestartRetainsIndependentSources(t *testing.T) {
	g, p, s, certs, keys, d := frontendSNISetupWithSecond(t, true)
	pl, e := g.PreviewFrontendTLS(p, d)
	if e != nil {
		t.Fatal(e)
	}
	j, e := g.ExecuteFrontendTLS(p, pl.ID, "sni-apply-for-file-test")
	if e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	dir := filepath.Dir(g.path)
	if e = os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	if !g.ConfigureFrontendManualCustody() {
		t.Fatal("private custody refused")
	}
	names := []string{"business.test", "second.test"}
	cmd := func(host, source, action, token string) (FrontendFileSourceReply, error) {
		t.Helper()
		snap, e := g.ReadFrontendTLS(p)
		if e != nil {
			t.Fatal(e)
		}
		return g.ManageFrontendFileSource(p, FrontendFileSourceCommand{Listen: s.Listen, Host: host, Source: source, Action: action, Review: token, Confirm: action == "install", Version: snap.Version})
	}
	for i, h := range names {
		folder := []string{"alpha", "beta"}[i]
		src := filepath.Join(dir, "certificate-sources", folder)
		if e = os.MkdirAll(src, 0700); e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(src, "fullchain.pem"), certs[i], 0600); e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(src, "privkey.pem"), keys[i], 0600); e != nil {
			t.Fatal(e)
		}
		review, e := cmd(h, folder, "preview", "")
		if e != nil || review.Review == nil {
			t.Fatal(h, "did not offer exact source", e)
		}
		if _, e = cmd(names[1-i], folder, "install", review.Review.Token); e == nil {
			t.Fatal("review used on another SNI slot")
		}
		if _, e = cmd(h, folder, "install", review.Review.Token); e != nil {
			t.Fatal(h, e)
		}
	}
	ping := func() {
		t.Helper()
		for i, host := range names {
			ca := x509.NewCertPool()
			ca.AppendCertsFromPEM(certs[i])
			c, e := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", s.Listen, &tls.Config{RootCAs: ca, ServerName: host, MinVersion: tls.VersionTLS12})
			if e != nil {
				t.Fatal(host, e)
			}
			checked, _ := parsePublicCertificates(certs[i])
			if certificateHash(c.ConnectionState().PeerCertificates[0].Raw) != certificateHash(checked[0].Raw) {
				t.Fatal("wrong independent identity", host)
			}
			c.Close()
		}
	}
	ping()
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
	ping()
}
