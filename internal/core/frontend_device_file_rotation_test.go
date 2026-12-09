//go:build linux

package core

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

func TestFrontendDeviceRevocationSurvivesServerFileRotationAndColdStart(t *testing.T) {
	g, p, s, _, key := frontendConfiguredGateway(t)
	frontendApprove(t, g, p, s, key)
	path := g.path
	dir := filepath.Dir(path)
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if !g.ConfigureFrontendManualCustody() {
		t.Fatal("private custody unavailable")
	}
	const host = "business.test"
	source := filepath.Join(dir, "certificate-sources", "proxy")
	if err := os.MkdirAll(source, 0700); err != nil {
		t.Fatal(err)
	}
	now := g.now()
	caPEM, _, ca, caKey := frontendFileTestMaterial(t, now, 300, 12*time.Hour, "", nil, nil)
	a, ak, old, _ := frontendFileTestMaterial(t, now, 301, time.Hour, host, ca, caKey)
	b, bk, replacement, _ := frontendFileTestMaterial(t, now, 302, 2*time.Hour, host, ca, caKey)
	put := func(chain, key []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(source, "fullchain.pem"), append(chain, caPEM...), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(source, "privkey.pem"), key, 0600); err != nil {
			t.Fatal(err)
		}
	}
	put(a, ak)
	snapshot, err := g.ReadFrontendTLS(p)
	if err != nil {
		t.Fatal(err)
	}
	cmd := FrontendFileSourceCommand{Listen: s.Listen, Source: "proxy", Version: snapshot.Version, Action: "preview", Automatic: true}
	review, err := g.ManageFrontendFileSource(p, cmd)
	if err != nil || review.Review == nil || review.Review.TrustAnchor != certificateHash(ca.Raw) {
		t.Fatal("file source did not resolve exact owned trust anchor", err)
	}
	cmd.Action, cmd.Review, cmd.Confirm = "install", review.Review.Token, true
	if _, err = g.ManageFrontendFileSource(p, cmd); err != nil {
		t.Fatal(err)
	}
	var revision uint64
	change := func(cmd FrontendDeviceCommand) FrontendDeviceReply {
		t.Helper()
		cmd.Revision, cmd.Confirm = &revision, true
		out, err := g.SetFrontendDeviceGate(p, cmd)
		if err != nil {
			t.Fatal(cmd.Action, err)
		}
		revision = out.State.Revision
		return out
	}
	const password = "Owned rotation fixture export password"
	issue := func(label string) (string, tls.Certificate) {
		t.Helper()
		out := change(FrontendDeviceCommand{Action: "issue", Label: label, Password: password})
		pfx, err := base64.StdEncoding.DecodeString(out.PFX)
		if err != nil {
			t.Fatal(err)
		}
		private, leaf, _, err := pkcs12.DecodeChain(pfx, password)
		clear(pfx)
		if err != nil {
			t.Fatal(err)
		}
		return certificateHash(leaf.Raw), tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: private}
	}
	revokedID, retiring := issue("Retiring fixture device")
	siblingID, sibling := issue("Remaining fixture device")
	change(FrontendDeviceCommand{Action: "save-site", Host: host, Listen: s.Listen, DeviceIDs: []string{revokedID, siblingID}})

	_, port, err := net.SplitHostPort(s.Listen)
	if err != nil {
		t.Fatal(err)
	}
	root := x509.NewCertPool()
	root.AddCert(ca)
	probe := func(label string, want *x509.Certificate, allowed bool, certificates ...tls.Certificate) {
		t.Helper()
		transport := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{
			ServerName: host, RootCAs: root,
			MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				if len(certificates) == 0 {
					return &tls.Certificate{}, nil
				}
				// Keep presenting the exact old credential even when the server
				// no longer advertises its issuer; client-side filtering cannot
				// explain the denial.
				return &certificates[0], nil
			},
		}}
		defer transport.CloseIdleConnections()
		// The exact fixture origin is routed to loopback without DNS.
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp4", s.Listen)
		}
		client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
		response, err := client.Get("https://" + net.JoinHostPort(host, port) + "/")
		if !allowed {
			if err == nil {
				response.Body.Close()
				if response.StatusCode != http.StatusForbidden {
					t.Fatalf("%s: blocked device received %d", label, response.StatusCode)
				}
			}
			return
		}
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(io.LimitReader(response.Body, 128))
		if err != nil || response.StatusCode != http.StatusOK || string(body) != "owned-upstream" ||
			response.TLS == nil || response.TLS.DidResume || len(response.TLS.PeerCertificates) < 1 ||
			certificateHash(response.TLS.PeerCertificates[0].Raw) != certificateHash(want.Raw) {
			t.Fatalf("%s: wrong upstream or leaf, status=%d body=%q err=%v", label, response.StatusCode, body, err)
		}
	}
	probe("before revocation", old, true, retiring)
	probe("sibling before revocation", old, true, sibling)
	change(FrontendDeviceCommand{Action: "revoke", ID: revokedID})
	probe("revoked before rotation", old, false, retiring)
	probe("sibling unaffected", old, true, sibling)
	put(b, bk)
	g.checkFrontendFileSources()
	probe("revoked after new server leaf", replacement, false, retiring)
	probe("sibling reached newly rotated listener", replacement, true, sibling)
	g.Close()
	g, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	if !g.ConfigureFrontendManualCustody() {
		t.Fatal("cold startup could not reopen certificate custody")
	}
	probe("revoked after cold start", replacement, false, retiring)
	probe("no device after cold start", replacement, false)
	probe("sibling after cold start", replacement, true, sibling)
}
