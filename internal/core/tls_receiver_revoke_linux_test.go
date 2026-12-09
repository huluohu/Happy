//go:build linux

package core

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestManagedTLSReceiverRevokeKeepsCommittedSelection(t *testing.T) {
	g, owner, _ := accessGateway(t)
	data := filepath.Dir(g.path)
	if err := os.Chmod(data, 0700); err != nil {
		t.Fatal(err)
	}
	local, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	expires := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	_, raw, err := createManagedTransportIdentity(net.ParseIP("127.0.0.1"), expires)
	if err != nil {
		t.Fatal(err)
	}
	input := filepath.Join(data, "management-tls.json")
	if err := os.WriteFile(input, raw, 0600); err != nil {
		t.Fatal(err)
	}
	m, err := LoadReloadableManagementTLS(input, "https://"+local.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	srv := &http.Server{Handler: http.NotFoundHandler(), ReadHeaderTimeout: time.Second}
	defer srv.Close()
	go srv.Serve(tls.NewListener(local, m.TLSConfig()))
	ca, raw, err := createManagedTransportIdentity(nil, expires)
	if err != nil {
		t.Fatal(err)
	}
	var sender struct {
		Certificate string `json:"certificatePEM"`
		PrivateKey  string `json:"privateKeyPEM"`
	}
	if err := json.Unmarshal(raw, &sender); err != nil {
		t.Fatal(err)
	}
	key, err := tls.X509KeyPair([]byte(sender.Certificate), []byte(sender.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	senderLeaf, err := x509.ParseCertificate(key.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	endpoint := "https://" + freeAddress(t)
	g.ConfigureManagedTLSReceiver(data, m)
	revision := uint64(0)
	review, err := g.ManageTLSReceiver(t.Context(), owner, ManagedTLSReceiverRequest{Action: "preview", Revision: &revision,
		Endpoint: endpoint, Label: "Owned receiver", SenderCA: string(ca), SenderCertificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: senderLeaf.Raw}))})
	if err != nil {
		t.Fatal("preview", err)
	}
	enabled, err := g.ManageTLSReceiver(t.Context(), owner, ManagedTLSReceiverRequest{
		Action: "enable", Revision: &revision, Confirm: true, Review: review.Review})
	if err != nil || enabled.Status.Phase != "listening" {
		t.Fatal("enable", enabled.Status.Phase, err)
	}
	revision = enabled.Status.Revision
	enrolled, err := g.ManageTLSReceiver(t.Context(), owner, ManagedTLSReceiverRequest{Action: "export", Revision: &revision, Confirm: true})
	if err != nil {
		t.Fatal("enrollment export", err)
	}
	var invitation struct {
		CA   string `json:"receiverCAPEM"`
		Peer string `json:"peerFingerprint"`
	}
	if err := json.Unmarshal([]byte(enrolled.Enrollment), &invitation); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(invitation.CA)) {
		t.Fatal("bad enrollment CA")
	}
	transport := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{
		RootCAs: pool, MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{key},
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	probe := func(up bool) {
		t.Helper()
		resp, err := client.Get(endpoint + "/")
		if !up {
			if err == nil {
				resp.Body.Close()
				t.Fatal("withdrawn enrollment still accepted authenticated connection")
			}
			return
		}
		if err != nil {
			t.Fatal("owned mTLS listener unavailable", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 404 || handoffCertSum(resp.TLS.PeerCertificates[0].Raw) != invitation.Peer {
			t.Fatal("receiver transport identity changed", resp.StatusCode)
		}
	}
	probe(true)
	c := g.managedTLSReceiver
	// A closed selection descriptor causes definitive staging failure. The
	// independently bound live receiver and previous selection remain readable.
	if err := c.root.Close(); err != nil {
		t.Fatal(err)
	}
	request := ManagedTLSReceiverRequest{Action: "revoke", Revision: &revision, Confirm: true}
	_, err = g.ManageTLSReceiver(t.Context(), owner, request)
	if err == nil || err.Error() != "storage_failed" {
		t.Fatal("expected definite pre-publication write refusal", err)
	}
	status, err := g.ReadManagedTLSReceiver(owner)
	if err != nil || status.Phase != "listening" || status.Revision != revision {
		t.Fatalf("failed revoke changed live or committed selection: %+v %v", status, err)
	}
	probe(true)
	reopen := func() {
		t.Helper()
		g.Close()
		g, err = Open(filepath.Join(data, "state.json"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(g.Close)
		owner, err = g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "receiver-reopened-session")
		if err != nil {
			t.Fatal(err)
		}
		g.ConfigureManagedTLSReceiver(data, m)
	}
	reopen()
	probe(true)
	revoked, err := g.ManageTLSReceiver(t.Context(), owner, request)
	if err != nil || revoked.Status.Phase != "revoked" || revoked.Status.Revision != revision+1 {
		t.Fatal("revoke retry", revoked.Status, err)
	}
	probe(false)
	reopen()
	probe(false)
	status, err = g.ReadManagedTLSReceiver(owner)
	if err != nil || status.Phase != "revoked" || status.Revision != revision+1 {
		t.Fatal("durable revoke did not survive gateway restart", status, err)
	}
	if err := ConfirmLoopbackManagementTLS(t.Context(), m.origin, m.source, review.Status.PreviousLeaf); err != nil {
		t.Fatal("exact management leaf did not survive receiver retirement", err)
	}
}
