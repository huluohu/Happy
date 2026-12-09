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
	"strings"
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

	reopenedRevision := status.Revision
	if stale, err := g.ManageTLSReceiver(t.Context(), owner, ManagedTLSReceiverRequest{
		Action: "enable", Revision: &reopenedRevision, Confirm: true, Review: review.Review,
	}); err == nil || stale.Enrollment != "" {
		t.Fatal("original confirmation was reused after durable revocation")
	}
	if noInvite, err := g.ManageTLSReceiver(t.Context(), owner, ManagedTLSReceiverRequest{
		Action: "export", Revision: &reopenedRevision, Confirm: true,
	}); err == nil || noInvite.Enrollment != "" {
		t.Fatal("withdrawn receiver still exported an invitation")
	}
	probe(false)

	nextCA, nextRaw, err := createManagedTransportIdentity(nil, expires)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(nextRaw)
	if err := json.Unmarshal(nextRaw, &sender); err != nil {
		t.Fatal(err)
	}
	nextKey, err := tls.X509KeyPair([]byte(sender.Certificate), []byte(sender.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	nextSender := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: nextKey.Certificate[0]}))
	nextReview, err := g.ManageTLSReceiver(t.Context(), owner, ManagedTLSReceiverRequest{
		Action: "preview", Revision: &reopenedRevision, Endpoint: endpoint, Label: "Replacement receiver",
		SenderCA: string(nextCA), SenderCertificate: nextSender,
	})
	if err != nil || nextReview.Review == "" || nextReview.Review == review.Review ||
		nextReview.Status.SenderFingerprint != handoffCertSum(nextKey.Certificate[0]) || nextReview.Enrollment != "" {
		t.Fatal("replacement review did not bind the exact new sender", err)
	}
	probe(false)
	newApproval, err := g.ManageTLSReceiver(t.Context(), owner, ManagedTLSReceiverRequest{
		Action: "enable", Revision: &reopenedRevision, Confirm: true, Review: nextReview.Review,
	})
	if err != nil || newApproval.Status.Phase != "listening" || newApproval.Status.Revision != reopenedRevision+1 {
		t.Fatal("fresh replacement confirmation failed", err)
	}
	if newApproval.Enrollment != "" {
		t.Fatal("enabling a listener exported an invitation without an explicit read")
	}
	newRevision := newApproval.Status.Revision
	nextInvite, err := g.ManageTLSReceiver(t.Context(), owner, ManagedTLSReceiverRequest{
		Action: "export", Revision: &newRevision, Confirm: true,
	})
	if err != nil || nextInvite.Enrollment == "" || strings.Contains(nextInvite.Enrollment, "PRIVATE KEY") {
		t.Fatal("new invitation absent or contained a private-key block", err)
	}
	oldPeer := invitation.Peer
	if err := json.Unmarshal([]byte(nextInvite.Enrollment), &invitation); err != nil {
		t.Fatal("unreadable replacement public invitation")
	}
	if oldPeer == invitation.Peer {
		t.Fatal("new pairing retained former receiver transport identity")
	}
	newPool := x509.NewCertPool()
	if !newPool.AppendCertsFromPEM([]byte(invitation.CA)) {
		t.Fatal("replacement public trust anchor cannot be read")
	}
	newProbeClient := func(credential tls.Certificate) *http.Client {
		t.Helper()
		tr := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{
			RootCAs: newPool, MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{credential},
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &credential, nil },
		}}
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: tr, Timeout: 2 * time.Second}
	}
	former := newProbeClient(key)
	replacement := newProbeClient(nextKey)
	client = former
	probe(false)
	client = replacement
	probe(true)
	if _, err := g.ManageTLSReceiver(t.Context(), owner, request); err == nil || err.Error() != "config_conflict" {
		t.Fatal("old revision could revoke the newly paired receiver", err)
	}
	reopen()
	client = former
	probe(false)
	client = replacement
	probe(true)
	if err := ConfirmLoopbackManagementTLS(t.Context(), m.origin, m.source, nextReview.Status.PreviousLeaf); err != nil {
		t.Fatal("re-pair touched the management leaf", err)
	}
}
