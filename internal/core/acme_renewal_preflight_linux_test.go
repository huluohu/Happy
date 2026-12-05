//go:build linux

package core

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNativeACMEPreflightBindsSealedPredecessorWithoutMutating(t *testing.T) {
	f := nativeIssueFixture(t)
	ctx := t.Context()
	ledger, e := OpenACMEIssueLedger(ctx, f.s)
	if e != nil {
		t.Fatal(e)
	}
	if e = ledger.ClaimFresh(ctx, f.o); e != nil {
		t.Fatal(e)
	}
	issueLedgerAdvance(t, ledger, f.o)
	r := issueJournalRecord(f.o, "issued")
	r.OrderURL, r.Fingerprint = "https://issuer.test:18443/order/1", f.result.Fingerprint
	if e = ledger.Journal().Save(ctx, r); e != nil {
		t.Fatal(e)
	}
	wantDigest := acmeManagementHash(f.o)
	if _, e = ledger.readRenewalPredecessor(ctx, wantDigest, "owned.test", f.result.Chain[0], time.Now()); e == nil {
		t.Fatal("record without sealed result offered due authority")
	}
	if e = ledger.CommitResult(ctx, f.result); e != nil {
		t.Fatal(e)
	}

	leaf, e := x509.ParseCertificate(f.result.Chain[0])
	if e != nil {
		t.Fatal(e)
	}
	at := time.Unix(leaf.NotAfter.Unix()-(leaf.NotAfter.Unix()-leaf.NotBefore.Unix())/3, 0).UTC()
	for _, tc := range []struct {
		now   time.Time
		state string
	}{
		{at.Add(-time.Nanosecond), "upcoming"},
		{at, "due"},
		{leaf.NotAfter.Add(-time.Nanosecond), "due"},
		{leaf.NotAfter, ""},
		{leaf.NotBefore.Add(-time.Second), ""},
	} {
		got, e := ledger.readRenewalPredecessor(ctx, wantDigest, "owned.test", leaf.Raw, tc.now)
		if tc.state == "" {
			if e == nil {
				t.Fatal("invalid lifetime admitted", tc.now)
			}
			continue
		}
		if e != nil || got.state.State != tc.state || got.state.DueAt != at || got.account != "https://issuer.test:18443/account/1" {
			t.Fatal(tc, got.state, e)
		}
	}

	dir := filepath.Dir(f.path)
	policyPath, pemPath := filepath.Join(dir, "preflight.json"), filepath.Join(dir, "leaf.pem")
	put := func(path string, data []byte) {
		t.Helper()
		if e := os.WriteFile(path, data, 0600); e != nil {
			t.Fatal(e)
		}
	}
	writePolicy := func(p nativeACMEPredecessorPolicy) {
		t.Helper()
		body, e := json.MarshalIndent(p, "", "  ")
		if e != nil {
			t.Fatal(e)
		}
		put(policyPath, append(body, '\n'))
	}
	policy := nativeACMEPredecessorPolicy{Version: 1, Vault: f.path, Master: f.master, Binding: f.b,
		Installation: f.o.Owner.Installation, OriginSHA256: wantDigest, ManagementOrigin: "https://owned.test:19443",
		Certificate: pemPath, ExpiresAt: time.Now().Add(time.Hour)}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	put(pemPath, leafPEM)
	writePolicy(policy)
	if _, e = InspectNativeACMERenewalPredecessor(ctx, policyPath); e == nil {
		t.Fatal("same active vault may not be inspected without the lease lock")
	}

	// Only the disposable fixture serves the synthetic enrolled leaf. The
	// preflight implementation never obtains a signing lease.
	payload, e := f.v.decrypt()
	if e != nil {
		t.Fatal(e)
	}
	var fixtureKey *ecdsa.PrivateKey
	for _, item := range payload.Items {
		if item.Ref.ID == f.o.LeafRef {
			key, err := x509.ParsePKCS8PrivateKey(item.PKCS8)
			if err != nil {
				t.Fatal(err)
			}
			fixtureKey = key.(*ecdsa.PrivateKey)
		}
	}
	clearACMEPayload(&payload)
	if fixtureKey == nil {
		t.Fatal("no synthetic TLS key")
	}
	f.v.Close()
	tracked := []string{f.master, filepath.Join(f.path, "vault.json"), filepath.Join(f.path, "vault.journal"),
		filepath.Join(f.path, "recovery.json"), filepath.Join(f.path, "recovery.journal"), filepath.Join(f.path, "vault.lock")}
	before := map[string][]byte{}
	for _, path := range tracked {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		before[path] = b
	}
	expected := ACMEPredecessorStatus{State: "upcoming", Fingerprint: f.result.Fingerprint, DueAt: at, ExpiresAt: leaf.NotAfter.UTC()}
	for i := 0; i < 2; i++ {
		got, e := InspectNativeACMERenewalPredecessor(ctx, policyPath)
		if e != nil || !reflect.DeepEqual(got, expected) {
			t.Fatal("sealed result did not survive reopen", got, e)
		}
	}
	if binary := os.Getenv("HAPPY_ACME_PREFLIGHT_BINARY"); binary != "" {
		b, e := exec.CommandContext(ctx, binary, "acme-renewal-preflight", "--policy", policyPath).CombinedOutput()
		var got ACMEPredecessorStatus
		if e != nil || json.Unmarshal(b, &got) != nil || !reflect.DeepEqual(expected, got) {
			t.Fatalf("invalid app status %s (%v)", b, e)
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(b, &fields) != nil || len(fields) != 4 || bytes.Contains(b, []byte(f.master)) || bytes.Contains(b, []byte("https://issuer")) {
			t.Fatal("private ACME material in projection")
		}
	}
	// Bind one actual loopback listener with the sealed leaf and then another
	// valid leaf for the same name. A trusted issuer alone is not equality.
	root, e := x509.ParseCertificate(f.o.IssuerCertificates[0])
	if e != nil {
		t.Fatal(e)
	}
	changed := &x509.Certificate{SerialNumber: big.NewInt(555), DNSNames: leaf.DNSNames, NotBefore: leaf.NotBefore,
		NotAfter: leaf.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	changedDER, e := x509.CreateCertificate(rand.Reader, changed, root, &fixtureKey.PublicKey, f.caKey)
	if e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		der     []byte
		drift   bool
		refusal string
	}{{leaf.Raw, false, ""}, {changedDER, false, "acme_renewal_preflight_live_unconfirmed"},
		{leaf.Raw, true, "acme_renewal_preflight_unavailable"}} {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		_, port, _ := net.SplitHostPort(listener.Addr().String())
		var calls atomic.Int32
		localPolicy := policy
		localPolicy.ManagementOrigin = "https://owned.test:" + port
		writePolicy(localPolicy)
		other := localPolicy
		other.ExpiresAt = other.ExpiresAt.Add(-time.Minute)
		driftBody, e := json.Marshal(other)
		if e != nil {
			t.Fatal(e)
		}
		serverDone := make(chan struct{})
		go func() {
			defer close(serverDone)
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				calls.Add(1)
				if tc.drift {
					if e := os.WriteFile(policyPath, driftBody, 0600); e != nil {
						t.Error(e)
					}
				}
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				peer := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{tc.der, root.Raw}, PrivateKey: fixtureKey}}})
				_ = peer.Handshake()
				_ = peer.Close()
			}
		}()
		if _, err := InspectNativeACMERenewalPredecessor(ctx, policyPath); err != nil || calls.Load() != 0 {
			listener.Close()
			<-serverDone
			t.Fatal("offline preflight touched live listener", err, calls.Load())
		}
		got, err := InspectNativeACMERenewalPredecessorLive(ctx, policyPath)
		if tc.refusal == "" && (err != nil || !got.LiveLeafConfirmed || got.Fingerprint != expected.Fingerprint) ||
			tc.refusal != "" && (err == nil || err.Error() != tc.refusal || got.LiveLeafConfirmed) || calls.Load() != 1 {
			listener.Close()
			<-serverDone
			t.Fatal("exact live predecessor result", got, err, calls.Load())
		}
		if binary := os.Getenv("HAPPY_ACME_PREFLIGHT_BINARY"); binary != "" {
			writePolicy(localPolicy)
			b, cliErr := exec.CommandContext(ctx, binary, "acme-renewal-preflight", "--check-live", "--policy", policyPath).CombinedOutput()
			var status ACMEPredecessorStatus
			if tc.refusal == "" && (cliErr != nil || json.Unmarshal(b, &status) != nil || !status.LiveLeafConfirmed || status.Fingerprint != expected.Fingerprint) ||
				tc.refusal != "" && (cliErr == nil || !strings.Contains(string(b), tc.refusal)) || calls.Load() != 2 {
				listener.Close()
				<-serverDone
				t.Fatalf("exact build live preflight: %s %v calls %d", b, cliErr, calls.Load())
			}
		}
		listener.Close()
		<-serverDone
	}
	for _, tc := range []struct {
		name string
		edit func(*nativeACMEPredecessorPolicy)
	}{
		{"different origin binding", func(p *nativeACMEPredecessorPolicy) { p.OriginSHA256 = strings.Repeat("0", 64) }},
		{"different hostname", func(p *nativeACMEPredecessorPolicy) { p.ManagementOrigin = "https://other.test:19443" }},
		{"different installation", func(p *nativeACMEPredecessorPolicy) { p.Installation = "other" }},
		{"different vault owner epoch", func(p *nativeACMEPredecessorPolicy) { p.Binding.Epoch++ }},
		{"expired policy", func(p *nativeACMEPredecessorPolicy) { p.ExpiresAt = time.Now().Add(-time.Second) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			change := policy
			tc.edit(&change)
			writePolicy(change)
			if _, e := InspectNativeACMERenewalPredecessor(ctx, policyPath); e == nil || e.Error() != "acme_renewal_preflight_unavailable" {
				t.Fatal("wrong selection admitted", e)
			}
		})
	}
	writePolicy(policy)
	put(pemPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.result.Chain[1]}))
	if _, e = InspectNativeACMERenewalPredecessor(ctx, policyPath); e == nil {
		t.Fatal("different certificate admitted")
	}
	put(pemPath, leafPEM)
	for _, path := range tracked {
		got, e := os.ReadFile(path)
		if e != nil || !bytes.Equal(before[path], got) {
			t.Fatal("persistent bytes changed", filepath.Base(path), e)
		}
	}
	lock := filepath.Join(f.path, "vault.lock")
	if e = os.Remove(lock); e != nil {
		t.Fatal(e)
	}
	if _, e = InspectNativeACMERenewalPredecessor(context.Background(), policyPath); e == nil {
		t.Fatal("missing custody lock silently recreated")
	}
	if _, e = os.Lstat(lock); !os.IsNotExist(e) {
		t.Fatal("inspection created a custody lock", e)
	}
}
