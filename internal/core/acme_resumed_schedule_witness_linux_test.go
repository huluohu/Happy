//go:build linux

package core

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"happy.local/happy/internal/acmeissuer"
)

type ownedScheduleGate struct {
	intent    acmeissuer.Intent
	admission *freshAdmission
}
type ownedScheduleLease struct{ *freshEffectLease }

func (l ownedScheduleLease) Context() context.Context { return l.ctx }
func (l ownedScheduleLease) Release()                 { l.release() }
func (g ownedScheduleGate) Acquire(ctx context.Context, effect acmeissuer.Effect) (acmeissuer.EffectLease, error) {
	if acmeManagementHash(effect.Intent) != acmeManagementHash(g.intent) || effect.Role == "account-create" {
		return nil, acmeissuer.ErrDenied
	}
	l, err := g.admission.acquire(ctx, "owned-renewal-fixture")
	if err != nil {
		return nil, err
	}
	return ownedScheduleLease{l}, nil
}

func TestNativeResumedScheduleOwnedHTTP01AndTLS(t *testing.T) {
	runNativeResumedScheduleOwnedHTTP01AndTLS(t, false)
}

func TestNativeResumedScheduleUnknownOrderVisibleAndFenced(t *testing.T) {
	runNativeResumedScheduleOwnedHTTP01AndTLS(t, true)
}

func runNativeResumedScheduleOwnedHTTP01AndTLS(t *testing.T, dropOrder bool) {
	t.Helper()
	binary := os.Getenv("HAPPY_NATIVE_ACME_RECOVERY_WITNESS_BINARY")
	if binary == "" {
		t.Skip("exact native application binary required for real-time wire, hot reload and cold recovery")
	}
	runner, f, v, prior, _ := freshRunFixture(t)
	broker := acmeissuer.NewBroker()
	challenge := httptest.NewServer(broker)
	defer challenge.Close()
	f.mu.Lock()
	f.distinctOrders = true
	f.renewalChallenge = challenge
	f.firstLifetime = 115 * time.Second
	f.omitRenewedRoot = true
	if dropOrder {
		f.dropAcceptedOrderNumber = 2
	}
	f.mu.Unlock()
	origin := runner.data.grant.origin
	// The fixture owns and destroys both isolated keys. This test-only snapshot
	// assembles TLS inputs; the production vault has no export path.
	v.mu.Lock()
	payload, err := v.decrypt()
	v.mu.Unlock()
	defer clearACMEPayload(&payload)
	if err != nil {
		t.Fatal(err)
	}
	var account, leaf *ecdsa.PrivateKey
	for _, item := range payload.Items {
		raw, err := x509.ParsePKCS8PrivateKey(item.PKCS8)
		if err != nil {
			t.Fatal(err)
		}
		switch item.Ref.ID {
		case origin.AccountRef:
			account = raw.(*ecdsa.PrivateKey)
		case origin.LeafRef:
			leaf = raw.(*ecdsa.PrivateKey)
		}
	}
	if account == nil || leaf == nil {
		t.Fatal("fixture keys missing")
	}
	defer account.D.SetInt64(0)
	defer leaf.D.SetInt64(0)

	ctx := t.Context()
	first, err := runner.run(ctx)
	if err != nil {
		t.Fatal("original owned issuance:", err)
	}
	result, err := prior.Result(ctx)
	if err != nil || result.Fingerprint != first.Fingerprint {
		t.Fatal("missing sealed original", err)
	}
	history, err := prior.HistoryStore().Load(ctx, origin.Intent.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(history)
	approval := acmeissuer.RenewalResumeApproval{PreviousID: origin.Intent.ID, HistorySHA256: acmeVaultHash(history),
		PreviousFingerprint: result.Fingerprint, ID: NewID(), NextLeafSPKI: result.LeafSPKI,
		Binding: acmeissuer.Binding{Owner: origin.Intent.Binding.Owner, Session: "renew-approval", Revision: origin.Intent.Binding.Revision + 1}}
	path, master, _ := acmeVaultFixture(t)
	nextVault, err := CreateACMEVault(path, master, v.binding)
	if err != nil {
		t.Fatal(err)
	}
	defer nextVault.Close()
	nextStore, err := nextVault.EnableRecoveryStore(v.binding, "owned-scheduled-witness")
	if err != nil {
		t.Fatal(err)
	}
	expected := origin.Intent
	expected.ID, expected.Purpose, expected.Binding, expected.PreviousFingerprint = approval.ID, "renew", approval.Binding, approval.PreviousFingerprint
	auth := restartProofAuthority(func(ctx context.Context, intent acmeissuer.Intent) error {
		if ctx.Err() != nil || acmeManagementHash(intent) != acmeManagementHash(expected) {
			return acmeissuer.ErrDenied
		}
		return nil
	})
	keyDER, err := x509.MarshalPKCS8PrivateKey(leaf)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(keyDER)
	var pemChain bytes.Buffer
	for _, cert := range result.Chain {
		if err := pem.Encode(&pemChain, &pem.Block{Type: "CERTIFICATE", Bytes: cert}); err != nil {
			t.Fatal(err)
		}
	}
	private := t.TempDir()
	if err = os.Chmod(private, 0700); err != nil {
		t.Fatal(err)
	}
	active := filepath.Join(private, "active.json")
	input, err := json.Marshal(map[string]string{"certificatePEM": pemChain.String(),
		"privateKeyPEM": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(input)
	if err = os.WriteFile(active, input, 0600); err != nil {
		t.Fatal(err)
	}
	listener := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	host, _, err := net.SplitHostPort(listener.Listener.Addr().String())
	if err != nil || host != "127.0.0.1" {
		t.Fatal("listener is not the owned IPv4 loopback fixture", err)
	}
	_, port, _ := net.SplitHostPort(listener.Listener.Addr().String())
	managementOrigin := "https://owned.test:" + port
	management, err := LoadReloadableManagementTLS(active, managementOrigin)
	if err != nil {
		t.Fatal(err)
	}
	defer management.Close()
	listener.TLS = management.TLSConfig()
	listener.StartTLS()
	defer listener.Close()
	observe := func() (string, string) {
		t.Helper()
		c, err := (&tls.Dialer{Config: &tls.Config{ServerName: "owned.test", RootCAs: f.issuerRoots, MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true}}).
			DialContext(ctx, "tcp", listener.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		s := c.(*tls.Conn).ConnectionState()
		if s.DidResume || len(s.VerifiedChains) != 1 || len(s.PeerCertificates) == 0 {
			t.Fatal("full independently trusted handshake missing")
		}
		return certificateHash(s.PeerCertificates[0].Raw), acmeVaultSPKI(s.PeerCertificates[0].PublicKey)
	}
	if old, spki := observe(); old != approval.PreviousFingerprint || spki != approval.NextLeafSPKI {
		t.Fatal("first TLS leaf mismatch")
	}
	transport := x509.NewCertPool()
	transport.AddCert(f.server.Certificate())
	originalLeaf, err := x509.ParseCertificate(result.Chain[0])
	if err != nil {
		t.Fatal(err)
	}
	gate, err := newFreshAdmission("owned-renewal-fixture", originalLeaf.NotAfter)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.join()
	options := acmeissuer.Options{AccountKey: account, DirectoryURL: origin.Intent.DirectoryURL, Address: origin.Intent.Address, TermsURL: origin.Intent.TermsURL,
		TransportRoots: transport, IssuerRoots: f.issuerRoots, Authority: auth, EffectGate: ownedScheduleGate{intent: expected, admission: gate}, Broker: broker,
		Timeout: 8 * time.Second, MaxRequests: 32}
	scheduled, err := openNativeResumedACMEManagement(ctx, prior, nextStore, management, options, approval)
	if err != nil {
		t.Fatal("arm sealed successor:", err)
	}
	defer scheduled.Close()
	if time.Until(scheduled.schedule.due) < 3*time.Second {
		t.Fatal("fixture must exercise the real pre-due waiting interval")
	}
	request := acmeissuer.Request{ID: approval.ID, Binding: approval.Binding, Names: []string{"owned.test"}, LeafKey: leaf, PreviousFingerprint: approval.PreviousFingerprint}
	counts := func() [5]int {
		f.mu.Lock()
		defer f.mu.Unlock()
		return [5]int{f.posts, f.accountPosts, f.orders, f.checks, f.finalizePosts}
	}
	before := counts()
	if before[1] != 1 || before[2] != 1 || before[3] != 1 || before[4] != 1 {
		t.Fatal("first issuance incomplete", before)
	}
	type outcome struct {
		applied bool
		err     error
	}
	done := make(chan outcome, 1)
	runCtx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	go func() {
		applied, err := scheduled.RunWhenDue(runCtx, request, originalLeaf.NotAfter)
		done <- outcome{applied, err}
	}()
	select {
	case out := <-done:
		t.Fatal("scheduler returned before the due window", out)
	case <-time.After(350 * time.Millisecond):
	}
	if before != counts() {
		t.Fatal("pre-due CA writes", before, counts())
	}
	if old, _ := observe(); old != result.Fingerprint {
		t.Fatal("pre-due TLS changed")
	}
	out := <-done
	if dropOrder {
		after := counts()
		if out.applied || !errors.Is(out.err, acmeissuer.ErrUnknown) || after[1] != 1 || after[2] != 2 || after[3] != 1 || after[4] != 1 {
			t.Fatal("CA must accept the order once but drop the acknowledgement before validation", out, after)
		}
		if current, _ := observe(); current != result.Fingerprint {
			t.Fatal("unknown result changed live TLS")
		}
		if applied, retry := scheduled.RunWhenDue(ctx, request, originalLeaf.NotAfter); applied || !errors.Is(retry, acmeissuer.ErrDenied) || counts() != after {
			t.Fatal("same schedule resubmitted an unknown order", applied, retry)
		}
		scheduled.Close()
		nextVault.Close()
		readOnlyVault, err := OpenACMEVault(path, master, v.binding)
		if err != nil {
			t.Fatal(err)
		}
		defer readOnlyVault.Close()
		readOnly, err := readOnlyVault.RecoveryStore(v.binding, "owned-scheduled-witness")
		if err != nil {
			t.Fatal(err)
		}
		// A new scheduler cannot turn the existing intent or unknown row into a new order.
		options.Broker = acmeissuer.NewBroker()
		if other, err := openNativeResumedACMEManagement(ctx, prior, readOnly, management, options, approval); other != nil || !errors.Is(err, acmeissuer.ErrUnknown) || counts() != after {
			if other != nil {
				other.Close()
			}
			t.Fatal("reopened schedule bypassed unknown order fence", err)
		}
		readOnlyVault.Close()
		oldStore := NativeACMERenewalStoreRef{Vault: v.path, Master: v.masterPath, Installation: origin.Owner.Installation}
		v.Close()
		policy := writeNativeScheduleWitnessPolicy(t, private, expected, approval, v.binding, oldStore,
			NativeACMERenewalStoreRef{Vault: path, Master: master, Installation: "owned-scheduled-witness"})
		receipt := filepath.Join(path, "recovery.json")
		beforeBytes, err := os.ReadFile(receipt)
		if err != nil {
			t.Fatal(err)
		}
		runNativeRenewalOutcomeCLI(t, ctx, binary, policy, "order-outcome-unknown", false, "")
		wrong := expected
		wrong.Address = "127.0.0.1:1"
		writeNativeScheduleWitnessPolicy(t, private, wrong, approval, v.binding, oldStore,
			NativeACMERenewalStoreRef{Vault: path, Master: master, Installation: "owned-scheduled-witness"})
		runNativeRenewalOutcomeCLI(t, ctx, binary, policy, "", false, "")
		afterBytes, err := os.ReadFile(receipt)
		if err != nil || !bytes.Equal(beforeBytes, afterBytes) || counts() != after {
			t.Fatal("outcome inspection modified journal or contacted CA", err, counts())
		}
		t.Log("owned CA accepted a new order but lost its response; exact CLI reports unknown offline, no replay, prior leaf unchanged")
		return
	}
	if out.err != nil || !out.applied {
		t.Fatal("due schedule did not issue and activate", out, counts())
	}
	renewed, spki := observe()
	after := counts()
	if renewed == result.Fingerprint || spki != approval.NextLeafSPKI || after[1] != 1 || after[2] != 2 || after[3] != 2 || after[4] != 2 {
		t.Fatal("expected a fresh trusted leaf, same key, one account and exactly one new order/challenge/finalization", after)
	}
	if applied, err := scheduled.RunWhenDue(ctx, request, originalLeaf.NotAfter); applied || !errors.Is(err, acmeissuer.ErrDenied) || counts() != after {
		t.Fatal("one-shot schedule allowed replay", applied, err)
	}
	scheduled.Close()
	nextVault.Close()
	reopened, err := OpenACMEVault(path, master, v.binding)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	readOnly, err := reopened.RecoveryStore(v.binding, "owned-scheduled-witness")
	if err != nil {
		t.Fatal(err)
	}
	proof, err := restoreNativeResumedACMEProof(ctx, prior, readOnly, "owned.test", approval, auth)
	if err != nil {
		t.Fatal("read-only proof reopen:", err)
	}
	got, ok := proof.ReplacementFor(result.Fingerprint)
	if !ok || got.Fingerprint != renewed || counts() != after {
		t.Fatal("reopened sealed proof differs or replayed protocol", ok)
	}
	{
		oldSeed := filepath.Join(private, "predecessor.json")
		if err := os.WriteFile(oldSeed, input, 0600); err != nil {
			t.Fatal(err)
		}
		policy := writeNativeScheduleWitnessPolicy(t, private, expected, approval, v.binding,
			NativeACMERenewalStoreRef{Vault: v.path, Master: v.masterPath, Installation: origin.Owner.Installation},
			NativeACMERenewalStoreRef{Vault: path, Master: master, Installation: "owned-scheduled-witness"})
		reopened.Close()
		v.Close()
		runNativeRenewalOutcomeCLI(t, ctx, binary, policy, "issued", true, renewed)
		busy, err := OpenACMEVault(path, master, v.binding)
		if err != nil {
			t.Fatal("hold real renewal vault lock:", err)
		}
		defer busy.Close()
		hot := makeNativeACMERecoveryProcess(t, binary, oldSeed, policy, "owned.test", f.issuerRoots,
			nativeACMEWatchWitness{next: renewed, release: busy.Close})
		hot(result.Fingerprint)
		hot(renewed)
		// A fresh binary with only the now-expired predecessor material must
		// start with the recovered successor, not the expired leaf.
		if delay := time.Until(originalLeaf.NotAfter.Add(time.Second)); delay > 0 {
			if err := waitNativeACMESchedule(ctx, delay); err != nil {
				t.Fatal(err)
			}
		}
		cold := makeNativeACMERecoveryProcess(t, binary, oldSeed, policy, "owned.test", f.issuerRoots)
		cold(renewed)
		if counts() != after {
			t.Fatal("native recovery recontacted ACME", counts())
		}
	}
	t.Log("actual owned HTTPS ACME: early zero writes; one fresh HTTP-01 and renewal with account preserved; same listener served distinct trusted TLS leaf; replay refused; separately reopened sealed proof without CA traffic")
}

func writeNativeScheduleWitnessPolicy(t *testing.T, dir string, expected acmeissuer.Intent, approval acmeissuer.RenewalResumeApproval, binding ACMEVaultBinding, old, next NativeACMERenewalStoreRef) string {
	t.Helper()
	manifest := NativeResumedACMERenewalRecovery{Version: 2, Binding: binding, Intent: expected, Approval: approval,
		ExpiresAt: time.Now().UTC().Truncate(time.Second).Add(time.Hour), Predecessor: old, Renewal: next}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	policy := filepath.Join(dir, "recover.json")
	if err := os.WriteFile(policy, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return policy
}
func runNativeRenewalOutcomeCLI(t *testing.T, parent context.Context, binary, policy, want string, known bool, fingerprint string) {
	t.Helper()
	ctx, stop := context.WithTimeout(parent, 6*time.Second)
	defer stop()
	command := exec.CommandContext(ctx, binary, "acme-renewal-outcome", "--policy="+policy)
	command.Dir = t.TempDir()
	out, err := command.CombinedOutput()
	if want == "" {
		if err == nil || !bytes.Contains(out, []byte("acme_native_renewal_outcome_unavailable")) ||
			bytes.Contains(out, []byte("orderKnown")) || bytes.Contains(out, []byte(policy)) {
			t.Fatalf("changed intent disclosed a result: %q (%v)", out, err)
		}
		return
	}
	expected := struct {
		State                 string `json:"state"`
		OrderKnown            bool   `json:"orderKnown"`
		AutomaticRetryAllowed bool   `json:"automaticRetryAllowed"`
		LeafSHA256            string `json:"leafSHA256,omitempty"`
	}{want, known, false, fingerprint}
	raw, _ := json.Marshal(expected)
	if err != nil || !bytes.Equal(bytes.TrimSpace(out), raw) {
		t.Fatalf("native offline outcome: need %s, got %q (%v)", raw, out, err)
	}
}
