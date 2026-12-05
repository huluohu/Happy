package core

import (
	"context"
	"errors"
	"fmt"
	"happy.local/happy/internal/acmeissuer"
	"net"
	"strings"
	"testing"
	"time"
)

func freshRunFixture(t *testing.T) (*freshIssueRunner, *freshWireFixture, *ACMEVault, *ACMEIssueLedger, freshRecordedInput) {
	t.Helper()
	ca := newFreshWireFixture(t)
	path, master, b := acmeVaultFixture(t)
	v, e := CreateACMEVault(path, master, b)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(v.Close)
	account, e := v.Stage(b, "account")
	if e != nil {
		t.Fatal(e)
	}
	leaf, e := v.Stage(b, "leaf")
	if e != nil {
		t.Fatal(e)
	}
	listener := ca.challenge.Listener
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	spec := Spec{Name: "owned-source", Kind: "http", Listen: listener.Addr().String(), Target: "127.0.0.1:18444", HTTPHost: "owned.test:" + port, Enabled: true}
	scope := freshOwnerScope{Owner: b.Owner, Session: "owned-session", IdentityEpoch: strings.Repeat("a", 64), IdentityVersion: 1, ConfigVersion: 0, Expires: time.Now().Add(time.Minute)}
	source, e := newFreshOwnedSource(listener, spec, NewID(), scope.Expires)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { source.retire(); source.join() })
	ca.challenge.Config.Handler = source
	ca.challengeHost = spec.HTTPHost
	ca.challenge.Start()
	tr := [][]byte{ca.server.Certificate().Raw}
	ir := [][]byte{ca.root.Raw}
	origin := acmeissuer.RecoveryOrigin{Version: 1, Owner: acmeissuer.RecoveryOwner{Installation: "owned-installation", Vault: account.VaultID, OwnerID: b.Owner, Epoch: b.Epoch}, Intent: acmeissuer.Intent{ID: NewID(), Purpose: "issue", Binding: acmeissuer.Binding{Owner: b.Owner, Session: scope.Session, Revision: 1}, Names: []string{"owned.test"}, DirectoryURL: ca.url("directory"), Address: ca.server.Listener.Addr().String(), AccountSPKI: account.SPKI, LeafSPKI: leaf.SPKI}, AccountRef: account.ID, LeafRef: leaf.ID, NonceURL: ca.url("nonce"), TransportCertificates: tr, IssuerCertificates: ir, TransportTrust: acmeManagementHash(tr), IssuerTrust: acmeManagementHash(ir)}
	store, e := v.EnableRecoveryStore(b, origin.Owner.Installation)
	if e != nil {
		t.Fatal(e)
	}
	ledger, e := OpenACMEIssueLedger(context.Background(), store)
	if e != nil {
		t.Fatal(e)
	}
	if e = ledger.ClaimFresh(context.Background(), origin); e != nil {
		t.Fatal(e)
	}
	input := freshRecordedInput{Version: 2, NonceURL: origin.NonceURL, Native: acmeInstallationInput{Version: 1, ID: origin.Owner.Installation, IssuerID: "owned-issuer", AccountID: "owned-account", SourceService: spec.Name, IdentityEpoch: scope.IdentityEpoch, Binding: b, Account: account, Leaves: []ACMEVaultRef{leaf}, DirectoryURL: origin.Intent.DirectoryURL, Address: origin.Intent.Address, TransportCertificates: tr, IssuerCertificates: ir}}
	grant, e := newFreshIssueGrant(context.Background(), ledger, input, scope, source)
	if e != nil {
		t.Fatal(e)
	}
	runner, e := newFreshIssueRunner(grant)
	if e != nil {
		t.Fatal(e)
	}
	return runner, ca, v, ledger, input
}

func TestFreshRunActualOwnedProtocolAndPersistentResult(t *testing.T) {
	r, ca, v, ledger, input := freshRunFixture(t)
	out, e := r.run(context.Background())
	if e != nil || out.Status != "issued-not-published" {
		t.Fatalf("run result=%+v err=%v", out, e)
	}
	if _, e = v.Lease(input.Native.Binding, input.Native.Account); e == nil {
		t.Fatal("generic signer unlocked")
	}
	if _, e = r.run(context.Background()); e == nil {
		t.Fatal("run reused")
	}
	vv, e := ledger.acquire(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	payload, _, env, h, result, e := ledger.snapshot(vv)
	ledger.release(vv)
	defer clearACMERecovery(&payload)
	if e != nil || len(env.Records) != 2 || acmeIssuePhase(h) != "issued" || result == nil || result.Fingerprint != out.Fingerprint || result.LeafSPKI != input.Native.Leaves[0].SPKI {
		t.Fatalf("durable result missing: %v", e)
	}
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if ca.orders != 1 || ca.finalizePosts != 1 || ca.checks != 1 {
		t.Fatalf("wire orders=%d finalize=%d challenges=%d", ca.orders, ca.finalizePosts, ca.checks)
	}
}

func TestFreshRunRetiredAndClosedVaultDenyBeforeWire(t *testing.T) {
	for _, mode := range []string{"retired", "closed-vault", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			r, ca, v, _, _ := freshRunFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "retired":
				r.retire()
			case "closed-vault":
				v.Close()
			case "cancelled":
				cancel()
			}
			out, e := r.run(ctx)
			if e == nil || out.Status != "" || out.Fingerprint != "" {
				t.Fatalf("denied run published: %+v %v", out, e)
			}
			ca.mu.Lock()
			defer ca.mu.Unlock()
			if ca.posts != 0 {
				t.Fatalf("denied run sent %d POSTs", ca.posts)
			}
		})
	}
}

func TestFreshRunRetireCancelsAndJoinsActualOrderRequest(t *testing.T) {
	r, ca, _, ledger, _ := freshRunFixture(t)
	ca.blockOrder = make(chan struct{})
	ca.orderEntered = make(chan struct{})
	done := make(chan error, 1)
	go func() {
		out, e := r.run(context.Background())
		if out.Status != "" || out.Fingerprint != "" {
			done <- fmt.Errorf("cancelled run published: %+v", out)
			return
		}
		done <- e
	}()
	select {
	case <-ca.orderEntered:
	case <-time.After(5 * time.Second):
		r.retire()
		t.Fatal("real order request not reached")
	}
	r.retire()
	joined := make(chan struct{})
	go func() { r.join(); close(joined) }()
	select {
	case e := <-done:
		if !errors.Is(e, acmeissuer.ErrUnknown) {
			t.Fatalf("cancelled dispatched order not unknown: %v", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run failed to cancel")
	}
	select {
	case <-joined:
	case <-time.After(5 * time.Second):
		t.Fatal("retire failed to join")
	}
	if _, e := ledger.Result(context.Background()); e == nil {
		t.Fatal("cancelled run retained result")
	}
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if ca.finalizePosts != 0 {
		t.Fatal("finalize after cancelled order")
	}
}

func TestFreshRunAcceptedEOFNeverReplaysOrPublishesResult(t *testing.T) {
	r, ca, _, ledger, _ := freshRunFixture(t)
	ca.failOrder = true
	out, e := r.run(context.Background())
	if !errors.Is(e, acmeissuer.ErrUnknown) || out.Status != "" || out.Fingerprint != "" {
		t.Fatalf("accepted EOF published or lost uncertainty: %+v %v", out, e)
	}
	if _, e = ledger.Result(context.Background()); e == nil {
		t.Fatal("accepted EOF retained result")
	}
	ca.mu.Lock()
	before := ca.posts
	orders := ca.orders
	finalize := ca.finalizePosts
	ca.mu.Unlock()
	if orders != 1 || finalize != 0 {
		t.Fatalf("orders=%d finalize=%d", orders, finalize)
	}
	if _, e = r.run(context.Background()); e == nil {
		t.Fatal("uncertain operation replayed")
	}
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if ca.posts != before {
		t.Fatal("new POST after uncertain once-only run")
	}
}
