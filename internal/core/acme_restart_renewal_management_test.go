package core

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"testing"
	"time"

	"happy.local/happy/internal/acmeissuer"
)

type assertRestartAuthority struct{ checks *int }

func (a assertRestartAuthority) Check(context.Context, acmeissuer.Intent) error {
	*a.checks++
	return nil
}

type denyRestartEffect struct{ calls *int }

func (g denyRestartEffect) Acquire(context.Context, acmeissuer.Effect) (acmeissuer.EffectLease, error) {
	*g.calls++
	return nil, acmeissuer.ErrDenied
}

type publicOnlyRestartSigner struct {
	pub   crypto.PublicKey
	calls *int
}

func (s publicOnlyRestartSigner) Public() crypto.PublicKey { return s.pub }
func (s publicOnlyRestartSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	*s.calls++
	return nil, acmeissuer.ErrDenied
}

func TestNativeResumedACMEControllerPinsLiveManagementGeneration(t *testing.T) {
	ctx := t.Context()
	f := nativeIssueFixture(t)
	l, e := OpenACMEIssueLedger(ctx, f.s)
	if e != nil {
		t.Fatal(e)
	}
	if e = l.ClaimFresh(ctx, f.o); e != nil {
		t.Fatal(e)
	}
	issueLedgerAdvance(t, l, f.o)
	r := issueJournalRecord(f.o, "issued")
	r.OrderURL = "https://issuer.test:18443/order/1"
	r.Fingerprint = f.result.Fingerprint
	if e = l.Journal().Save(ctx, r); e != nil {
		t.Fatal(e)
	}
	if e = l.CommitResult(ctx, f.result); e != nil {
		t.Fatal(e)
	}
	raw, e := l.HistoryStore().Load(ctx, f.o.Intent.ID)
	if e != nil {
		t.Fatal(e)
	}
	a := acmeissuer.RenewalResumeApproval{PreviousID: f.o.Intent.ID, HistorySHA256: acmeVaultHash(raw), PreviousFingerprint: f.result.Fingerprint,
		ID: NewID(), Binding: acmeissuer.Binding{Owner: f.b.Owner, Session: "future-owner-approval", Revision: 2}, NextLeafSPKI: f.o.Intent.LeafSPKI}
	path, master, _ := acmeVaultFixture(t)
	v, e := CreateACMEVault(path, master, f.b)
	if e != nil {
		t.Fatal(e)
	}
	defer v.Close()
	w, e := v.EnableRecoveryStore(f.b, "later-renewals")
	if e != nil {
		t.Fatal(e)
	}
	root, e := x509.ParseCertificate(f.o.IssuerCertificates[0])
	if e != nil {
		t.Fatal(e)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	calls, checks, signatures := 0, 0, 0
	o := acmeissuer.Options{AccountKey: publicOnlyRestartSigner{f.accountPublic, &signatures}, DirectoryURL: f.o.Intent.DirectoryURL, Address: f.o.Intent.Address, TermsURL: f.o.Intent.TermsURL,
		TransportRoots: pool, IssuerRoots: pool, Authority: assertRestartAuthority{&checks}, EffectGate: denyRestartEffect{&calls},
		Broker: acmeissuer.NewBroker(), Timeout: time.Second, MaxRequests: 16}
	hexLeaf, _ := hex.DecodeString(f.result.Fingerprint)
	m := &ManagementTLS{source: "/owned-fixture", host: "owned.test", expiry: time.Now().Add(time.Hour)}
	if got, e := openNativeResumedACMEManagement(ctx, l, w, m, o, a); e == nil || got != nil {
		t.Fatal("wrong active leaf admitted")
	}
	m.leaf = [32]byte(hexLeaf)
	unsafe := a
	unsafe.NextLeafSPKI = certificateHash([]byte("another management private key"))
	if got, e := openNativeResumedACMEManagement(ctx, l, w, m, o, unsafe); e == nil || got != nil {
		t.Fatal("publication admitted a certificate for a different management key")
	}
	ready, e := openNativeResumedACMEManagement(ctx, l, w, m, o, a)
	if e != nil {
		t.Fatal(e)
	}
	defer ready.Close()
	if calls != 0 || checks != 0 || signatures != 0 {
		t.Fatal("constructor contacted a signer/issuer")
	}
	previousLeaf, e := x509.ParseCertificate(f.result.Chain[0])
	if e != nil {
		t.Fatal(e)
	}
	if window := observedCertificateRenewalWindow(previousLeaf, time.Now()); window == nil ||
		!ready.schedule.due.Equal(window.StartsAt) || !ready.schedule.expiry.Equal(previousLeaf.NotAfter) {
		t.Fatal("scheduler is not bound to the actual predecessor lifetime")
	}
	wrongRequest := acmeissuer.Request{ID: a.ID, Binding: a.Binding, Names: []string{"other.test"},
		PreviousFingerprint: a.PreviousFingerprint, LeafKey: publicOnlyRestartSigner{f.accountPublic, &signatures}}
	if applied, e := ready.RunWhenDue(ctx, wrongRequest, ready.schedule.expiry); applied ||
		!errors.Is(e, acmeissuer.ErrDenied) || ready.scheduled.Load() || calls != 0 || checks != 0 || signatures != 0 {
		t.Fatal("out-of-scope request reserved a schedule or reached issuer effects", applied, e)
	}
	m.reloadMu.Lock()
	m.leaf = [32]byte{}
	m.reloadMu.Unlock()
	request := acmeissuer.Request{ID: a.ID, Binding: a.Binding, Names: []string{"owned.test"}, PreviousFingerprint: a.PreviousFingerprint}
	if applied, e := ready.Try(ctx, request); applied || !errors.Is(e, acmeissuer.ErrDenied) || calls != 0 || checks != 0 || signatures != 0 {
		t.Fatal("changed management generation reached effects", applied, e)
	}
}
