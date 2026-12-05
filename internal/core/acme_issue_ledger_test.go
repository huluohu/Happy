package core

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/acmeissuer"
	"math/big"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type issueLedgerFixture struct {
	v             *ACMEVault
	s             *ACMEVaultRecoveryStore
	o             acmeissuer.RecoveryOrigin
	result        ACMEIssueResult
	path, master  string
	b             ACMEVaultBinding
	accountPublic crypto.PublicKey
	caKey         *ecdsa.PrivateKey
}

func nativeIssueFixture(t *testing.T) issueLedgerFixture {
	t.Helper()
	return nativeIssueFixtureAtAge(t, -time.Minute)
}

func nativeIssueFixtureAtAge(t *testing.T, since time.Duration) issueLedgerFixture {
	t.Helper()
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
	accountKey, e := v.Lease(b, account)
	if e != nil {
		t.Fatal(e)
	}
	accountPublic := accountKey.Public()
	leaf, e := v.Stage(b, "leaf")
	if e != nil {
		t.Fatal(e)
	}
	key, e := v.Lease(b, leaf)
	if e != nil {
		t.Fatal(e)
	}
	caKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "owned ledger CA"}, NotBefore: now.Add(since - time.Hour), NotAfter: now.Add(12 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	root, e := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if e != nil {
		t.Fatal(e)
	}
	parsed, e := x509.ParseCertificate(root)
	if e != nil {
		t.Fatal(e)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"owned.test"}, NotBefore: now.Add(since), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, cert, parsed, key.Public(), caKey)
	if e != nil {
		t.Fatal(e)
	}
	roots := [][]byte{root}
	o := acmeissuer.RecoveryOrigin{Version: 1, Owner: acmeissuer.RecoveryOwner{Installation: "owned-installation", Vault: account.VaultID, OwnerID: b.Owner, Epoch: b.Epoch}, Intent: acmeissuer.Intent{ID: NewID(), Purpose: "issue", Binding: acmeissuer.Binding{Owner: b.Owner, Session: "owned-session", Revision: 1}, Names: []string{"owned.test"}, DirectoryURL: "https://issuer.test:18443/directory", Address: "127.0.0.1:18443", TermsURL: "https://issuer.test:18443/terms", AccountSPKI: account.SPKI, LeafSPKI: leaf.SPKI}, AccountRef: account.ID, LeafRef: leaf.ID, NonceURL: "https://issuer.test:18443/nonce", TransportCertificates: roots, IssuerCertificates: roots, TransportTrust: acmeManagementHash(roots), IssuerTrust: acmeManagementHash(roots)}
	s, e := v.EnableRecoveryStore(b, o.Owner.Installation)
	if e != nil {
		t.Fatal(e)
	}
	result := ACMEIssueResult{OriginalID: o.Intent.ID, OriginSHA256: acmeManagementHash(o), LeafRef: o.LeafRef, LeafSPKI: o.Intent.LeafSPKI, Chain: [][]byte{der, root}, Fingerprint: certificateHash(der)}
	return issueLedgerFixture{v, s, o, result, path, master, b, accountPublic, caKey}
}
func issueJournalRecord(o acmeissuer.RecoveryOrigin, phase string) acmeissuer.Record {
	return acmeissuer.Record{ID: o.Intent.ID, Binding: o.Intent.Binding, IntentSHA256: acmeManagementHash(o.Intent), Phase: phase}
}
func issueLedgerAdvance(t *testing.T, l *ACMEIssueLedger, o acmeissuer.RecoveryOrigin) {
	t.Helper()
	ctx := context.Background()
	if e := l.Journal().Save(ctx, issueJournalRecord(o, "intent")); e != nil {
		t.Fatal(e)
	}
	r, e := acmeissuer.NewRecoveryRecorder(ctx, l.HistoryStore(), o)
	if e != nil {
		t.Fatal(e)
	}
	base := strings.TrimSuffix(o.Intent.DirectoryURL, "/directory")
	for _, s := range []acmeissuer.RecoveryCheckpoint{{Phase: "account-intent"}, {Phase: "account-observed", KID: base + "/account/1"}, {Phase: "order-intent"}, {Phase: "order-observed", OrderURL: base + "/order/1", FinalizeURL: base + "/finalize/1", AuthURLs: []string{base + "/auth/1"}}, {Phase: "finalize-intent"}, {Phase: "issued"}} {
		if e = r.Checkpoint(ctx, s); e != nil {
			t.Fatal(e)
		}
	}
}
func TestACMEIssueLedgerActualReservationJournalHistoryResultAndReopen(t *testing.T) {
	f := nativeIssueFixture(t)
	ctx := context.Background()
	before := append([]byte(nil), f.v.recoveryRaw...)
	l, e := OpenACMEIssueLedger(ctx, f.s)
	if e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(before, f.v.recoveryRaw) {
		t.Fatal("factory wrote")
	}
	if e = l.ClaimFresh(ctx, f.o); e != nil {
		t.Fatal(e)
	}
	records, e := l.Journal().Load(ctx)
	if e != nil || records == nil || len(records) != 0 {
		t.Fatal("actual initial Records not empty", records, e)
	}
	issueLedgerAdvance(t, l, f.o)
	records, e = l.Journal().Load(ctx)
	if e != nil || len(records) != 1 || records[0].Phase != "intent" {
		t.Fatal("saved journal filtered", records, e)
	}
	r := issueJournalRecord(f.o, "issued")
	r.OrderURL = "https://issuer.test:18443/order/1"
	r.Fingerprint = f.result.Fingerprint
	if e = l.Journal().Save(ctx, r); e != nil {
		t.Fatal(e)
	}
	if _, e = l.Result(ctx); e == nil {
		t.Fatal("issued history/journal fabricated result")
	}
	if e = l.CommitResult(ctx, f.result); e != nil {
		t.Fatal(e)
	}
	got, e := l.Result(ctx)
	if e != nil || !reflect.DeepEqual(got, f.result) {
		t.Fatal("not actual result", e)
	}
	got.Chain[0][0] ^= 1
	again, e := l.Result(ctx)
	if e != nil || !bytes.Equal(again.Chain[0], f.result.Chain[0]) {
		t.Fatal("result aliases")
	}
	f.v.Close()
	v, e := OpenACMEVault(f.path, f.master, f.b)
	if e != nil {
		t.Fatal(e)
	}
	defer v.Close()
	s, e := v.RecoveryStore(f.b, f.o.Owner.Installation)
	if e != nil {
		t.Fatal(e)
	}
	l, e = OpenACMEIssueLedger(ctx, s)
	if e != nil {
		t.Fatal(e)
	}
	got, e = l.Result(ctx)
	if e != nil || !reflect.DeepEqual(got, f.result) {
		t.Fatal("reopen result", e)
	}
	records, e = l.Journal().Load(ctx)
	if e != nil || len(records) != 2 {
		t.Fatal("reopen hid records", records, e)
	}
	next := f.o
	next.Intent.ID = NewID()
	if l.ClaimFresh(ctx, next) == nil || l.Journal().Save(ctx, r) == nil || l.CommitResult(ctx, f.result) == nil {
		t.Fatal("reopen unlocked writes")
	}
}
func TestACMEIssueLedgerWholeAuthenticatedMapCannotResetByNewPlan(t *testing.T) {
	for _, branch := range []string{"old-original", "recovery:old:approval", "result_old"} {
		t.Run(branch, func(t *testing.T) {
			f := nativeIssueFixture(t)
			ctx := context.Background()
			if e := f.s.CompareAndSwap(ctx, branch, acmeVaultHash(nil), []byte("owned nonempty native history")); e != nil {
				t.Fatal(e)
			}
			before := append([]byte(nil), f.v.recoveryRaw...)
			l, e := OpenACMEIssueLedger(ctx, f.s)
			if e != nil {
				t.Fatal(e)
			}
			if e = l.ClaimFresh(ctx, f.o); e == nil {
				t.Fatal("new branch treated as whole installation fresh")
			}
			if !bytes.Equal(before, f.v.recoveryRaw) {
				t.Fatal("rejected freshness wrote")
			}
		})
	}
	f := nativeIssueFixture(t)
	ctx := context.Background()
	a, _ := OpenACMEIssueLedger(ctx, f.s)
	b, _ := OpenACMEIssueLedger(ctx, f.s)
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, l := range []*ACMEIssueLedger{a, b} {
		wg.Add(1)
		go func(l *ACMEIssueLedger) { defer wg.Done(); errs <- l.ClaimFresh(ctx, f.o) }(l)
	}
	wg.Wait()
	close(errs)
	ok := 0
	for e := range errs {
		if e == nil {
			ok++
		}
	}
	if ok != 1 {
		t.Fatal("claim not atomic", ok)
	}
	c, e := OpenACMEIssueLedger(ctx, f.s)
	if e != nil {
		t.Fatal(e)
	}
	other := f.o
	other.Intent.ID = NewID()
	if c.ClaimFresh(ctx, other) == nil {
		t.Fatal("new planID bypassed reservation")
	}
}
func TestACMEIssueLedgerClosedHistoryAndExactHead(t *testing.T) {
	f := nativeIssueFixture(t)
	ctx := context.Background()
	l, _ := OpenACMEIssueLedger(ctx, f.s)
	if e := l.ClaimFresh(ctx, f.o); e != nil {
		t.Fatal(e)
	}
	if e := l.Journal().Save(ctx, issueJournalRecord(f.o, "intent")); e != nil {
		t.Fatal(e)
	}
	h := acmeissuer.RecoveryHistory{Origin: f.o, Steps: []acmeissuer.RecoveryCheckpoint{}}
	raw, _ := json.Marshal(h)
	for _, branch := range []string{"foreign", "recovery:" + f.o.Intent.ID + ":x", "result_" + f.o.Intent.ID} {
		if l.HistoryStore().CompareAndSwap(ctx, branch, acmeVaultHash(nil), raw) == nil {
			t.Fatal("generic writer escaped scope", branch)
		}
	}
	bad := append(append([]byte(nil), raw[:len(raw)-1]...), []byte(`,"Unknown":1}`)...)
	if l.HistoryStore().CompareAndSwap(ctx, f.o.Intent.ID, acmeVaultHash(nil), bad) == nil {
		t.Fatal("unknown codec accepted")
	}
	if e := l.HistoryStore().CompareAndSwap(ctx, f.o.Intent.ID, acmeVaultHash(nil), raw); e != nil {
		t.Fatal(e)
	}
	if l.HistoryStore().CompareAndSwap(ctx, f.o.Intent.ID, strings.Repeat("0", 64), raw) == nil {
		t.Fatal("wrong expected head accepted")
	}
}
func TestACMEIssueLedgerValidatedStaleMustNotHideOriginOrRecordRollback(t *testing.T) {
	for _, mode := range []string{"origin", "record-rollback"} {
		t.Run(mode, func(t *testing.T) {
			f := nativeIssueFixture(t)
			ctx := context.Background()
			owner, e := OpenACMEIssueLedger(ctx, f.s)
			if e != nil {
				t.Fatal(e)
			}
			if e = owner.ClaimFresh(ctx, f.o); e != nil {
				t.Fatal(e)
			}
			if mode == "record-rollback" {
				if e = owner.Journal().Save(ctx, issueJournalRecord(f.o, "intent")); e != nil {
					t.Fatal(e)
				}
			}
			reader, e := OpenACMEIssueLedger(ctx, f.s)
			if e != nil {
				t.Fatal(e)
			}
			raw, e := f.s.Load(ctx, acmeIssueLedgerBranch)
			if e != nil {
				t.Fatal(e)
			}
			var env acmeIssueEnvelope
			if json.Unmarshal(raw, &env) != nil {
				t.Fatal("fixture")
			}
			if mode == "origin" {
				env.Origin.Intent.ID = NewID()
			} else {
				env.Records = []acmeissuer.Record{}
			}
			changed, e := json.Marshal(env)
			if e != nil {
				t.Fatal(e)
			}
			if e = f.s.CompareAndSwap(ctx, acmeIssueLedgerBranch, acmeVaultHash(raw), changed); e != nil {
				t.Fatal(e)
			}
			rows, e := reader.Journal().Load(ctx)
			if e == nil || len(rows) != 0 {
				t.Fatal("origin/record drift downgraded to legitimate data")
			}
			f.v.life.Lock()
			fenced := f.v.fenced
			f.v.life.Unlock()
			if !fenced {
				t.Fatal("unknown progression mislabeled harmless stale")
			}
		})
	}
}

func TestACMEIssueLedgerUnknownAcknowledgementPermanentlyFences(t *testing.T) {
	for _, stage := range []string{"recovery-pending.before-rename", "recovery-object.after-rename", "recovery-committed.after-directory-sync"} {
		t.Run(stage, func(t *testing.T) {
			f := nativeIssueFixture(t)
			ctx := context.Background()
			l, _ := OpenACMEIssueLedger(ctx, f.s)
			f.v.fault = func(s string) error {
				if s == stage {
					return fmt.Errorf("owned acknowledgement fault")
				}
				return nil
			}
			if e := l.ClaimFresh(ctx, f.o); e == nil {
				t.Fatal("acknowledgement fault accepted")
			}
			f.v.fault = nil
			if l.ClaimFresh(ctx, f.o) == nil || f.s.CompareAndSwap(ctx, "another-plan", acmeVaultHash(nil), []byte("x")) == nil {
				t.Fatal("unknown not whole-vault fenced")
			}
		})
	}
}
