package core

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"happy.local/happy/internal/identity"
	"time"

	"happy.local/happy/internal/acmeissuer"
)

func TestRestartACMERenewalJournalUsesSeparateSealedVault(t *testing.T) {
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
	first := issueJournalRecord(f.o, "issued")
	first.OrderURL = "https://issuer.test:18443/order/1"
	first.Fingerprint = f.result.Fingerprint
	if e = l.Journal().Save(ctx, first); e != nil {
		t.Fatal(e)
	}
	priorRaw, e := l.HistoryStore().Load(ctx, f.o.Intent.ID)
	if e != nil {
		t.Fatal(e)
	}
	a := acmeissuer.RenewalResumeApproval{
		PreviousID: f.o.Intent.ID, HistorySHA256: acmeVaultHash(priorRaw), PreviousFingerprint: f.result.Fingerprint,
		ID: NewID(), NextLeafSPKI: strings.Repeat("7", 64), Binding: acmeissuer.Binding{Owner: f.b.Owner, Session: "approved-restart", Revision: 2},
	}
	path, master, _ := acmeVaultFixture(t)
	w, e := CreateACMEVault(path, master, f.b)
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close()
	next, e := w.EnableRecoveryStore(f.b, "separate-renewal-ledger")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = openRestartACMERenewalJournal(ctx, l, next, a); e == nil {
		t.Fatal("uncommitted predecessor admitted")
	}
	if e = l.CommitResult(ctx, f.result); e != nil {
		t.Fatal(e)
	}
	oldDisk, e := os.ReadFile(filepath.Join(f.path, "recovery.json"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = openRestartACMERenewalJournal(ctx, l, f.s, a); e == nil {
		t.Fatal("old sealed store would be written")
	}
	wrong := a
	wrong.HistorySHA256 = strings.Repeat("9", 64)
	if _, e = openRestartACMERenewalJournal(ctx, l, next, wrong); e == nil {
		t.Fatal("stale predecessor bound")
	}
	owner, e := openRestartACMERenewalJournal(ctx, l, next, a)
	if e != nil {
		t.Fatal(e)
	}
	contender, e := openRestartACMERenewalJournal(ctx, l, next, a)
	if e != nil {
		t.Fatal(e)
	}
	expected := f.o.Intent
	expected.ID, expected.Binding, expected.Purpose = a.ID, a.Binding, "renew"
	expected.LeafSPKI, expected.PreviousFingerprint = a.NextLeafSPKI, a.PreviousFingerprint
	intent := acmeissuer.Record{Phase: "intent", ID: a.ID, Binding: a.Binding, IntentSHA256: acmeManagementHash(expected)}
	stale := intent
	stale.IntentSHA256 = strings.Repeat("8", 64)
	if e = owner.Save(ctx, stale); e == nil {
		t.Fatal("journal admitted wrong attempt")
	}
	if e = owner.Save(ctx, intent); e != nil {
		t.Fatal(e)
	}
	if e = contender.Save(ctx, intent); e == nil {
		t.Fatal("two restart writers both admitted")
	}
	changedMode := a
	changedMode.AllowPriorValidAuthorization = true
	if _, e = openRestartACMERenewalJournal(ctx, l, next, changedMode); e == nil {
		t.Fatal("a persisted fresh-proof requirement could be changed after admitting the order")
	}
	unknown := intent
	unknown.Phase = "unknown"
	unknown.OrderURL = "https://evil.invalid:18443/order/2"
	if e = owner.Save(ctx, unknown); e == nil {
		t.Fatal("different CA origin persisted as original order")
	}
	unknown.OrderURL = "https://issuer.test:18443/order/2"
	found := unknown
	found.Phase = "order-observed"
	if e = owner.Save(ctx, found); e == nil {
		t.Fatal("new observed order omitted its role binding")
	}
	expectedOrder := acmeissuer.ResumedOrderBinding{AccountURL: "https://issuer.test:18443/account/1", FinalizeURL: "https://issuer.test:18443/finalize/2", AuthorizationURL: "https://issuer.test:18443/auth/2"}
	wrongOrder := expectedOrder
	wrongOrder.AccountURL = "https://issuer.test:18443/account/2"
	broken := found
	raw, _ := json.Marshal(wrongOrder)
	broken.OrderBinding = string(raw)
	if e = owner.Save(ctx, broken); e == nil {
		t.Fatal("different account was accepted at the observed order fence")
	}
	alias := expectedOrder
	alias.AuthorizationURL = alias.FinalizeURL
	raw, _ = json.Marshal(alias)
	broken.OrderBinding = string(raw)
	if e = owner.Save(ctx, broken); e == nil {
		t.Fatal("two remote roles shared one resource URL")
	}
	raw, _ = json.Marshal(expectedOrder)
	found.OrderBinding = string(raw)
	if e = owner.Save(ctx, found); e != nil {
		t.Fatal(e)
	}
	fork := unknown
	fork.OrderURL = "https://issuer.test:18443/order/3"
	if e = owner.Save(ctx, fork); e == nil {
		t.Fatal("different order replaced the known URL")
	}
	if e = owner.Save(ctx, unknown); e != nil {
		t.Fatal(e)
	}
	if e = owner.Save(ctx, intent); e == nil {
		t.Fatal("unknown order was replayable")
	}
	relabel := a
	relabel.ID = NewID()
	if _, e := openRestartACMERenewalJournal(ctx, l, next, relabel); e == nil {
		t.Fatal("a different attempt ID got around original-issuance fencing")
	}
	body, e := os.ReadFile(filepath.Join(path, "recovery.json"))
	if e != nil || bytes.Contains(body, []byte(unknown.OrderURL)) || bytes.Contains(body, []byte(a.ID)) {
		t.Fatal("new journal was not sealed", e)
	}
	w.Close()
	rs, e := OpenACMEVault(path, master, f.b)
	if e != nil {
		t.Fatal(e)
	}
	defer rs.Close()
	back, e := rs.RecoveryStore(f.b, "separate-renewal-ledger")
	if e != nil {
		t.Fatal(e)
	}
	reader, e := openRestartACMERenewalJournal(ctx, l, back, a)
	if e != nil {
		t.Fatal(e)
	}
	rows, e := reader.Load(ctx)
	if e != nil || len(rows) != 3 || rows[1] != found || rows[2] != unknown || reader.Save(ctx, intent) == nil {
		t.Fatal("reopened uncertainty did not fence a second intent", rows, e)
	}
	readApproval := acmeissuer.ResumedOrderReadApproval{ID: "separate-read-approval", Renewal: a, JournalSHA256: acmeManagementHash(rows)}
	authority := reviewedNativeResumedStatus{readApproval}
	signer, inquiry, e := prepareNativeResumedOrderInspection(ctx, l, back, "owned.test", readApproval, authority, 3*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer inquiry.Close()
	secondSigner, secondInquiry, e := prepareNativeResumedOrderInspection(ctx, l, back, "owned.test", readApproval, authority, 3*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer secondInquiry.Close()
	digest := sha256.Sum256([]byte("owned native status signer test digest"))
	if pub := signer.Public(); pub == nil || acmeVaultSPKI(pub) != acmeVaultSPKI(f.accountPublic) {
		t.Fatal("resumed read did not bind original native account")
	}
	if sig, e := signer.Sign(rand.Reader, digest[:], crypto.SHA256); e == nil || len(sig) != 0 {
		t.Fatal("signed before audit intent was durably recorded")
	}
	intentBody, e := json.Marshal(signer.intentReceipt)
	if e != nil {
		t.Fatal(e)
	}
	if e = back.CompareAndSwap(ctx, signer.auditBranch, acmeVaultHash(nil), intentBody); e == nil {
		t.Fatal("reopened vault unexpectedly accepted a generic write")
	}
	if e = signer.audit.CompareAndSwap(ctx, reader.branch, acmeVaultHash(nil), intentBody); e == nil {
		t.Fatal("narrow status audit accepted a different branch")
	}
	if e = signer.audit.CompareAndSwap(ctx, signer.auditBranch, acmeVaultHash(nil), intentBody); e != nil {
		t.Fatal(e)
	}
	if sig, e := secondSigner.Sign(rand.Reader, digest[:], crypto.SHA256); e == nil || len(sig) != 0 {
		t.Fatal("different operation borrowed the winning receipt")
	}
	if sig, e := signer.Sign(rand.Reader, digest[:], crypto.SHA256); e != nil || !ecdsa.VerifyASN1(f.accountPublic.(*ecdsa.PublicKey), digest[:], sig) {
		t.Fatal("native status signer did not use exact old account", e)
	}
	if sig, e := signer.Sign(rand.Reader, digest[:], crypto.SHA256); e == nil || len(sig) != 0 {
		t.Fatal("consumed native read signer replayed")
	}
	again, e := os.ReadFile(filepath.Join(f.path, "recovery.json"))
	if e != nil || !bytes.Equal(oldDisk, again) {
		t.Fatal("previous sealed issuance was rewritten", e)
	}
}

type restartProofAuthority func(context.Context, acmeissuer.Intent) error

func (a restartProofAuthority) Check(ctx context.Context, intent acmeissuer.Intent) error {
	return a(ctx, intent)
}

func TestNativeResumedACMEProofReopensWithoutKeysOrTraffic(t *testing.T) {
	for _, mode := range []string{"valid", "wrong-trust", "no-extension"} {
		t.Run(mode, func(t *testing.T) { testNativeResumedACMEProof(t, mode) })
	}
}

// These cases use only generated certificates and local encrypted records.
// Return before the separate v2 listener/packaged-process checks below.
func TestNativeV3RecoveryWithoutRenewal(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("native Linux recovery")
	}
	for _, mode := range []string{"rolling-first", "rolling-second", "rolling-incomplete"} {
		t.Run(mode, func(t *testing.T) { testNativeResumedACMEProof(t, mode) })
	}
}

func testNativeResumedACMEProof(t *testing.T, mode string) {
	rolling := strings.HasPrefix(mode, "rolling-")
	t.Helper()
	ctx := t.Context()
	f := nativeIssueFixtureAtAge(t, -4*time.Hour)
	prior, e := OpenACMEIssueLedger(ctx, f.s)
	if e != nil {
		t.Fatal(e)
	}
	if e = prior.ClaimFresh(ctx, f.o); e != nil {
		t.Fatal(e)
	}
	issueLedgerAdvance(t, prior, f.o)
	original := issueJournalRecord(f.o, "issued")
	original.OrderURL, original.Fingerprint = "https://issuer.test:18443/order/1", f.result.Fingerprint
	if e = prior.Journal().Save(ctx, original); e != nil {
		t.Fatal(e)
	}
	if e = prior.CommitResult(ctx, f.result); e != nil {
		t.Fatal(e)
	}
	raw, e := prior.HistoryStore().Load(ctx, f.o.Intent.ID)
	if e != nil {
		t.Fatal(e)
	}
	a := acmeissuer.RenewalResumeApproval{
		PreviousID: f.o.Intent.ID, HistorySHA256: acmeVaultHash(raw), PreviousFingerprint: f.result.Fingerprint,
		ID: NewID(), NextLeafSPKI: f.result.LeafSPKI, Binding: acmeissuer.Binding{Owner: f.b.Owner, Session: "native-recovery", Revision: 2},
	}
	p, master, _ := acmeVaultFixture(t)
	v, e := CreateACMEVault(p, master, f.b)
	if e != nil {
		t.Fatal(e)
	}
	defer v.Close()
	s, e := v.EnableRecoveryStore(f.b, "next-owner-ledger")
	if e != nil {
		t.Fatal(e)
	}
	j, e := openRestartACMERenewalJournal(ctx, prior, s, a)
	if e != nil {
		t.Fatal(e)
	}
	expected := f.o.Intent
	expected.ID, expected.Binding, expected.Purpose = a.ID, a.Binding, "renew"
	expected.PreviousFingerprint = f.result.Fingerprint
	checks := 0
	auth := restartProofAuthority(func(_ context.Context, got acmeissuer.Intent) error {
		if acmeManagementHash(got) != acmeManagementHash(expected) {
			return acmeissuer.ErrDenied
		}
		checks++
		return nil
	})
	if _, e = restoreNativeResumedACMEProof(ctx, prior, s, "owned.test", a, auth); e == nil {
		t.Fatal("empty journal admitted")
	}
	intent := acmeissuer.Record{ID: a.ID, IntentSHA256: acmeManagementHash(expected), Binding: a.Binding, Phase: "intent"}
	if e = j.Save(ctx, intent); e != nil {
		t.Fatal(e)
	}
	found := intent
	found.Phase, found.OrderURL = "order-observed", "https://issuer.test:18443/order/2"
	binding, e := json.Marshal(acmeissuer.ResumedOrderBinding{AccountURL: "https://issuer.test:18443/account/1", FinalizeURL: "https://issuer.test:18443/finalize/2", AuthorizationURL: "https://issuer.test:18443/auth/2"})
	if e != nil {
		t.Fatal(e)
	}
	found.OrderBinding = string(binding)
	if e = j.Save(ctx, found); e != nil {
		t.Fatal(e)
	}
	if _, e = restoreNativeResumedACMEProof(ctx, prior, s, "owned.test", a, auth); e == nil {
		t.Fatal("unissued order admitted")
	}
	leaf, e := x509.ParseCertificate(f.result.Chain[0])
	if e != nil {
		t.Fatal(e)
	}
	ca, e := x509.ParseCertificate(f.result.Chain[1])
	if e != nil {
		t.Fatal(e)
	}
	caKey := f.caKey
	if mode == "wrong-trust" {
		unrelated := nativeIssueFixture(t)
		ca, e = x509.ParseCertificate(unrelated.result.Chain[1])
		if e != nil {
			t.Fatal(e)
		}
		caKey = unrelated.caKey
	}
	leaf.SerialNumber = big.NewInt(3)
	if mode != "no-extension" {
		leaf.NotAfter = leaf.NotAfter.Add(20 * time.Minute)
	}
	der, e := x509.CreateCertificate(rand.Reader, leaf, ca, leaf.PublicKey, caKey)
	if e != nil {
		t.Fatal(e)
	}
	chain, e := json.Marshal([][]byte{der, ca.Raw})
	if e != nil {
		t.Fatal(e)
	}
	done := found
	done.OrderBinding = ""
	done.Phase, done.Fingerprint, done.RenewalChain = "issued", certificateHash(der), string(chain)
	if e = j.Save(ctx, done); e != nil {
		t.Fatal(e)
	}
	if rolling {
		// Do not start a CA or a listener. Seed the normal first/second journal
		// while the synthetic enrollment still owns its initial writer.
		const origin = "https://owned.test:18443"
		dir := t.TempDir()
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
		policyFile := filepath.Join(dir, "recovery.json")
		active := filepath.Join(dir, "management-tls.json")
		put := func(file string, value any) []byte {
			t.Helper()
			body, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(file, body, 0600); err != nil {
				t.Fatal(err)
			}
			return body
		}
		plan := nativeRollingACMEPolicy{Version: 3, SecondID: "offline-second", First: NativeResumedACMERenewalRecovery{
			Version: 2, Binding: f.b, Intent: expected, Approval: a, ExpiresAt: time.Now().UTC().Add(time.Hour),
			Predecessor: NativeACMERenewalStoreRef{Vault: f.path, Master: f.master, Installation: f.o.Owner.Installation},
			Renewal:     NativeACMERenewalStoreRef{Vault: p, Master: master, Installation: "next-owner-ledger"},
		}}
		policyBytes := put(policyFile, plan)
		previous, want := f.result.Chain[0], der
		if mode != "rolling-first" {
			body, err := json.Marshal(expected)
			if err != nil {
				t.Fatal(err)
			}
			reader := NativeAutoACMERenewal{policy: plan.First, secondID: plan.SecondID, authority: nativeACMERecoveryApproval{
				path: policyFile, binding: sha256.Sum256(policyBytes), intent: body, expires: plan.First.ExpiresAt,
			}}
			state, err := reader.rollingState(ctx, prior, s, "owned.test")
			if err != nil || state.second == nil {
				t.Fatal("missing second branch", err)
			}
			row := acmeissuer.Record{ID: plan.SecondID, IntentSHA256: acmeManagementHash(state.secondIntent), Binding: state.secondIntent.Binding, Phase: "intent"}
			if err = state.second.Save(ctx, row); err != nil {
				t.Fatal(err)
			}
			if mode == "rolling-second" {
				previous = der
				leaf.SerialNumber = big.NewInt(4)
				leaf.NotAfter = leaf.NotAfter.Add(20 * time.Minute)
				want, err = x509.CreateCertificate(rand.Reader, leaf, ca, leaf.PublicKey, caKey)
				if err != nil {
					t.Fatal(err)
				}
				b, err := json.Marshal(acmeissuer.ResumedOrderBinding{AccountURL: "https://issuer.test:18443/account/1", FinalizeURL: "https://issuer.test:18443/finalize/3", AuthorizationURL: "https://issuer.test:18443/auth/3"})
				if err != nil {
					t.Fatal(err)
				}
				row.Phase, row.OrderURL, row.OrderBinding = "order-observed", "https://issuer.test:18443/order/3", string(b)
				if err = state.second.Save(ctx, row); err != nil {
					t.Fatal(err)
				}
				chain, err := json.Marshal([][]byte{want, ca.Raw})
				if err != nil {
					t.Fatal(err)
				}
				row.Phase, row.OrderBinding, row.Fingerprint, row.RenewalChain = "issued", "", certificateHash(want), string(chain)
				if err = state.second.Save(ctx, row); err != nil {
					t.Fatal(err)
				}
			}
		}
		v.Close()
		private, err := f.v.decrypt()
		if err != nil {
			t.Fatal(err)
		}
		var key []byte
		for _, item := range private.Items {
			if item.Ref.ID == f.o.LeafRef {
				key = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: item.PKCS8})
			}
		}
		clearACMEPayload(&private)
		defer clear(key)
		f.v.Close()
		if len(key) == 0 {
			t.Fatal("missing synthetic leaf key")
		}
		writeLeaf := func(cert []byte) []byte {
			chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})...)
			return put(active, map[string]string{"certificatePEM": string(chain), "privateKeyPEM": string(key)})
		}
		read := func(name string) []byte {
			t.Helper()
			data, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			return data
		}
		for _, store := range []string{f.path, p} {
			file := filepath.Join(store, "recovery.json")
			before := read(file)
			defer func() {
				if !bytes.Equal(before, read(file)) {
					t.Error("recovery mutated a sealed store")
				}
			}()
		}
		refuse := func(in nativeRollingACMEPolicy, cert []byte) {
			t.Helper()
			put(policyFile, in)
			original := writeLeaf(cert)
			m, applied, re, fatal := LoadNativeManagementTLSWithRecovery(ctx, active, origin, policyFile)
			if m != nil {
				defer m.Close()
			}
			if applied || re == nil || fatal != nil || m == nil || m.leaf != sha256.Sum256(cert) || !bytes.Equal(original, read(active)) {
				t.Fatal("unverified recovery changed original TLS", applied, re, fatal)
			}
		}
		if mode == "rolling-incomplete" {
			refuse(plan, previous)
			return
		}
		expired := plan
		expired.First.ExpiresAt = time.Now().UTC().Add(-time.Second)
		refuse(expired, previous)
		other := plan
		other.First.Binding.Epoch++
		refuse(other, previous)
		other = plan
		other.First.Intent.AccountSPKI = strings.Repeat("e", 64)
		refuse(other, previous)
		other = plan
		other.First.Intent.ID = "other-review"
		other.First.Approval.ID = other.First.Intent.ID
		refuse(other, previous)
		leaf.SerialNumber = big.NewInt(7)
		different, err := x509.CreateCertificate(rand.Reader, leaf, ca, leaf.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		refuse(plan, different)
		if _, err = PinNativeACMERenewalWatch(policyFile); err == nil {
			t.Fatal("v3 became a watch grant")
		}
		writeLeaf(previous)
		for _, change := range []bool{true, false} {
			m, applied, re, fatal := LoadNativeManagementTLSWithRecovery(ctx, active, origin, policyFile)
			if m == nil || re != nil || fatal != nil || applied != change || m.leaf != sha256.Sum256(want) {
				t.Fatal("v3 local activation or exact replay failed", applied, re, fatal)
			}
			m.Close()
		}
		return
	}
	v.Close()
	vr, e := OpenACMEVault(p, master, f.b)
	if e != nil {
		t.Fatal(e)
	}
	defer vr.Close()
	rr, e := vr.RecoveryStore(f.b, "next-owner-ledger")
	if e != nil {
		t.Fatal(e)
	}
	deny := restartProofAuthority(func(context.Context, acmeissuer.Intent) error { return acmeissuer.ErrDenied })
	if _, e = restoreNativeResumedACMEProof(ctx, prior, rr, "owned.test", a, deny); !errors.Is(e, acmeissuer.ErrDenied) {
		t.Fatal("removed approval admitted", e)
	}
	if _, e = restoreNativeResumedACMEProof(ctx, prior, rr, "other.test", a, auth); !errors.Is(e, acmeissuer.ErrDenied) {
		t.Fatal("unrelated hostname admitted", e)
	}
	before, e := os.ReadFile(filepath.Join(p, "recovery.json"))
	if e != nil {
		t.Fatal(e)
	}
	checks = 0
	proof, e := restoreNativeResumedACMEProof(ctx, prior, rr, "owned.test", a, auth)
	replacement, ok := proof.ReplacementFor(f.result.Fingerprint)
	switch mode {
	case "valid":
		if e != nil || !ok || replacement.Fingerprint != done.Fingerprint || !bytes.Equal(replacement.Chain[0], der) || checks != 2 {
			t.Fatal("exact committed successor not restored", e, checks)
		}
		late := 0
		revoked := restartProofAuthority(func(context.Context, acmeissuer.Intent) error {
			late++
			if late > 1 {
				return acmeissuer.ErrDenied
			}
			return nil
		})
		if _, e = restoreNativeResumedACMEProof(ctx, prior, rr, "owned.test", a, revoked); !errors.Is(e, acmeissuer.ErrDenied) || late != 2 {
			t.Fatal("late revocation failed to fence proof", e, late)
		}
	default:
		if !errors.Is(e, acmeissuer.ErrDenied) || ok {
			t.Fatal("renewal outside enrolled trust / lifetime policy was admitted", mode, e)
		}
	}
	after, e := os.ReadFile(filepath.Join(p, "recovery.json"))
	if e != nil || !bytes.Equal(before, after) {
		t.Fatal("read path mutated journal", e)
	}
	if mode != "valid" || runtime.GOOS != "linux" {
		return
	}
	// After both vaults have closed, the same user-facing native manifest
	// read path used at startup can load the completed proof. It never needs
	// signer or protocol options.
	vr.Close()
	// Native TLS uses its own same-key file. Read only this synthetic
	// fixture's generated material; this is not a product key-export path.
	private, e := f.v.decrypt()
	if e != nil {
		t.Fatal(e)
	}
	var privatePEM []byte
	for _, item := range private.Items {
		if item.Ref.ID == f.o.LeafRef {
			privatePEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: item.PKCS8})
		}
	}
	clearACMEPayload(&private)
	defer clear(privatePEM)
	if len(privatePEM) == 0 {
		t.Fatal("synthetic TLS leaf key not found")
	}
	f.v.Close()
	approvalDir := t.TempDir()
	if e := os.Chmod(approvalDir, 0700); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(approvalDir, "approved-renewal.json")
	expires := time.Now().UTC().Add(time.Hour)
	manifest := map[string]any{
		"version": 2, "binding": f.b, "intent": expected, "approval": a, "expiresAt": expires,
		"predecessor": map[string]string{"vault": f.path, "master": f.master, "installation": f.o.Owner.Installation},
		"renewal":     map[string]string{"vault": p, "master": master, "installation": "next-owner-ledger"},
	}
	writeManifest := func(t *testing.T) {
		t.Helper()
		buf, err := json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		// Canonical field order for the closed v2 input, independent of parser.
		var fields map[string]json.RawMessage
		if json.Unmarshal(buf, &fields) != nil {
			t.Fatal("manifest fixture marshal")
		}
		names := []string{"version", "predecessor", "renewal", "binding", "intent", "approval", "expiresAt"}
		ordered := make([]string, 0, len(names))
		for _, name := range names {
			if name == "predecessor" || name == "renewal" {
				var v map[string]json.RawMessage
				if json.Unmarshal(fields[name], &v) != nil {
					t.Fatal("store fixture")
				}
				fields[name] = json.RawMessage(`{"vault":` + string(v["vault"]) + `,"master":` + string(v["master"]) + `,"installation":` + string(v["installation"]) + `}`)
			}
			ordered = append(ordered, `"`+name+`":`+string(fields[name]))
		}
		if err = os.WriteFile(path, []byte("{"+strings.Join(ordered, ",")+"}"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeManifest(t)
	privateInput, e := readLocalPrivateInput(path, nativeACMERecoveryLimit)
	if e != nil {
		t.Fatal("fixture private input", e)
	}
	if _, ok := decodeNativeResumedACMERecovery(privateInput, time.Now()); !ok {
		var decoded NativeResumedACMERenewalRecovery
		t.Fatalf("closed fixture manifest invalid: version=%d canonical=%t", nativeACMERecoveryVersion(privateInput), acmeRecoveryCanonical(privateInput, &decoded))
	}
	pinned, e := PinNativeACMERenewalWatch(path)
	if e != nil {
		t.Fatal("native watcher did not pin the v2 manifest", e)
	}
	activated := 0
	activate := func(previous string, proof acmeissuer.VerifiedRenewal, allowed func() bool) (bool, error) {
		if !allowed() {
			t.Fatal("current manifest refused")
		}
		activated++
		cert, ok := proof.ReplacementFor(previous)
		if !ok || previous != f.result.Fingerprint || cert.Fingerprint != done.Fingerprint || !bytes.Equal(cert.Chain[0], der) {
			t.Fatal("startup presented an unrelated certificate")
		}
		return true, nil
	}
	if ok, e := withNativeRenewalProof(ctx, path, "owned.test", pinned, activate); !ok || e != nil || activated != 1 {
		t.Fatal("native startup could not restore exact successor", e, activated)
	}
	pemChain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.result.Chain[0]}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.result.Chain[1]})...)
	tlsInput, e := json.Marshal(map[string]string{"certificatePEM": string(pemChain), "privateKeyPEM": string(privatePEM)})
	if e != nil {
		t.Fatal(e)
	}
	defer clear(tlsInput)
	tlsPath := filepath.Join(approvalDir, "management-tls.json")
	if e = os.WriteFile(tlsPath, tlsInput, 0600); e != nil {
		t.Fatal(e)
	}
	t.Run("pinned-first-recheck-is-terminal", func(t *testing.T) {
		watch, err := PinNativeACMERenewalWatch(path)
		if err != nil {
			t.Fatal(err)
		}
		plan, valid := decodeNativeResumedACMERecovery(privateInput, time.Now())
		if !valid {
			t.Fatal("missing reviewed plan")
		}
		called := false
		never := func(string, acmeissuer.VerifiedRenewal, func() bool) (bool, error) {
			called = true
			return false, nil
		}
		cancelled, stop := context.WithCancel(ctx)
		stop()
		if changed, err := withNativeResumedRenewalProof(cancelled, path, watch.digest, watch, plan, never); changed || err == nil || errors.Is(err, ErrNativeACMEApprovalChanged) || watch.stopped.Load() {
			t.Fatal("cancelled check consumed the policy")
		}
		// The bytes have been parsed, but the first independent read by
		// the sealed-outcome authority observes a replacement.
		defer func() { manifest["expiresAt"] = expires; writeManifest(t) }()
		manifest["expiresAt"] = expires.Add(-time.Minute)
		writeManifest(t)
		if changed, err := withNativeResumedRenewalProof(ctx, path, watch.digest, watch, plan, never); changed || !errors.Is(err, ErrNativeACMEApprovalChanged) {
			t.Fatal("initial denial could be retried", err)
		}
		manifest["expiresAt"] = expires
		writeManifest(t)
		if changed, err := withNativeRenewalProof(ctx, path, "owned.test", watch, never); changed || !errors.Is(err, ErrNativeACMEApprovalChanged) || called {
			t.Fatal("restoring the old bytes rearmed a stopped watcher")
		}
	})
	t.Run("withdrawn-during-publication", func(t *testing.T) {
		m, err := LoadReloadableManagementTLS(tlsPath, "https://owned.test:18443")
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		watch, err := PinNativeACMERenewalWatch(path)
		if err != nil {
			t.Fatal(err)
		}
		withdrawn := false
		defer func() { manifest["expiresAt"] = expires; writeManifest(t) }()
		publish := func(previous string, proof acmeissuer.VerifiedRenewal, allowed func() bool) (bool, error) {
			return m.activateSealedNativeRecovery(previous, proof, func() bool {
				entries, err := os.ReadDir(approvalDir)
				if err != nil {
					t.Fatal(err)
				}
				for _, entry := range entries {
					if strings.HasPrefix(entry.Name(), ".tls-deploy-") {
						withdrawn = true
						manifest["expiresAt"] = expires.Add(-time.Minute)
						writeManifest(t)
						break
					}
				}
				return allowed()
			})
		}
		changed, err := withNativeRenewalProof(ctx, path, "owned.test", watch, publish)
		if changed || !withdrawn || !errors.Is(err, ErrNativeACMEApprovalChanged) {
			t.Fatal("late withdrawal ignored", changed, withdrawn, err)
		}
		disk, err := os.ReadFile(tlsPath)
		defer clear(disk)
		if err != nil || !bytes.Equal(disk, tlsInput) || hex.EncodeToString(m.leaf[:]) != f.result.Fingerprint {
			t.Fatal("old disk or live leaf changed")
		}
	})
	for _, phase := range []string{"activate", "idempotent"} {
		t.Run("newer-deploy-before-"+phase, func(t *testing.T) {
			const origin = "https://owned.test:18443"
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			active := filepath.Join(dir, "active.json")
			write := func(name string, data []byte) {
				t.Helper()
				if err := os.WriteFile(name, data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			candidate := func(name string, raw []byte) string {
				t.Helper()
				chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})...)
				buf, err := json.Marshal(map[string]string{"certificatePEM": string(chain), "privateKeyPEM": string(privatePEM)})
				if err != nil {
					t.Fatal(err)
				}
				defer clear(buf)
				file := filepath.Join(dir, name)
				write(file, buf)
				return file
			}
			later := *leaf
			later.SerialNumber = big.NewInt(4)
			later.NotAfter = leaf.NotAfter.Add(20 * time.Minute)
			newer, err := x509.CreateCertificate(rand.Reader, &later, ca, leaf.PublicKey, caKey)
			if err != nil {
				t.Fatal(err)
			}
			b, c := candidate("successor.json", der), candidate("later.json", newer)
			write(active, tlsInput)
			install := func(file, old, want string) {
				t.Helper()
				if got, err := StageManagementTLS(origin, active, file, old); err != nil || got != want {
					t.Fatal("owned deployment failed", err)
				}
			}
			if phase == "idempotent" {
				install(b, f.result.Fingerprint, done.Fingerprint)
			}
			m, err := LoadReloadableManagementTLS(active, origin)
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			if phase == "activate" {
				install(b, f.result.Fingerprint, done.Fingerprint)
			}
			originalID, originalLeaf, originalDigest := m.id, m.leaf, m.last
			checked, competed := false, false
			publish := func(previous string, proof acmeissuer.VerifiedRenewal, allowed func() bool) (bool, error) {
				return m.activateSealedNativeRecovery(previous, proof, func() bool {
					if !allowed() {
						return false
					}
					// The approved successor B is already on disk. A legitimate
					// second deploy installs C during the final authority gate.
					if checked && !competed {
						install(c, done.Fingerprint, certificateHash(newer))
						competed = true
					}
					checked = true
					return true
				})
			}
			changed, err := withNativeRenewalProof(ctx, path, "owned.test", pinned, publish)
			if changed || err == nil || errors.Is(err, ErrNativeACMEApprovalChanged) || !competed || m.id != originalID || m.leaf != originalLeaf || m.last != originalDigest {
				t.Fatal("stale activation or false convergence", changed, competed, err)
			}
			// No disk rollback; only an independent operator reload can
			// select the already-installed C in this fixture.
			if changed, err := m.Reload(); !changed || err != nil || m.leaf != sha256.Sum256(newer) {
				t.Fatal("newer disk deployment lost", err)
			}
		})
	}
	assertV2ManagementTLS := func() {
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		defer l.Close()
		_, port, e := net.SplitHostPort(l.Addr().String())
		if e != nil {
			t.Fatal(e)
		}
		m, _, recoveryErr, startErr := LoadNativeManagementTLSWithRecovery(ctx, tlsPath, "https://owned.test:"+port, path)
		if recoveryErr != nil || startErr != nil || m == nil {
			t.Fatal("native management cold load failed", recoveryErr, startErr)
		}
		defer m.Close()
		handshake := make(chan error, 1)
		go func() {
			c, e := tls.NewListener(l, m.TLSConfig()).Accept()
			if e != nil {
				handshake <- e
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(3 * time.Second))
			handshake <- c.(*tls.Conn).Handshake()
		}()
		roots := x509.NewCertPool()
		roots.AddCert(ca)
		c, e := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp4", l.Addr().String(), &tls.Config{RootCAs: roots, ServerName: "owned.test", MinVersion: tls.VersionTLS12})
		if e != nil {
			t.Fatal(e)
		}
		state := c.ConnectionState()
		c.Close()
		if e = <-handshake; e != nil {
			t.Fatal(e)
		}
		if state.DidResume || len(state.PeerCertificates) == 0 || !bytes.Equal(state.PeerCertificates[0].Raw, der) {
			t.Fatal("fresh TLS connection did not serve the precise recovered DER")
		}
	}
	assertV2ManagementTLS()
	assertV2ManagementTLS()
	if binary := os.Getenv("HAPPY_RESUMED_RENEWAL_WITNESS_BINARY"); binary != "" {
		assertPackagedResumedACME(t, binary, path, tlsInput, ca, der)
	}
	manifest["expiresAt"] = expires.Add(-time.Minute)
	writeManifest(t)
	if ok, e := withNativeRenewalProof(ctx, path, "owned.test", pinned, activate); ok || !errors.Is(e, ErrNativeACMEApprovalChanged) || activated != 1 {
		t.Fatal("changed manifest remained approved", e, activated)
	}
}

func assertPackagedResumedACME(t *testing.T, binary, manifest string, firstTLS []byte, root *x509.Certificate, renewed []byte) {
	t.Helper()
	base := t.TempDir()
	if e := os.Chmod(base, 0700); e != nil {
		t.Fatal(e)
	}
	data := filepath.Join(base, "data")
	if e := os.Mkdir(data, 0700); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(base, "management.json")
	if e := os.WriteFile(path, firstTLS, 0600); e != nil {
		t.Fatal(e)
	}
	policy, e := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned installed ACME fixture","license":"CC0","entries":["known synthetic rejected phrase"]}`))
	if e != nil {
		t.Fatal(e)
	}
	enroll, e := OpenLocalIdentity(filepath.Join(data, "state.json"), policy)
	if e != nil {
		t.Fatal(e)
	}
	plan, e := enroll.Preview(LocalIdentityDraft{Operation: "initialize", Username: "fixture-operator", DisplayName: "Fixture operator"}, "local synthetic native recovery password")
	if e == nil {
		_, e = enroll.Execute(plan.ID, true)
	}
	enroll.Close()
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	// The two starts use the same installed binary and state, without any
	// signer/protocol flags or CA running.
	for run := 0; run < 2; run++ {
		func() {
			l, e := net.Listen("tcp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			addr := l.Addr().String()
			_, port, e := net.SplitHostPort(addr)
			if e != nil {
				l.Close()
				t.Fatal(e)
			}
			l.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, binary, "--data="+data, "--listen="+addr,
				"--management-origin=https://owned.test:"+port, "--management-tls-input="+path, "--management-acme-recover="+manifest)
			log, e := os.Create(filepath.Join(base, "process.log"))
			if e != nil {
				t.Fatal(e)
			}
			defer log.Close()
			cmd.Stdout, cmd.Stderr = log, log
			if e = cmd.Start(); e != nil {
				t.Fatal(e)
			}
			exited := make(chan error, 1)
			go func() { exited <- cmd.Wait() }()
			stopped := false
			defer func() {
				if !stopped {
					_ = cmd.Process.Signal(os.Interrupt)
					select {
					case <-exited:
					case <-time.After(time.Second):
						cancel()
						<-exited
					}
				}
			}()
			for {
				select {
				case e := <-exited:
					stopped = true
					t.Fatalf("installed Happy exited before HTTPS run %d: %v", run, e)
				case <-ctx.Done():
					t.Fatalf("installed Happy did not start HTTPS run %d", run)
				default:
				}
				c, e := tls.DialWithDialer(&net.Dialer{Timeout: 200 * time.Millisecond}, "tcp4", addr, &tls.Config{ServerName: "owned.test", RootCAs: roots, MinVersion: tls.VersionTLS12})
				if e != nil {
					time.Sleep(30 * time.Millisecond)
					continue
				}
				s := c.ConnectionState()
				c.Close()
				if s.DidResume || len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 || !bytes.Equal(s.PeerCertificates[0].Raw, renewed) {
					t.Fatalf("installed Happy served a wrong management leaf in run %d", run)
				}
				break
			}
		}()
	}
}

type reviewedNativeResumedStatus struct {
	exact acmeissuer.ResumedOrderReadApproval
}

func (a reviewedNativeResumedStatus) CheckResumedOrderRead(_ context.Context, r acmeissuer.ResumedOrderReadApproval) error {
	if r != a.exact {
		return acmeissuer.ErrDenied
	}
	return nil
}
