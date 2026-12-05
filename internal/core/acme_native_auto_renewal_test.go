package core

import (
	"context"
	"encoding/json"
	"happy.local/happy/internal/acmeissuer"
	"strings"
	"testing"
	"time"
)

func TestNativeAutoRenewalEffectBoundary(t *testing.T) {
	i := acmeissuer.Intent{ID: "one", Names: []string{"owned.test"}, DirectoryURL: "https://issuer.test:18443/directory"}
	e := acmeissuer.Effect{Kind: acmeissuer.EffectDispatch, Intent: i, Role: "order-create", Method: "POST", URL: "https://issuer.test:18443/new/order"}
	if !nativeAutoRenewalEffect(i, "https://issuer.test:18443/nonce", e) {
		t.Fatal("owned normal renewal effect denied")
	}
	for _, effect := range []acmeissuer.Effect{
		{Kind: acmeissuer.EffectDispatch, Intent: i, Role: "account-create", Method: "POST", URL: e.URL},
		{Kind: acmeissuer.EffectDispatch, Intent: i, Role: "order-create", Method: "POST", URL: "https://different.test:18443/new/order"},
		{Kind: acmeissuer.EffectDispatch, Intent: i, Role: "nonce", Method: "HEAD", URL: "https://issuer.test:18443/other"},
		{Kind: acmeissuer.EffectChallenge, Intent: i, Role: "http-01", Method: "GET", URL: "http://other.test/.well-known/acme-challenge/abcdefghijklmnopqrstuvwxyz"},
	} {
		if nativeAutoRenewalEffect(i, "https://issuer.test:18443/nonce", effect) {
			t.Fatal("unapproved role, host or endpoint accepted")
		}
	}
	for _, entry := range []string{"0.0.0.0:18480", "127.0.0.1:08080", "localhost:18480", "127.0.0.1:0"} {
		if validNativeAutoRenewalBind(entry) {
			t.Fatal("unapproved bind", entry)
		}
	}
	if !validNativeAutoRenewalBind("127.0.0.1:18480") {
		t.Fatal("owned fixture bind denied")
	}
}

func TestNativeAutoRenewalMissingPrivatePolicyNeverBinds(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if _, e := PinNativeAutoACMERenewal(t.TempDir()+"/missing.json", "127.0.0.1:18480"); e == nil || ctx.Err() != nil {
		t.Fatal("missing private policy did not fail closed")
	}
}

func TestNativeAutoRenewalReopenedStoreRemainsBranchScoped(t *testing.T) {
	ctx := t.Context()
	path, master, binding := acmeVaultFixture(t)
	v, err := CreateACMEVault(path, master, binding)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = v.EnableRecoveryStore(binding, "native-auto-tests"); err != nil {
		v.Close()
		t.Fatal(err)
	}
	v.Close()
	v, err = OpenACMEVault(path, master, binding)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	s, err := v.RecoveryStore(binding, "native-auto-tests")
	if err != nil {
		t.Fatal(err)
	}
	seal := restartRenewalSeal{Version: 1, OriginSHA256: strings.Repeat("a", 64), IntentSHA256: strings.Repeat("b", 64), Approval: acmeissuer.RenewalResumeApproval{ID: "renewal", Binding: acmeissuer.Binding{Owner: binding.Owner, Session: "test-owner", Revision: 2}}}
	branch := "restart-renewal-v1-" + seal.OriginSHA256
	row := restartRenewalEnvelope{Binding: seal, Records: []acmeissuer.Record{{Phase: "intent", ID: seal.Approval.ID, IntentSHA256: seal.IntentSHA256, Binding: seal.Approval.Binding}}}
	data, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	permit := &nativeRenewalWriteAdmission{branch: branch, seal: seal, check: func(context.Context) bool { calls++; return true }}
	empty := acmeVaultHash(nil)
	if err = s.CompareAndSwap(ctx, branch, empty, data); err == nil {
		t.Fatal("generic API wrote to a reopened vault")
	}
	if err = s.compareAndSwap(ctx, "different-branch", empty, data, permit); err == nil {
		t.Fatal("wrong branch was admitted")
	}
	permit.check = func(context.Context) bool { return false }
	if err = s.compareAndSwap(ctx, branch, empty, data, permit); err == nil {
		t.Fatal("withdrawn custody policy was accepted")
	}
	permit.check = func(context.Context) bool { calls++; return true }
	if err = s.compareAndSwap(ctx, branch, empty, data, permit); err != nil || calls < 2 {
		t.Fatal("explicit branch capability did not commit with recheck", err, calls)
	}
	if err = s.compareAndSwap(ctx, branch, empty, data, permit); err == nil {
		t.Fatal("stale initial write could be replayed")
	}
	row.Records[0].Phase = "failed"
	rewrite, _ := json.Marshal(row)
	if err = s.compareAndSwap(ctx, branch, acmeVaultHash(data), rewrite, permit); err == nil {
		t.Fatal("admitted scoped writer rewrote a durable attempt instead of appending")
	}
	if err = s.CompareAndSwap(ctx, "unrelated", empty, data); err == nil {
		t.Fatal("restricted write unlocked other vault namespaces")
	}
}

func TestNativeRollingPolicyPinsFirstScopeAndOnlyOneSecondID(t *testing.T) {
	p := NativeResumedACMERenewalRecovery{
		Version: 2, Predecessor: NativeACMERenewalStoreRef{Vault: "/owned/old", Master: "/owned/old.json", Installation: "old"},
		Renewal: NativeACMERenewalStoreRef{Vault: "/owned/next", Master: "/owned/next.json", Installation: "next"},
		Binding: ACMEVaultBinding{Owner: "owner", Epoch: 1}, ExpiresAt: time.Now().UTC().Add(time.Hour),
	}
	p.Approval = acmeissuer.RenewalResumeApproval{PreviousID: "enrollment", ID: "first", HistorySHA256: strings.Repeat("a", 64),
		PreviousFingerprint: strings.Repeat("b", 64), NextLeafSPKI: strings.Repeat("c", 64),
		Binding: acmeissuer.Binding{Owner: "owner", Session: "approved", Revision: 2}}
	p.Intent = acmeissuer.Intent{ID: p.Approval.ID, Purpose: "renew", Binding: p.Approval.Binding, Names: []string{"owned.test"},
		PreviousFingerprint: p.Approval.PreviousFingerprint, LeafSPKI: p.Approval.NextLeafSPKI}
	raw, e := json.Marshal(nativeRollingACMEPolicy{Version: 3, First: p, SecondID: "second"})
	if e != nil {
		t.Fatal(e)
	}
	if _, slot, ok := decodeNativeAutoRenewalPolicy(raw, time.Now()); !ok || slot != "second" {
		t.Fatal("valid bounded policy not recognized")
	}
	for _, candidate := range []string{
		strings.Replace(string(raw), `"secondId":"second"`, `"secondId":"first"`, 1),
		strings.Replace(string(raw), `"secondId":"second"`, `"secondId":"enrollment"`, 1),
		strings.Replace(string(raw), `"secondId":"second"`, `"secondId":"other/path"`, 1),
		strings.Replace(string(raw), `"secondId":"second"`, `"secondId":"second","newCA":"other"`, 1),
		strings.Replace(string(raw), `"version":3`, `"version":4`, 1),
	} {
		if _, _, ok := decodeNativeAutoRenewalPolicy([]byte(candidate), time.Now()); ok {
			t.Fatal("unapproved draft scope accepted")
		}
	}
}
