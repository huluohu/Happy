package core

import (
	"context"
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/acmeissuer"
	"io"
	"reflect"
	"time"
)

// Explicit new native format. A preview-only v1 input is never silently upgraded.
type freshRecordedInput struct {
	Version  int
	NonceURL string
	Native   acmeInstallationInput
}
type freshOwnerScope struct {
	Owner, Session, IdentityEpoch  string
	IdentityVersion, ConfigVersion uint64
	Expires                        time.Time
}
type freshIssueGrant struct{ data *freshGrantData }
type freshGrantData struct {
	origin                 acmeissuer.RecoveryOrigin
	native                 acmeInstallationInput
	scope                  freshOwnerScope
	account, leaf          ACMEVaultRef
	accountDER, leafDER    []byte
	ledger                 *ACMEIssueLedger
	source                 *freshOwnedSource
	sourceHash, generation string
}

func (freshIssueGrant) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[private fresh issuance grant]")
}
func (freshIssueGrant) MarshalJSON() ([]byte, error) {
	return []byte(`"[private fresh issuance grant]"`), nil
}
func openFreshRecordedInput(path string) (freshRecordedInput, error) {
	var out freshRecordedInput
	raw, e := readLocalPrivateInput(path, 128<<10)
	if e != nil {
		return out, e
	}
	defer clear(raw)
	if !acmeVaultCanonical(raw, &out) || out.Version != 2 {
		return freshRecordedInput{}, fail("acme_fresh_native_input")
	}
	return out, nil
}
func newFreshIssueGrant(ctx context.Context, l *ACMEIssueLedger, input freshRecordedInput, scope freshOwnerScope, source *freshOwnedSource) (*freshIssueGrant, error) {
	if ctx == nil || ctx.Err() != nil || l == nil || l.data == nil || source == nil || input.Version != 2 || input.Native.Version != 1 || len(input.Native.Leaves) != 1 || !validWOLHex(scope.IdentityEpoch, 64) || scope.IdentityVersion == 0 || scope.ConfigVersion == ^uint64(0) || scope.Owner == "" || scope.Session == "" || !time.Now().Before(scope.Expires) || !scope.Expires.Equal(source.admission.expires) {
		return nil, fail("acme_fresh_grant")
	}
	raw, e := json.Marshal(input)
	if e != nil {
		return nil, e
	}
	var copied freshRecordedInput
	if !acmeVaultCanonical(raw, &copied) {
		return nil, fail("acme_fresh_grant")
	}
	input = copied
	c := input.Native
	if !namePattern.MatchString(c.ID) || !namePattern.MatchString(c.IssuerID) || !namePattern.MatchString(c.AccountID) || c.SourceService != source.spec.Name || c.IdentityEpoch != scope.IdentityEpoch || c.Binding.Owner != scope.Owner || !acmeNativeURLs(c) {
		return nil, fail("acme_fresh_binding")
	}
	lease, e := source.admission.acquire(ctx, source.generation)
	if e != nil {
		return nil, e
	}
	defer lease.release()
	ctx = lease.ctx
	v := l.data.store.vault
	description, e := v.DescribeRefs(ctx, c.Binding, c.ID, c.Account, c.Leaves)
	if e != nil || description.LockState != "enrolled" {
		return nil, fail("acme_fresh_binding")
	}
	v, e = l.acquire(ctx)
	if e != nil {
		return nil, e
	}
	defer l.release(v)
	if !l.data.owned || !v.recoveryActive || l.data.freshGrantClaimed {
		return nil, fail("acme_fresh_claim_required")
	}
	payload, _, env, history, result, e := l.snapshot(v)
	defer clearACMERecovery(&payload)
	if e != nil {
		return nil, e
	}
	o := env.Origin
	tp, tok := acmeTrustManifest(c.TransportCertificates)
	ip, iok := acmeTrustManifest(c.IssuerCertificates)
	if len(env.Records) != 0 || len(history.Steps) != 0 || result != nil || !tok || !iok || tp != o.TransportTrust || ip != o.IssuerTrust || !reflect.DeepEqual(c.TransportCertificates, o.TransportCertificates) || !reflect.DeepEqual(c.IssuerCertificates, o.IssuerCertificates) || input.NonceURL != o.NonceURL || o.Intent.Purpose != "issue" || o.Intent.PreviousFingerprint != "" || len(o.Intent.Names) != 1 || o.Intent.Names[0] != source.dns || o.Intent.Binding != (acmeissuer.Binding{Owner: scope.Owner, Session: scope.Session, Revision: scope.ConfigVersion + 1}) || o.Intent.DirectoryURL != c.DirectoryURL || o.Intent.Address != c.Address || o.Intent.TermsURL != c.TermsURL || o.AccountRef != c.Account.ID || o.LeafRef != c.Leaves[0].ID || o.Intent.AccountSPKI != c.Account.SPKI || o.Intent.LeafSPKI != c.Leaves[0].SPKI || description.KeySnapshotRevision != v.header.Revision || o.Owner.Installation != c.ID || o.Owner.Vault != description.VaultID || o.Owner.OwnerID != c.Binding.Owner || o.Owner.Epoch != c.Binding.Epoch {
		return nil, fail("acme_fresh_binding")
	}
	if e = v.checkStore(); e != nil {
		v.fence()
		return nil, e
	}
	v.life.Lock()
	defer v.life.Unlock()
	if v.closed || v.fenced || ctx.Err() != nil {
		return nil, fail("acme_fresh_closed")
	}
	// Copied ledger wrappers share data. This final admission consumes the
	// exact acknowledged claim once; reopening never restores owned authority.
	l.data.freshGrantClaimed = true
	return &freshIssueGrant{&freshGrantData{origin: o, native: c, scope: scope, account: c.Account, leaf: c.Leaves[0], accountDER: description.Account.PublicDER, leafDER: description.Leaves[0].PublicDER, ledger: l, source: source, sourceHash: source.hash, generation: source.generation}}, nil
}
