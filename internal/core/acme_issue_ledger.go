package core

import (
	"context"
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/acmeissuer"
	"io"
	"reflect"
)

// Native storage adapter, not a formal management approval or execution grant.
// No signer, arbitrary path/writer/callback or restart unlock is exported.
type ACMEIssueLedger struct{ data *acmeIssueLedgerData }
type acmeIssueLedgerData struct {
	freshGrantClaimed bool // one-use grant admission; protected by the vault mutex
	store             *ACMEVaultRecoveryStore
	head              string // pinned fixed ledger head; access only under the vault mutex
	owned             bool   // set only by this exact handle's acknowledged ClaimFresh
	originPin         string
	recordPin         []acmeissuer.Record
	historyPin        []acmeissuer.RecoveryCheckpoint
	historySeen       bool
	resultPin         string
}

func (ACMEIssueLedger) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[private ACME issuance ledger]")
}
func (*acmeIssueLedgerData) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[private ACME issuance ledger]")
}
func (ACMEIssueLedger) MarshalJSON() ([]byte, error) {
	return []byte(`"[private ACME issuance ledger]"`), nil
}

func OpenACMEIssueLedger(ctx context.Context, s *ACMEVaultRecoveryStore) (*ACMEIssueLedger, error) {
	if s == nil || s.vault == nil {
		return nil, fail("acme_issue_unavailable")
	}
	l := &ACMEIssueLedger{&acmeIssueLedgerData{store: s, head: acmeVaultHash(nil)}}
	v, e := l.acquire(ctx)
	if e != nil {
		return nil, e
	}
	defer l.release(v)
	p, _, e := v.recoveryRead()
	defer clearACMERecovery(&p)
	if e != nil {
		v.fence()
		return nil, e
	}
	if raw := p.Branches[acmeIssueLedgerBranch]; raw != nil {
		env, h, _, validation := l.decodeSnapshot(p)
		if validation != nil {
			v.fence()
			return nil, validation
		}
		l.data.originPin = acmeManagementHash(env.Origin)
		l.data.recordPin = env.Records
		l.data.historySeen = env.HistorySHA256 != acmeVaultHash(nil)
		l.data.historyPin = h.Steps
		l.data.resultPin = env.ResultSHA256
		l.data.head = acmeVaultHash(raw)
	}
	if e := acmeIssueReadLive(ctx, v); e != nil {
		return nil, e
	}
	return l, nil
}
func (l *ACMEIssueLedger) acquire(ctx context.Context) (*ACMEVault, error) {
	if ctx == nil || ctx.Err() != nil || l == nil || l.data == nil {
		return nil, fail("acme_issue_cancelled")
	}
	s := l.data.store
	v := s.vault
	if e := v.begin(); e != nil {
		return nil, e
	}
	v.mu.Lock()
	bad := func(e error) (*ACMEVault, error) { v.mu.Unlock(); v.wg.Done(); return nil, e }
	if s.binding != v.binding || s.installation != v.header.RecoveryInstallation {
		return bad(fail("acme_issue_binding"))
	}
	if ctx.Err() != nil {
		return bad(fail("acme_issue_cancelled"))
	}
	if e := acmeIssueReadLive(ctx, v); e != nil {
		return bad(e)
	}
	if e := v.checkStore(); e != nil {
		v.fence()
		return bad(e)
	}
	return v, nil
}

// Same finite read-publication boundary as the native Store.Load contract.
// Close/Revoke publish closed under life before waiting for admitted readers.
func acmeIssueReadLive(ctx context.Context, v *ACMEVault) error {
	v.life.Lock()
	stopped := v.closed || v.fenced
	v.life.Unlock()
	if stopped || ctx.Err() != nil {
		return fail("acme_issue_closed")
	}
	return nil
}
func (l *ACMEIssueLedger) release(v *ACMEVault) { v.mu.Unlock(); v.wg.Done() }
func (l *ACMEIssueLedger) originNative(o acmeissuer.RecoveryOrigin) bool {
	v := l.data.store.vault
	if !acmeIssueOriginValid(o) || o.Owner.Installation != l.data.store.installation || o.Owner.Vault != v.header.ID || o.Owner.OwnerID != v.binding.Owner || o.Owner.Epoch != v.binding.Epoch {
		return false
	}
	p, e := v.decrypt()
	defer clearACMEPayload(&p)
	if e != nil {
		return false
	}
	account, leaf := false, false
	for _, item := range p.Items {
		r := item.Ref
		if r.ID == o.AccountRef && r.Purpose == "account" && r.SPKI == o.Intent.AccountSPKI {
			account = true
		}
		if r.ID == o.LeafRef && r.Purpose == "leaf" && r.SPKI == o.Intent.LeafSPKI {
			leaf = true
		}
	}
	return account && leaf
}
func (l *ACMEIssueLedger) decodeSnapshot(p acmeRecoveryPayload) (acmeIssueEnvelope, acmeissuer.RecoveryHistory, *ACMEIssueResult, error) {
	var h acmeissuer.RecoveryHistory
	var result *ACMEIssueResult
	e, err := acmeIssueDecodeEnvelope(p.Branches[acmeIssueLedgerBranch])
	if err != nil || !l.originNative(e.Origin) {
		return e, h, nil, fail("acme_issue_ledger_invalid")
	}
	for key := range p.Branches {
		if key != acmeIssueLedgerBranch && key != e.Origin.Intent.ID && key != acmeIssueResultBranch(e.Origin.Intent.ID) {
			return e, h, nil, fail("acme_issue_namespace_changed")
		}
	}
	raw := p.Branches[e.Origin.Intent.ID]
	if acmeVaultHash(raw) != e.HistorySHA256 {
		return e, h, nil, fail("acme_issue_history_changed")
	}
	if raw != nil {
		h, err = acmeIssueHistory(raw, e.Origin)
		if err != nil || len(e.Records) == 0 {
			return e, h, nil, fail("acme_issue_history_invalid")
		}
	}
	for n, r := range e.Records {
		if !acmeIssueRecordValid(r, e.Origin, h, n == 0) {
			return e, h, nil, fail("acme_issue_journal_invalid")
		}
	}
	raw = p.Branches[acmeIssueResultBranch(e.Origin.Intent.ID)]
	if acmeVaultHash(raw) != e.ResultSHA256 {
		return e, h, nil, fail("acme_issue_result_changed")
	}
	if raw != nil {
		var r ACMEIssueResult
		if !acmeRecoveryCanonical(raw, &r) || !acmeIssueResultShape(r, e.Origin) || len(e.Records) != 2 || e.Records[1].Phase != "issued" || e.Records[1].Fingerprint != r.Fingerprint {
			return e, h, nil, fail("acme_issue_result_invalid")
		}
		result = &r
	}
	return e, h, result, nil
}
func (l *ACMEIssueLedger) snapshot(v *ACMEVault) (acmeRecoveryPayload, uint64, acmeIssueEnvelope, acmeissuer.RecoveryHistory, *ACMEIssueResult, error) {
	p, rev, e := v.recoveryRead()
	var env acmeIssueEnvelope
	var h acmeissuer.RecoveryHistory
	if e != nil {
		v.fence()
		return p, rev, env, h, nil, e
	}
	ledger, exists := p.Branches[acmeIssueLedgerBranch]
	if !exists && l.data.head == acmeVaultHash(nil) {
		// Absence before this handle ever observed a ledger is a known state,
		// not authenticated-data corruption and never an empty Journal shim.
		code := "acme_issue_claim_required"
		if len(p.Branches) != 0 {
			code = "acme_issue_not_fresh"
		}
		return p, rev, env, h, nil, fail(code)
	}
	if acmeVaultHash(ledger) != l.data.head {
		// Validate the actual authenticated snapshot before distinguishing a
		// legitimate old read pin from corruption. A reader cannot rebase its
		// head or revoke another handle's acknowledged native write cycle.
		current, currentHistory, _, validation := l.decodeSnapshot(p)
		if validation != nil {
			v.fence()
			return p, rev, env, h, nil, validation
		}
		if !l.legitimateAdvance(current, currentHistory) {
			v.fence()
			return p, rev, env, h, nil, fail("acme_issue_origin_changed")
		}
		if !l.data.owned {
			return p, rev, env, h, nil, fail("acme_issue_stale")
		}
		v.fence()
		return p, rev, env, h, nil, fail("acme_issue_head_changed")
	}
	env, h, r, e := l.decodeSnapshot(p)
	if e != nil {
		v.fence()
	}
	return p, rev, env, h, r, e
}

// A stale read is harmless only for a fully validated forward progression of
// the same observed origin/records/history/result. This never changes the pin.
func (l *ACMEIssueLedger) legitimateAdvance(e acmeIssueEnvelope, h acmeissuer.RecoveryHistory) bool {
	d := l.data
	if d.originPin == "" {
		return true
	} // This factory observed no ledger at all.
	if acmeManagementHash(e.Origin) != d.originPin || len(e.Records) < len(d.recordPin) || !reflect.DeepEqual(e.Records[:len(d.recordPin)], d.recordPin) {
		return false
	}
	if d.historySeen && (e.HistorySHA256 == acmeVaultHash(nil) || len(h.Steps) < len(d.historyPin) || !reflect.DeepEqual(h.Steps[:len(d.historyPin)], d.historyPin)) {
		return false
	}
	return d.resultPin == acmeVaultHash(nil) || e.ResultSHA256 == d.resultPin
}
func (l *ACMEIssueLedger) commit(ctx context.Context, v *ACMEVault, p acmeRecoveryPayload, rev uint64, env acmeIssueEnvelope) error {
	if !l.data.owned || !v.recoveryActive {
		return fail("acme_issue_claim_required")
	}
	if rev == ^uint64(0) {
		return fail("acme_issue_capacity")
	}
	raw, e := json.Marshal(env)
	if e != nil || len(raw) > 256<<10 {
		return fail("acme_issue_capacity")
	}
	p.Branches[acmeIssueLedgerBranch] = raw
	encoded, e := v.recoveryEncrypt(p, rev+1)
	if e != nil {
		v.fence()
		return fail("acme_issue_unknown")
	}
	if ctx.Err() != nil {
		return fail("acme_issue_cancelled")
	}
	if e = v.recoveryCommit(encoded); e != nil {
		v.fence()
		return fail("acme_issue_unknown")
	}
	v.life.Lock()
	closed := v.closed || v.fenced
	v.life.Unlock()
	if closed || ctx.Err() != nil {
		v.fence()
		return fail("acme_issue_unknown")
	}
	l.data.head = acmeVaultHash(raw)
	return nil
}

// Explicit native write. Reservation is not an original Journal Record. The
// actual Records array is empty until the recorded issuer saves its real intent.
func (l *ACMEIssueLedger) ClaimFresh(ctx context.Context, o acmeissuer.RecoveryOrigin) error {
	raw, e := json.Marshal(o)
	if e != nil {
		return fail("acme_issue_binding")
	}
	o, e = acmeissuer.DecodeRecoveryOrigin(raw)
	if e != nil {
		return fail("acme_issue_binding")
	}
	v, e := l.acquire(ctx)
	if e != nil {
		return e
	}
	defer l.release(v)
	if !v.recoveryActive {
		return fail("acme_recovery_restart_locked")
	}
	if l.data.owned || !l.originNative(o) {
		return fail("acme_issue_binding")
	}
	p, rev, e := v.recoveryRead()
	defer clearACMERecovery(&p)
	if e != nil {
		v.fence()
		return e
	}
	if len(p.Branches) != 0 {
		return fail("acme_issue_not_fresh")
	}
	env := acmeIssueEnvelope{Version: 1, Origin: o, Records: []acmeissuer.Record{}, HistorySHA256: acmeVaultHash(nil), ResultSHA256: acmeVaultHash(nil)}
	l.data.owned = true
	if e = l.commit(ctx, v, p, rev, env); e != nil {
		l.data.owned = false
		return e
	}
	return nil
}

type acmeIssueJournal struct{ ledger *ACMEIssueLedger }
type acmeIssueHistoryStore struct{ ledger *ACMEIssueLedger }

func (acmeIssueJournal) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[private ACME original journal]")
}
func (acmeIssueHistoryStore) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[private ACME original history]")
}
func (l *ACMEIssueLedger) Journal() acmeissuer.Journal            { return acmeIssueJournal{l} }
func (l *ACMEIssueLedger) HistoryStore() acmeissuer.RecoveryStore { return acmeIssueHistoryStore{l} }
func (j acmeIssueJournal) Load(ctx context.Context) ([]acmeissuer.Record, error) {
	l := j.ledger
	v, e := l.acquire(ctx)
	if e != nil {
		return nil, e
	}
	defer l.release(v)
	p, _, env, _, _, e := l.snapshot(v)
	defer clearACMERecovery(&p)
	if e != nil {
		return nil, e
	}
	out := make([]acmeissuer.Record, len(env.Records))
	copy(out, env.Records)
	if e := acmeIssueReadLive(ctx, v); e != nil {
		return nil, e
	}
	return out, nil
}
func (j acmeIssueJournal) Save(ctx context.Context, r acmeissuer.Record) error {
	l := j.ledger
	v, e := l.acquire(ctx)
	if e != nil {
		return e
	}
	defer l.release(v)
	if !l.data.owned || !v.recoveryActive {
		return fail("acme_issue_claim_required")
	}
	p, rev, env, h, _, e := l.snapshot(v)
	defer clearACMERecovery(&p)
	if e != nil {
		return e
	}
	if len(env.Records) >= 2 || !acmeIssueRecordValid(r, env.Origin, h, len(env.Records) == 0) {
		return fail("acme_issue_journal_invalid")
	}
	env.Records = append(env.Records, r)
	return l.commit(ctx, v, p, rev, env)
}
func (s acmeIssueHistoryStore) Load(ctx context.Context, branch string) ([]byte, error) {
	l := s.ledger
	v, e := l.acquire(ctx)
	if e != nil {
		return nil, e
	}
	defer l.release(v)
	p, _, env, _, _, e := l.snapshot(v)
	defer clearACMERecovery(&p)
	if e != nil {
		return nil, e
	}
	if branch != env.Origin.Intent.ID {
		return nil, fail("acme_issue_binding")
	}
	if e := acmeIssueReadLive(ctx, v); e != nil {
		return nil, e
	}
	return append([]byte(nil), p.Branches[branch]...), nil
}
func (s acmeIssueHistoryStore) CompareAndSwap(ctx context.Context, branch, expected string, next []byte) error {
	if !validWOLHex(expected, 64) || len(next) == 0 || len(next) > 256<<10 {
		return fail("acme_issue_binding")
	}
	next = append([]byte(nil), next...)
	defer clear(next)
	l := s.ledger
	v, e := l.acquire(ctx)
	if e != nil {
		return e
	}
	defer l.release(v)
	if !l.data.owned || !v.recoveryActive {
		return fail("acme_issue_claim_required")
	}
	p, rev, env, old, _, e := l.snapshot(v)
	defer clearACMERecovery(&p)
	if e != nil {
		return e
	}
	if branch != env.Origin.Intent.ID || len(env.Records) == 0 || env.HistorySHA256 != expected {
		return fail("acme_issue_binding")
	}
	h, e := acmeIssueHistory(next, env.Origin)
	if e != nil {
		return e
	}
	previous := p.Branches[branch]
	if previous == nil {
		if len(h.Steps) != 0 {
			return fail("acme_issue_history_invalid")
		}
	} else if len(h.Steps) != len(old.Steps)+1 || !reflect.DeepEqual(h.Steps[:len(old.Steps)], old.Steps) {
		return fail("acme_issue_history_invalid")
	}
	// Once the original Journal is terminal, no late history append is admitted.
	if len(env.Records) > 1 {
		return fail("acme_issue_journal_invalid")
	}
	p.Branches[branch] = next
	env.HistorySHA256 = acmeVaultHash(next)
	return l.commit(ctx, v, p, rev, env)
}
func (l *ACMEIssueLedger) CommitResult(ctx context.Context, r ACMEIssueResult) error {
	// Copy/canonicalize before validation so caller mutation cannot change bytes.
	raw, e := json.Marshal(r)
	if e != nil || len(raw) > 128<<10 {
		return fail("acme_issue_result_invalid")
	}
	var copy ACMEIssueResult
	if !acmeRecoveryCanonical(raw, &copy) {
		return fail("acme_issue_result_invalid")
	}
	r = copy
	v, e := l.acquire(ctx)
	if e != nil {
		return e
	}
	defer l.release(v)
	if !l.data.owned || !v.recoveryActive {
		return fail("acme_issue_claim_required")
	}
	p, rev, env, h, existing, e := l.snapshot(v)
	defer clearACMERecovery(&p)
	if e != nil {
		return e
	}
	if existing != nil || len(env.Records) != 2 || env.Records[1].Phase != "issued" || env.Records[1].Fingerprint != r.Fingerprint || acmeIssuePhase(h) != "issued" || !acmeIssueResultShape(r, env.Origin) || acmeissuer.ValidateRecoveryResultChain(env.Origin, r.Chain) != nil {
		return fail("acme_issue_result_invalid")
	}
	p.Branches[acmeIssueResultBranch(env.Origin.Intent.ID)] = raw
	env.ResultSHA256 = acmeVaultHash(raw)
	return l.commit(ctx, v, p, rev, env)
}
func (l *ACMEIssueLedger) Result(ctx context.Context) (ACMEIssueResult, error) {
	v, e := l.acquire(ctx)
	if e != nil {
		return ACMEIssueResult{}, e
	}
	defer l.release(v)
	p, _, env, _, r, e := l.snapshot(v)
	defer clearACMERecovery(&p)
	if e != nil {
		return ACMEIssueResult{}, e
	}
	if r == nil || acmeissuer.ValidateRecoveryResultChain(env.Origin, r.Chain) != nil {
		return ACMEIssueResult{}, fail("acme_issue_result_unavailable")
	}
	if e := acmeIssueReadLive(ctx, v); e != nil {
		return ACMEIssueResult{}, e
	}
	// Decoding creates a fresh private byte graph; no internal array is returned.
	return *r, nil
}

// Compile-time contracts, not effectful protocol construction.
var _ acmeissuer.Journal = acmeIssueJournal{}
var _ acmeissuer.RecoveryStore = acmeIssueHistoryStore{}
