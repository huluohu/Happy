package core

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"time"

	"happy.local/happy/internal/acmeissuer"
)

// V3 selects exactly two windows and no additional account, key, root, store,
// host, or endpoint. The second predecessor is derived from the sealed first
// result; it is never an operator supplied certificate fingerprint.
type nativeRollingACMEPolicy struct {
	Version  int                              `json:"version"`
	First    NativeResumedACMERenewalRecovery `json:"first"`
	SecondID string                           `json:"secondId"`
}

type nativeRollingACMEState struct {
	first, second           *acmeRestartRenewalJournal
	firstProof, secondProof acmeissuer.VerifiedRenewal
	view                    acmeRestartHistoryView
	secondIntent            acmeissuer.Intent
	secondApproval          acmeissuer.RenewalResumeApproval
	secondAuthority         nativeACMERecoveryApproval
	hasSecondResult         bool
}

func (a *NativeAutoACMERenewal) rollingState(ctx context.Context, prior *ACMEIssueLedger, next *ACMEVaultRecoveryStore, host string) (nativeRollingACMEState, error) {
	var s nativeRollingACMEState
	p := a.policy
	if a.secondID == "" || len(p.Intent.Names) != 1 || p.Intent.Names[0] != host || a.authority.Check(ctx, p.Intent) != nil {
		return s, acmeissuer.ErrDenied
	}
	j, e := openRestartACMERenewalJournal(ctx, prior, next, p.Approval)
	if e != nil {
		return s, e
	}
	s.first = j
	rows, e := j.Load(ctx)
	if e != nil {
		return s, e
	}
	if len(rows) == 0 || rows[len(rows)-1].Phase != "issued" {
		return s, nil
	}
	s.view = acmeRestartHistoryView{prior: prior, seal: j.seal, host: host}
	raw, chain, e := s.view.snapshot(ctx)
	if e != nil || len(chain) == 0 {
		return s, acmeissuer.ErrDenied
	}
	h, e := acmeissuer.DecodeRecoveryHistory(raw)
	clear(raw)
	if e != nil {
		return s, e
	}
	roots := x509.NewCertPool()
	for _, der := range h.Origin.IssuerCertificates {
		c, e := x509.ParseCertificate(der)
		if e != nil {
			return s, e
		}
		roots.AddCert(c)
	}
	applied, e := acmeissuer.RestoreArchivedRenewal(ctx, j, a.authority, p.Intent, roots)
	if e != nil {
		return s, e
	}
	b, ok := applied.LinkFor(p.Approval.PreviousFingerprint)
	if !ok {
		return s, acmeissuer.ErrUnknown
	}
	ca, e1 := x509.ParseCertificate(chain[0])
	cb, e2 := x509.ParseCertificate(b.Chain[0])
	if e1 != nil || e2 != nil || !cb.NotAfter.After(ca.NotAfter) {
		return s, acmeissuer.ErrDenied
	}
	s.firstProof = applied
	approval := p.Approval
	approval.ID, approval.PreviousFingerprint = a.secondID, b.Fingerprint
	approval.Binding.Revision++
	intent := p.Intent
	intent.ID, intent.PreviousFingerprint, intent.Binding = approval.ID, approval.PreviousFingerprint, approval.Binding
	q := a.authority
	q.intent, e = json.Marshal(intent)
	if e != nil {
		return s, e
	}
	s.secondIntent, s.secondApproval, s.secondAuthority = intent, approval, q
	secondOrigin := acmeManagementHash(struct {
		Origin     string
		Generation int
	}{j.seal.OriginSHA256, 2})
	js := restartRenewalSeal{Version: 1, OriginSHA256: secondOrigin, IntentSHA256: acmeManagementHash(intent), Approval: approval}
	// Stable branch by enrollment, not by an editable new approval ID or time.
	j2 := &acmeRestartRenewalJournal{store: next, seal: js, origin: j.origin, priorOrder: rows[len(rows)-1].OrderURL,
		nonceURL: j.nonceURL, accountURL: j.accountURL, earlierOrder: j.priorOrder, branch: "restart-renewal-v1-" + secondOrigin}
	raw, data, e := j2.read(ctx)
	if e != nil {
		return s, e
	}
	j2.head, j2.writer = acmeVaultHash(raw), len(raw) == 0
	s.second = j2
	if len(data) > 0 && data[len(data)-1].Phase == "issued" {
		proof, e := acmeissuer.RestoreVerifiedRenewal(ctx, j2, q, intent, roots)
		if e != nil {
			return s, e
		}
		final, ok := proof.ReplacementFor(b.Fingerprint)
		if !ok {
			return s, acmeissuer.ErrDenied
		}
		cc, e := x509.ParseCertificate(final.Chain[0])
		if e != nil || !cc.NotAfter.After(cb.NotAfter) {
			return s, acmeissuer.ErrDenied
		}
		s.secondProof, s.hasSecondResult = proof, true
	}
	return s, nil
}

func (a *NativeAutoACMERenewal) readRolling(ctx context.Context, host string) (nativeRollingACMEState, error) {
	prior, next, closeStores, e := openNativeResumedRenewalStores(ctx, a.policy)
	if e != nil {
		return nativeRollingACMEState{}, e
	}
	defer closeStores()
	return a.rollingState(ctx, prior, next, host)
}

func (a *NativeAutoACMERenewal) loadRolling(ctx context.Context, path, origin string) (m *ManagementTLS, applied bool, recoveryErr, startupErr error) {
	host := a.policy.Intent.Names[0]
	m, startupErr = LoadReloadableManagementTLS(path, origin)
	if startupErr == nil && m.host != host {
		m.Close()
		return nil, false, nil, acmeissuer.ErrDenied
	}
	state, e := a.readRolling(ctx, host)
	if e != nil {
		// Even when the serving leaf is still valid, the worker will not
		// dispatch if the chain records do not admit a new attempt.
		if a.authority.Check(ctx, a.policy.Intent) != nil && ctx.Err() == nil {
			if m != nil {
				m.Close()
			}
			return nil, false, ErrNativeACMEApprovalChanged, ErrNativeACMEApprovalChanged
		}
		return m, false, e, startupErr
	}
	if state.second == nil {
		return m, false, nil, startupErr
	}
	previous, proof := a.policy.Intent.PreviousFingerprint, state.firstProof
	authority, intent := a.authority, a.policy.Intent
	if state.hasSecondResult {
		previous, proof = state.secondIntent.PreviousFingerprint, state.secondProof
		authority, intent = state.secondAuthority, state.secondIntent
	}
	allowed := func() bool { return authority.Check(ctx, intent) == nil }
	result, ok := proof.ReplacementFor(previous)
	if !allowed() || !ok {
		return m, false, acmeissuer.ErrDenied, startupErr
	}
	if m != nil {
		if hex.EncodeToString(m.leaf[:]) == result.Fingerprint {
			return m, false, nil, nil
		}
		applied, recoveryErr = m.activateVerifiedRenewal(previous, proof, allowed)
		return
	}
	raw, e := readLocalPrivateInput(path, 96<<10)
	defer clear(raw)
	if e != nil {
		return m, false, e, startupErr
	}
	pin := sha256.Sum256(raw)
	applied, recoveryErr = stageAuthorizedColdManagementRenewal(origin, path, previous, proof, func(current [32]byte) bool {
		return current == pin && allowed()
	})
	if recoveryErr != nil {
		return
	}
	m, startupErr = LoadReloadableManagementTLS(path, origin)
	if startupErr == nil && (m == nil || !allowed() || hex.EncodeToString(m.leaf[:]) != result.Fingerprint) {
		if m != nil {
			m.Close()
		}
		return nil, false, acmeissuer.ErrDenied, acmeissuer.ErrDenied
	}
	return
}

func (a *NativeAutoACMERenewal) runRolling(ctx context.Context, m *ManagementTLS) (bool, error) {
	if ctx == nil || ctx.Err() != nil || m == nil {
		return false, acmeissuer.ErrDenied
	}
	s, e := a.readRolling(ctx, m.host)
	if e != nil {
		return false, e
	}
	changed := false
	if s.second == nil {
		if !s.first.writer {
			return false, acmeissuer.ErrUnknown
		}
		changed, e = a.runSingle(ctx, m)
		if e != nil {
			return changed, e
		}
		s, e = a.readRolling(ctx, m.host)
		if e != nil {
			return changed, e
		}
	}
	if s.hasSecondResult {
		return changed, nil
	}
	if s.second == nil || !s.second.writer {
		return changed, acmeissuer.ErrUnknown
	}
	b, ok := s.firstProof.ReplacementFor(a.policy.Intent.PreviousFingerprint)
	if !ok {
		return changed, acmeissuer.ErrDenied
	}
	d, _ := hex.DecodeString(b.Fingerprint)
	expected := [32]byte(d)
	gate := acmeRestartManagementGate{parent: s.secondAuthority, tls: m, expected: expected}
	i := s.secondIntent
	if gate.Check(ctx, i) != nil {
		return changed, acmeissuer.ErrDenied
	}
	bCert, e := x509.ParseCertificate(b.Chain[0])
	if e != nil {
		return changed, e
	}
	window := observedCertificateRenewalWindow(bCert, time.Now())
	if window == nil {
		return changed, acmeissuer.ErrDenied
	}
	wait := func(ctx context.Context, d time.Duration) error {
		return waitNativeACMESchedule(ctx, min(d, time.Second))
	}
	current := nativeACMESchedule{due: window.StartsAt, expiry: bCert.NotAfter.UTC()}
	second, e := current.run(ctx, a.policy.ExpiresAt, time.Now, wait, func() bool { return gate.Check(ctx, i) == nil }, func(due context.Context) (bool, error) {
		return a.renewGeneration(due, m, gate, expected, true)
	})
	return changed || second, e
}
