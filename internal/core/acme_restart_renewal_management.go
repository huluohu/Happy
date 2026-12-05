package core

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"sync/atomic"
	"time"

	"happy.local/happy/internal/acmeissuer"
)

// The component binds a due-only issuer to an authenticated old receipt, an
// independent encrypted attempt journal and the currently configured
// management TLS generation. It does not mint a signer, owner authority,
// scheduling or ingress. The caller must supply those separately verified
// scopes; in particular a reopened sealed vault remains read-only.
type nativeResumedACMEManagement struct {
	controller *acmeissuer.Controller
	tls        *ManagementTLS
	previous   string
	schedule   nativeACMESchedule
	approval   acmeissuer.RenewalResumeApproval
	lifetime   context.Context
	cancel     context.CancelFunc
	scheduled  atomic.Bool
}

func (*nativeResumedACMEManagement) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[private ACME management renewal controller]")
}

type acmeRestartHistoryView struct {
	prior          *ACMEIssueLedger
	seal           restartRenewalSeal
	host           string
	readOnlyStatus bool
}

func (r acmeRestartHistoryView) snapshot(ctx context.Context) ([]byte, [][]byte, error) {
	const unavailable = "acme_restart_renewal_predecessor"
	v, err := r.prior.acquire(ctx)
	if err != nil {
		return nil, nil, fail(unavailable)
	}
	defer r.prior.release(v)
	payload, _, env, h, result, err := r.prior.snapshot(v)
	defer clearACMERecovery(&payload)
	a := r.seal.Approval
	if err != nil || result == nil || acmeIssuePhase(h) != "issued" ||
		len(env.Origin.Intent.Names) != 1 || env.Origin.Intent.Names[0] != r.host ||
		env.Origin.Intent.ID != a.PreviousID || env.HistorySHA256 != a.HistorySHA256 ||
		result.Fingerprint != a.PreviousFingerprint || !r.readOnlyStatus && result.LeafSPKI != a.NextLeafSPKI || acmeManagementHash(env.Origin) != r.seal.OriginSHA256 ||
		len(result.Chain) == 0 || v.checkStore() != nil || acmeIssueReadLive(ctx, v) != nil {
		return nil, nil, fail(unavailable)
	}
	raw := payload.Branches[a.PreviousID]
	if len(raw) == 0 || acmeVaultHash(raw) != a.HistorySHA256 {
		return nil, nil, fail(unavailable)
	}
	chain := make([][]byte, len(result.Chain))
	for i, der := range result.Chain {
		chain[i] = append([]byte(nil), der...)
	}
	return append([]byte(nil), raw...), chain, nil
}

func (r acmeRestartHistoryView) Load(ctx context.Context, id string) ([]byte, error) {
	if id != r.seal.Approval.PreviousID {
		return nil, fail("acme_restart_renewal_predecessor")
	}
	raw, _, err := r.snapshot(ctx)
	return raw, err
}

type acmeRestartManagementGate struct {
	parent   acmeissuer.Authority
	tls      *ManagementTLS
	expected [32]byte
}

func (a acmeRestartManagementGate) live() bool {
	m := a.tls
	if m == nil || m.source == "" || m.approvedLeaf != nil {
		return false
	}
	m.reloadMu.Lock()
	defer m.reloadMu.Unlock()
	m.mu.RLock()
	defer m.mu.RUnlock()
	return !m.closed && m.leaf == a.expected && time.Now().Before(m.expiry)
}

func (a acmeRestartManagementGate) Check(ctx context.Context, intent acmeissuer.Intent) error {
	if ctx == nil || ctx.Err() != nil || !a.live() || a.parent == nil ||
		a.parent.Check(ctx, intent) != nil || !a.live() || ctx.Err() != nil {
		return acmeissuer.ErrDenied
	}
	return nil
}

func openNativeResumedACMEManagement(ctx context.Context, prior *ACMEIssueLedger, next *ACMEVaultRecoveryStore, m *ManagementTLS, o acmeissuer.Options, approval acmeissuer.RenewalResumeApproval) (*nativeResumedACMEManagement, error) {
	return openNativeResumedACMEManagementWithWrite(ctx, prior, next, m, o, approval, nil)
}

func openNativeResumedACMEManagementWithWrite(ctx context.Context, prior *ACMEIssueLedger, next *ACMEVaultRecoveryStore, m *ManagementTLS, o acmeissuer.Options, approval acmeissuer.RenewalResumeApproval, native *nativeRenewalWriteAdmission) (*nativeResumedACMEManagement, error) {
	if o.Journal != nil || o.Authority == nil || !acmeRecoveryHash(approval.PreviousFingerprint) || m == nil {
		return nil, acmeissuer.ErrDenied
	}
	leaf, _ := hex.DecodeString(approval.PreviousFingerprint)
	gate := acmeRestartManagementGate{parent: o.Authority, tls: m, expected: [32]byte(leaf)}
	if !gate.live() {
		return nil, acmeissuer.ErrDenied
	}
	journal, err := openRestartACMERenewalJournal(ctx, prior, next, approval)
	if err != nil {
		return nil, err
	}
	if native != nil {
		if !journal.writer || native.seal != journal.seal || native.branch != journal.branch || native.check == nil || !native.check(ctx) {
			return nil, acmeissuer.ErrDenied
		}
		journal.nativeWrite = native
	}
	reader := acmeRestartHistoryView{prior: prior, seal: journal.seal, host: m.host}
	_, chain, err := reader.snapshot(ctx)
	if err != nil {
		return nil, err
	}
	if len(chain) == 0 {
		return nil, acmeissuer.ErrDenied
	}
	cert, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return nil, acmeissuer.ErrDenied
	}
	window := observedCertificateRenewalWindow(cert, time.Now())
	if window == nil || !window.StartsAt.Before(cert.NotAfter) {
		return nil, acmeissuer.ErrDenied
	}
	o.Authority, o.Journal = gate, journal
	c, err := acmeissuer.NewResumedRenewal(ctx, o, reader, chain, approval)
	if err != nil {
		return nil, err
	}
	lifetime, cancel := context.WithCancel(context.Background())
	return &nativeResumedACMEManagement{
		controller: c, tls: m, previous: approval.PreviousFingerprint,
		schedule: nativeACMESchedule{due: window.StartsAt, expiry: cert.NotAfter.UTC()},
		approval: approval, lifetime: lifetime, cancel: cancel,
	}, nil
}

func (r *nativeResumedACMEManagement) Close() {
	if r != nil && r.controller != nil {
		if r.cancel != nil {
			r.cancel()
		}
		r.controller.Close()
	}
}

// RunWhenDue is the bounded, single-attempt scheduling entry for an already
// admitted native controller. Canceled or unsuccessful runs are not repeated.
// The underlying issuer still verifies the request, key, lease and store
// during every effect; a timer cannot grant those capabilities.
func (r *nativeResumedACMEManagement) RunWhenDue(ctx context.Context, request acmeissuer.Request, approvedUntil time.Time) (bool, error) {
	if ctx == nil || ctx.Err() != nil || r == nil || r.controller == nil || r.lifetime == nil || r.lifetime.Err() != nil ||
		!time.Now().Before(approvedUntil) || !r.schedule.due.Before(approvedUntil) ||
		request.ID != r.approval.ID || request.Binding != r.approval.Binding || request.PreviousFingerprint != r.previous ||
		len(request.Names) != 1 || request.Names[0] != r.tls.host || request.LeafKey == nil ||
		acmeVaultSPKI(request.LeafKey.Public()) != r.approval.NextLeafSPKI || ctx.Err() != nil ||
		!r.scheduled.CompareAndSwap(false, true) {
		return false, acmeissuer.ErrDenied
	}
	request.Names = append([]string(nil), request.Names...)
	leaf, _ := hex.DecodeString(r.previous)
	gate := acmeRestartManagementGate{tls: r.tls, expected: [32]byte(leaf)}
	deadline := minACMETimestamp(approvedUntil, r.schedule.expiry)
	owned, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	stop := context.AfterFunc(r.lifetime, cancel)
	defer stop()
	return r.schedule.run(owned, approvedUntil, time.Now, waitNativeACMESchedule, func() bool {
		return r.lifetime.Err() == nil && gate.live()
	}, func(due context.Context) (bool, error) {
		return r.Try(due, request)
	})
}

func minACMETimestamp(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func (r *nativeResumedACMEManagement) Try(ctx context.Context, request acmeissuer.Request) (bool, error) {
	return r.try(ctx, request, nil)
}
func (r *nativeResumedACMEManagement) try(ctx context.Context, request acmeissuer.Request, allowPublication func() bool) (bool, error) {
	if ctx == nil || ctx.Err() != nil || r == nil || r.controller == nil {
		return false, acmeissuer.ErrDenied
	}
	leaf, _ := hex.DecodeString(r.previous)
	if !(acmeRestartManagementGate{tls: r.tls, expected: [32]byte(leaf)}).live() {
		return false, acmeissuer.ErrDenied
	}
	proof, err := r.controller.RenewVerifiedWhenDue(ctx, request)
	if err != nil {
		return false, err
	}
	if ctx.Err() != nil {
		return false, acmeissuer.ErrDenied
	}
	return r.tls.activateVerifiedRenewal(r.previous, proof, allowPublication)
}

// restoreNativeResumedACMEProof reads the completed successor and its sealed
// predecessor without constructing a signer, broker, writer, or CA client.
// Management TLS retains its exact existing key. An authenticated original
// issuer trust set is the only trust used for the committed successor.
func restoreNativeResumedACMEProof(ctx context.Context, prior *ACMEIssueLedger, next *ACMEVaultRecoveryStore, host string, approval acmeissuer.RenewalResumeApproval, authority acmeissuer.Authority) (acmeissuer.VerifiedRenewal, error) {
	denied := func() (acmeissuer.VerifiedRenewal, error) {
		return acmeissuer.VerifiedRenewal{}, acmeissuer.ErrDenied
	}
	j, err := openRestartACMERenewalJournal(ctx, prior, next, approval)
	if err != nil || j.writer {
		return denied()
	}
	view := acmeRestartHistoryView{prior: prior, seal: j.seal, host: host}
	raw, previous, err := view.snapshot(ctx)
	if err != nil || len(previous) == 0 {
		return denied()
	}
	h, err := acmeissuer.DecodeRecoveryHistory(raw)
	trusted := h.Origin.IssuerCertificates
	if err != nil || len(trusted) == 0 || len(trusted) > 8 || acmeManagementHash(trusted) != h.Origin.IssuerTrust {
		return denied()
	}
	roots := x509.NewCertPool()
	seen := make(map[string]bool, len(trusted))
	for _, der := range trusted {
		if len(der) == 0 || len(der) > 16<<10 || seen[string(der)] {
			return denied()
		}
		cert, parse := x509.ParseCertificate(der)
		if parse != nil {
			return denied()
		}
		seen[string(der)] = true
		roots.AddCert(cert)
	}
	expected := h.Origin.Intent
	expected.ID, expected.Binding, expected.Purpose = approval.ID, approval.Binding, "renew"
	expected.PreviousFingerprint, expected.LeafSPKI = approval.PreviousFingerprint, approval.NextLeafSPKI
	if acmeManagementHash(expected) != j.seal.IntentSHA256 {
		return denied()
	}
	proof, err := acmeissuer.RestoreVerifiedRenewal(ctx, j, authority, expected, roots)
	if err != nil {
		return acmeissuer.VerifiedRenewal{}, err
	}
	replacement, ok := proof.ReplacementFor(approval.PreviousFingerprint)
	if !ok {
		return denied()
	}
	earlier, a := x509.ParseCertificate(previous[0])
	later, b := x509.ParseCertificate(replacement.Chain[0])
	if a != nil || b != nil || !later.NotAfter.After(earlier.NotAfter) {
		return denied()
	}
	if _, err = view.Load(ctx, approval.PreviousID); err != nil {
		return denied()
	}
	if _, err = j.Load(ctx); err != nil || ctx.Err() != nil {
		return denied()
	}
	return proof, nil
}
