package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"runtime"
	"time"

	"happy.local/happy/internal/acmeissuer"
)

// NativeACMEResumedCertificatePolicy separately authorizes retrieval of one
// exact certificate candidate. The extra URL is required and a status-only
// policy cannot be used in its place.
type NativeACMEResumedCertificatePolicy struct {
	NativeACMEResumedStatusPolicy
	CertificateURL  string                            `json:"certificateUrl"`
	ManagementStage *NativeACMEResumedManagementStage `json:"managementStage,omitempty"`
}

// NativeACMEResumedManagementStage fixes a single native management input and
// its local origin. Retrieval and installation are distinct approval modes.
type NativeACMEResumedManagementStage struct {
	Origin string `json:"origin"`
	Input  string `json:"input"`
}

type nativeResumedCertificateApproval struct {
	status nativeResumedStatusApproval
	exact  acmeissuer.ResumedCertificateReadApproval
}

func (a nativeResumedCertificateApproval) CheckResumedCertificateRead(ctx context.Context, got acmeissuer.ResumedCertificateReadApproval) error {
	if got != a.exact {
		return acmeissuer.ErrDenied
	}
	return a.status.CheckResumedOrderRead(ctx, a.status.approve)
}

// FetchNativeACMEResumedCertificate returns a public chain candidate, never a
// deployment proof. It leaves the previous issued record and interrupted
// renewal journal unchanged and consumes a separate, fixed read audit slot.
func FetchNativeACMEResumedCertificate(parent context.Context, path string) (acmeissuer.Result, error) {
	return recoverNativeACMEResumedCertificate(parent, path, false)
}

// StageNativeACMEResumedManagementCertificate recovers only the exact finalized
// order and atomically stages its public chain alongside the existing local
// TLS key. A successful return does not assert the listener has reloaded.
func StageNativeACMEResumedManagementCertificate(parent context.Context, path string) (string, error) {
	result, err := recoverNativeACMEResumedCertificate(parent, path, true)
	return result.Fingerprint, err
}

func recoverNativeACMEResumedCertificate(parent context.Context, path string, stage bool) (acmeissuer.Result, error) {
	denied := func() (acmeissuer.Result, error) { return acmeissuer.Result{}, fail("acme_resumed_certificate_denied") }
	if runtime.GOOS != "linux" || parent == nil || parent.Err() != nil || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return denied()
	}
	ctx, cancel := context.WithTimeout(parent, 12*time.Second)
	defer cancel()
	raw, err := readLocalPrivateInput(path, nativeACMERecoveryLimit)
	defer clear(raw)
	var p NativeACMEResumedCertificatePolicy
	if err != nil || !acmeRecoveryCanonical(raw, &p) || !p.valid() || p.CertificateURL == "" || len(p.CertificateURL) > 2048 || stage != (p.ManagementStage != nil) {
		return denied()
	}
	status := nativeResumedStatusApproval{path: path, pinned: sha256.Sum256(raw), approve: p.Approval, expires: p.ExpiresAt}
	exact := acmeissuer.ResumedCertificateReadApproval{ID: p.Approval.ID, Renewal: p.Approval.Renewal,
		JournalSHA256: p.Approval.JournalSHA256, CertificateURL: p.CertificateURL}
	authority := nativeResumedCertificateApproval{status: status, exact: exact}
	if authority.CheckResumedCertificateRead(ctx, exact) != nil {
		return denied()
	}
	var baseline [32]byte
	if stage {
		baseline, err = confirmNativeACMEStageBaseline(ctx, p)
		if err != nil || authority.CheckResumedCertificateRead(ctx, exact) != nil {
			return denied()
		}
	}
	var candidate acmeissuer.Result
	err = p.withVaults(ctx, func(prior *ACMEIssueLedger, current *ACMEVaultRecoveryStore) error {
		original, e := prior.Result(ctx)
		if e != nil || len(original.Chain) == 0 || original.Fingerprint != exact.Renewal.PreviousFingerprint {
			return acmeissuer.ErrDenied
		}
		signer, opts, e := prepareNativeResumedRead(ctx, prior, current, p.Host, p.Approval, status, 12*time.Second, p.CertificateURL)
		if e != nil {
			return e
		}
		candidate, e = acmeissuer.FetchResumedOrderCertificate(ctx, acmeissuer.ResumedCertificateReadOptions{
			Predecessor: opts.Predecessor, Journal: opts.Journal, Audit: opts.Audit, AccountKey: signer,
			PreviousLeaf: original.Chain[0], Approval: exact, Authority: authority, Timeout: opts.Timeout, BeforeCertificateRead: signer.enableCertificate,
		})
		return e
	})
	if err != nil || authority.CheckResumedCertificateRead(ctx, exact) != nil {
		return denied()
	}
	if stage {
		fresh, err := confirmNativeACMEStageBaseline(ctx, p)
		if err != nil || fresh != baseline {
			return denied()
		}
		if err := stageRecoveredManagementCertificate(p.ManagementStage.Origin, p.ManagementStage.Input, exact.Renewal.PreviousFingerprint, candidate, func(current [32]byte) bool {
			return current == baseline && authority.CheckResumedCertificateRead(ctx, exact) == nil
		}); err != nil {
			if errors.Is(err, errACMEStageDurabilityUnknown) {
				return acmeissuer.Result{}, err
			}
			return denied()
		}
		return acmeissuer.Result{Fingerprint: candidate.Fingerprint}, nil
	}
	return candidate, nil
}

var errACMEStageDurabilityUnknown = errors.New("acme_resumed_stage_durability_unknown")

func confirmNativeACMEStageBaseline(ctx context.Context, p NativeACMEResumedCertificatePolicy) ([32]byte, error) {
	var empty [32]byte
	t := p.ManagementStage
	if t == nil {
		return empty, acmeissuer.ErrDenied
	}
	u, want, err := tlsConfirmInputs(ctx, t.Origin, t.Input, p.Approval.Renewal.PreviousFingerprint)
	if err != nil || u.Hostname() != p.Host || !acmeRecoveryHash(p.Approval.Renewal.NextLeafSPKI) {
		return empty, acmeissuer.ErrDenied
	}
	raw, err := readLocalPrivateInput(t.Input, 96<<10)
	defer clear(raw)
	if err != nil {
		return empty, acmeissuer.ErrDenied
	}
	_, key, chain, err := managementTLSMaterial(raw, u.Hostname())
	clear(key)
	if err != nil || sha256.Sum256(chain[0].Raw) != want {
		return empty, acmeissuer.ErrDenied
	}
	spki := sha256.Sum256(chain[0].RawSubjectPublicKeyInfo)
	if hex.EncodeToString(spki[:]) != p.Approval.Renewal.NextLeafSPKI {
		return empty, acmeissuer.ErrDenied
	}
	now := time.Now()
	w := observedCertificateRenewalWindow(chain[0], now)
	if w == nil || w.Status != "due" {
		return empty, acmeissuer.ErrDenied
	}
	if _, _, err = managementTLSChain(chain, u.Hostname(), now); err != nil {
		return empty, acmeissuer.ErrDenied
	}
	if err = confirmLoopbackManagementLeaf(ctx, u, chain[len(chain)-1], want); err != nil {
		return empty, acmeissuer.ErrDenied
	}
	return sha256.Sum256(raw), nil
}
