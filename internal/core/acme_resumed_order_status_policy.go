package core

import (
	"context"
	"crypto/sha256"
	"path/filepath"
	"runtime"
	"time"

	"happy.local/happy/internal/acmeissuer"
)

// NativeACMEResumedStatusPolicy grants one read of a fixed observed order. Both
// inputs name separately enrolled private vaults, not inline keys. This
// policy is distinct from approval to issue, renew or deploy certificates.
type NativeACMEResumedStatusPolicy struct {
	Version     int                                 `json:"version"`
	Host        string                              `json:"host"`
	Binding     ACMEVaultBinding                    `json:"binding"`
	Approval    acmeissuer.ResumedOrderReadApproval `json:"approval"`
	ExpiresAt   time.Time                           `json:"expiresAt"`
	Predecessor NativeACMERenewalStoreRef           `json:"predecessor"`
	Renewal     NativeACMERenewalStoreRef           `json:"renewal"`
}

type nativeResumedStatusApproval struct {
	path    string
	pinned  [32]byte
	approve acmeissuer.ResumedOrderReadApproval
	expires time.Time
}

func (a nativeResumedStatusApproval) CheckResumedOrderRead(ctx context.Context, approval acmeissuer.ResumedOrderReadApproval) error {
	if ctx == nil || ctx.Err() != nil || approval != a.approve || !time.Now().Before(a.expires) {
		return acmeissuer.ErrDenied
	}
	raw, err := readLocalPrivateInput(a.path, nativeACMERecoveryLimit)
	defer clear(raw)
	if err != nil || sha256.Sum256(raw) != a.pinned || ctx.Err() != nil || !time.Now().Before(a.expires) {
		return acmeissuer.ErrDenied
	}
	return nil
}

// InspectNativeACMEResumedOrderStatus is a deliberate local operator action,
// never daemon startup. It permits one signed status read of an exact known
// order on its original selected issuer and writes only a separate audit.
func InspectNativeACMEResumedOrderStatus(ctx context.Context, path string) (acmeissuer.RecoveryObservation, error) {
	denied := func() (acmeissuer.RecoveryObservation, error) {
		return acmeissuer.RecoveryObservation{}, fail("acme_resumed_status_denied")
	}
	if runtime.GOOS != "linux" || ctx == nil || ctx.Err() != nil || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return denied()
	}
	raw, err := readLocalPrivateInput(path, nativeACMERecoveryLimit)
	defer clear(raw)
	var p NativeACMEResumedStatusPolicy
	if err != nil || !acmeRecoveryCanonical(raw, &p) || !p.valid() {
		return denied()
	}
	admit := nativeResumedStatusApproval{path: path, pinned: sha256.Sum256(raw), approve: p.Approval, expires: p.ExpiresAt}
	if admit.CheckResumedOrderRead(ctx, p.Approval) != nil {
		return denied()
	}
	var out acmeissuer.RecoveryObservation
	err = p.withVaults(ctx, func(prior *ACMEIssueLedger, next *ACMEVaultRecoveryStore) error {
		var e error
		out, e = inspectNativeResumedACMEOrder(ctx, prior, next, p.Host, p.Approval, admit, 12*time.Second)
		return e
	})
	if err != nil || admit.CheckResumedOrderRead(ctx, p.Approval) != nil {
		return denied()
	}
	return out, nil
}

func (p NativeACMEResumedStatusPolicy) valid() bool {
	if p.Version != 1 || !nativeACMERecoveryCurrent(p.ExpiresAt, time.Now()) ||
		p.Host == "" || len(p.Host) > 253 || !acmeRecoveryToken(p.Binding.Owner) || p.Binding.Epoch == 0 ||
		p.Binding.Owner != p.Approval.Renewal.Binding.Owner || !acmeRecoveryToken(p.Approval.ID) ||
		!acmeRecoveryHash(p.Approval.JournalSHA256) {
		return false
	}
	vaults, masters, installs := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, ref := range []NativeACMERenewalStoreRef{p.Predecessor, p.Renewal} {
		if !filepath.IsAbs(ref.Vault) || filepath.Clean(ref.Vault) != ref.Vault ||
			!filepath.IsAbs(ref.Master) || filepath.Clean(ref.Master) != ref.Master ||
			!acmeRecoveryToken(ref.Installation) || vaults[ref.Vault] || masters[ref.Master] || installs[ref.Installation] {
			return false
		}
		vaults[ref.Vault], masters[ref.Master], installs[ref.Installation] = true, true, true
	}
	return true
}

func (p NativeACMEResumedStatusPolicy) withVaults(ctx context.Context, run func(*ACMEIssueLedger, *ACMEVaultRecoveryStore) error) error {
	open := func(ref NativeACMERenewalStoreRef) (*ACMEVault, *ACMEVaultRecoveryStore, error) {
		v, err := OpenACMEVault(ref.Vault, ref.Master, p.Binding)
		if err != nil {
			return nil, nil, err
		}
		st, err := v.RecoveryStore(p.Binding, ref.Installation)
		if err != nil {
			v.Close()
			return nil, nil, err
		}
		return v, st, nil
	}
	old, oldStore, err := open(p.Predecessor)
	if err != nil {
		return err
	}
	defer old.Close()
	prior, err := OpenACMEIssueLedger(ctx, oldStore)
	if err != nil {
		return err
	}
	next, nextStore, err := open(p.Renewal)
	if err != nil {
		return err
	}
	defer next.Close()
	return run(prior, nextStore)
}
