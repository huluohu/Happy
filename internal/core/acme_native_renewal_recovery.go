package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"runtime"
	"time"

	"happy.local/happy/internal/acmeissuer"
	"happy.local/happy/internal/managementorigin"
)

const nativeACMERecoveryLimit = 64 << 10

// NativeACMERenewalRecovery is an OS-owner-only, one-intent recovery
// manifest. It contains no signing key and does not grant protocol effects.
type NativeACMERenewalRecovery struct {
	Version      int               `json:"version"`
	Vault        string            `json:"vault"`
	Master       string            `json:"master"`
	Binding      ACMEVaultBinding  `json:"binding"`
	Installation string            `json:"installation"`
	FirstID      string            `json:"firstId"`
	Intent       acmeissuer.Intent `json:"intent"`
	IssuerRoots  [][]byte          `json:"issuerRoots"`
	ExpiresAt    time.Time         `json:"expiresAt"`
}

// NativeACMERenewalStoreRef names an existing owner-private native vault and
// its master-input path. Passphrases and key bytes do not belong in a manifest.
type NativeACMERenewalStoreRef struct {
	Vault        string `json:"vault"`
	Master       string `json:"master"`
	Installation string `json:"installation"`
}

// NativeResumedACMERenewalRecovery v2 names the immutable original issuance
// vault and the distinct encrypted attempt vault. It can only publish an
// existing committed certificate, never initiate an ACME request.
type NativeResumedACMERenewalRecovery struct {
	Version     int                              `json:"version"`
	Predecessor NativeACMERenewalStoreRef        `json:"predecessor"`
	Renewal     NativeACMERenewalStoreRef        `json:"renewal"`
	Binding     ACMEVaultBinding                 `json:"binding"`
	Intent      acmeissuer.Intent                `json:"intent"`
	Approval    acmeissuer.RenewalResumeApproval `json:"approval"`
	ExpiresAt   time.Time                        `json:"expiresAt"`
}

func nativeACMERecoveryVersion(raw []byte) int {
	var kind struct {
		Version int `json:"version"`
	}
	if json.Unmarshal(raw, &kind) != nil {
		return 0
	}
	return kind.Version
}

func nativeACMERecoveryCurrent(expires, now time.Time) bool {
	return expires.After(now) && !expires.After(now.Add(24*time.Hour))
}

func decodeNativeResumedACMERecovery(raw []byte, now time.Time) (NativeResumedACMERenewalRecovery, bool) {
	var p NativeResumedACMERenewalRecovery
	if !acmeRecoveryCanonical(raw, &p) || p.Version != 2 || !nativeACMERecoveryCurrent(p.ExpiresAt, now) {
		return p, false
	}
	old, next, i, a := p.Predecessor, p.Renewal, p.Intent, p.Approval
	valid := func(r NativeACMERenewalStoreRef) bool {
		return filepath.IsAbs(r.Vault) && filepath.Clean(r.Vault) == r.Vault &&
			filepath.IsAbs(r.Master) && filepath.Clean(r.Master) == r.Master && acmeRecoveryToken(r.Installation)
	}
	return p, valid(old) && valid(next) && old.Vault != next.Vault && old.Master != next.Master &&
		old.Installation != next.Installation && acmeRecoveryToken(p.Binding.Owner) &&
		p.Binding.Epoch != 0 && p.Binding.Owner == i.Binding.Owner && i.Purpose == "renew" &&
		len(i.Names) == 1 && i.ID == a.ID && i.Binding == a.Binding &&
		i.LeafSPKI == a.NextLeafSPKI && i.PreviousFingerprint == a.PreviousFingerprint &&
		acmeRecoveryToken(a.PreviousID) && a.PreviousID != a.ID && acmeRecoveryHash(a.HistorySHA256)
}

// ErrNativeACMEApprovalChanged is terminal for an already-running watcher.
var ErrNativeACMEApprovalChanged = errors.New("acme_native_approval_changed")

// NativeACMERenewalWatch pins exactly one owner-private policy at startup.
// It gives no access to a signer and never contacts the CA.
type NativeACMERenewalWatch struct {
	path    string
	digest  [32]byte
	expires time.Time
}

func PinNativeACMERenewalWatch(path string) (*NativeACMERenewalWatch, error) {
	if runtime.GOOS != "linux" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrNativeACMEApprovalChanged
	}
	raw, e := readLocalPrivateInput(path, nativeACMERecoveryLimit)
	defer clear(raw)
	if e != nil {
		return nil, ErrNativeACMEApprovalChanged
	}
	now := time.Now()
	var expires time.Time
	switch nativeACMERecoveryVersion(raw) {
	case 1:
		var p NativeACMERenewalRecovery
		if !acmeRecoveryCanonical(raw, &p) || p.Intent.Purpose != "renew" || !nativeACMERecoveryCurrent(p.ExpiresAt, now) {
			return nil, ErrNativeACMEApprovalChanged
		}
		expires = p.ExpiresAt
	case 2:
		p, ok := decodeNativeResumedACMERecovery(raw, now)
		if !ok {
			return nil, ErrNativeACMEApprovalChanged
		}
		expires = p.ExpiresAt
	default:
		return nil, ErrNativeACMEApprovalChanged
	}
	return &NativeACMERenewalWatch{path: path, digest: sha256.Sum256(raw), expires: expires}, nil
}

func (w *NativeACMERenewalWatch) Load(ctx context.Context, tlsPath, origin string) (*ManagementTLS, bool, error, error) {
	if w == nil {
		return nil, false, nil, ErrNativeACMEApprovalChanged
	}
	return loadNativeManagementTLSWithRecovery(ctx, tlsPath, origin, w.path, w)
}

func (w *NativeACMERenewalWatch) Try(ctx context.Context, tls *ManagementTLS) (bool, error) {
	if w == nil || tls == nil || tls.source == "" {
		return false, ErrNativeACMEApprovalChanged
	}
	return withNativeRenewalProof(ctx, w.path, tls.host, w, tls.ActivateVerifiedRenewal)
}

type nativeACMERecoveryApproval struct {
	path    string
	binding [32]byte
	intent  []byte
	expires time.Time
}

func (a nativeACMERecoveryApproval) Check(ctx context.Context, got acmeissuer.Intent) error {
	if ctx == nil || ctx.Err() != nil || !time.Now().Before(a.expires) {
		return acmeissuer.ErrDenied
	}
	canonical, e := json.Marshal(got)
	if e != nil || !bytes.Equal(canonical, a.intent) {
		return acmeissuer.ErrDenied
	}
	raw, e := readLocalPrivateInput(a.path, nativeACMERecoveryLimit)
	defer clear(raw)
	if e != nil || sha256.Sum256(raw) != a.binding || ctx.Err() != nil || !time.Now().Before(a.expires) {
		return acmeissuer.ErrDenied
	}
	return nil
}

// RestoreNativeManagementRenewal reads one sealed, already-issued order and
// publishes its proven result through the existing TLS predecessor gate. Do
// not call an issuer, open a signer, or write the recovery journal here.
func RestoreNativeManagementRenewal(ctx context.Context, manifestPath string, tls *ManagementTLS) (bool, error) {
	if tls == nil || tls.source == "" {
		return false, fail("acme_native_recovery_denied")
	}
	return withNativeRenewalProof(ctx, manifestPath, tls.host, nil, tls.ActivateVerifiedRenewal)
}

// LoadNativeManagementTLSWithRecovery never initializes a listener with an
// expired predecessor. The cold branch only accepts the verified replacement
// from a sealed receipt and reloads its exact fingerprint.
func LoadNativeManagementTLSWithRecovery(ctx context.Context, path, origin, manifest string) (*ManagementTLS, bool, error, error) {
	return loadNativeManagementTLSWithRecovery(ctx, path, origin, manifest, nil)
}

func loadNativeManagementTLSWithRecovery(ctx context.Context, path, origin, manifest string, pinned *NativeACMERenewalWatch) (m *ManagementTLS, applied bool, recoveryErr, startupErr error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, false, nil, fail("management_tls_reload_input")
	}
	u, err := managementorigin.Parse(origin)
	if err != nil {
		return nil, false, nil, fail("management_tls_invalid")
	}
	m, startupErr = LoadReloadableManagementTLS(path, origin)
	if startupErr == nil {
		applied, recoveryErr = withNativeRenewalProof(ctx, manifest, m.host, pinned, m.ActivateVerifiedRenewal)
		return
	}
	var next string
	applied, recoveryErr = withNativeRenewalProof(ctx, manifest, u.Hostname(), pinned, func(previous string, proof acmeissuer.VerifiedRenewal) (bool, error) {
		result, ok := proof.ReplacementFor(previous)
		if !ok {
			return false, fail("acme_native_recovery_denied")
		}
		next = result.Fingerprint
		return stageVerifiedColdManagementRenewal(origin, path, previous, proof)
	})
	if recoveryErr != nil {
		return nil, false, recoveryErr, startupErr
	}
	m, startupErr = LoadReloadableManagementTLS(path, origin)
	if startupErr != nil {
		return nil, false, recoveryErr, startupErr
	}
	if hex.EncodeToString(m.leaf[:]) != next {
		m.Close()
		return nil, false, nil, fail("acme_native_recovery_leaf")
	}
	return
}

func withNativeRenewalProof(ctx context.Context, manifestPath, host string, pinned *NativeACMERenewalWatch, activate func(string, acmeissuer.VerifiedRenewal) (bool, error)) (bool, error) {
	denied := func() (bool, error) { return false, fail("acme_native_recovery_denied") }
	if runtime.GOOS != "linux" || !filepath.IsAbs(manifestPath) || filepath.Clean(manifestPath) != manifestPath ||
		ctx == nil || ctx.Err() != nil || host == "" {
		return denied()
	}
	raw, e := readLocalPrivateInput(manifestPath, nativeACMERecoveryLimit)
	defer clear(raw)
	now := time.Now()
	fingerprint := sha256.Sum256(raw)
	if pinned != nil && (e != nil || fingerprint != pinned.digest || !now.Before(pinned.expires)) {
		return false, ErrNativeACMEApprovalChanged
	}
	if e != nil {
		return denied()
	}
	if nativeACMERecoveryVersion(raw) == 2 {
		p, ok := decodeNativeResumedACMERecovery(raw, now)
		if !ok || p.Intent.Names[0] != host {
			return denied()
		}
		return withNativeResumedRenewalProof(ctx, manifestPath, fingerprint, pinned != nil, p, activate)
	}
	var p NativeACMERenewalRecovery
	if !acmeRecoveryCanonical(raw, &p) || p.Version != 1 || !p.ExpiresAt.After(now) || p.ExpiresAt.After(now.Add(24*time.Hour)) ||
		p.Binding.Owner != p.Intent.Binding.Owner || p.Intent.Purpose != "renew" ||
		len(p.Intent.Names) != 1 || p.Intent.Names[0] != host || len(p.IssuerRoots) == 0 || len(p.IssuerRoots) > 3 {
		return denied()
	}
	roots := x509.NewCertPool()
	for _, der := range p.IssuerRoots {
		ca, e := x509.ParseCertificate(der)
		if e != nil || len(der) > 16<<10 || !ca.IsCA || ca.CheckSignatureFrom(ca) != nil {
			return denied()
		}
		roots.AddCert(ca)
	}
	intent, e := json.Marshal(p.Intent)
	if e != nil {
		return denied()
	}
	approval := nativeACMERecoveryApproval{path: manifestPath, binding: fingerprint, intent: intent, expires: p.ExpiresAt}
	if approval.Check(ctx, p.Intent) != nil {
		return denied()
	}
	vault, e := OpenACMEVault(p.Vault, p.Master, p.Binding)
	if e != nil {
		return denied()
	}
	defer vault.Close()
	store, e := vault.RecoveryStore(p.Binding, p.Installation)
	if e != nil {
		return denied()
	}
	journal, e := openACMERenewalJournal(ctx, store, acmeRenewalJournalBinding{Binding: p.Intent.Binding, FirstID: p.FirstID, RenewalID: p.Intent.ID})
	if e != nil || journal.writer {
		return denied()
	}
	receipt, e := acmeissuer.RestoreVerifiedRenewal(ctx, journal, approval, p.Intent, roots)
	if approval.Check(ctx, p.Intent) != nil {
		if pinned != nil && ctx.Err() == nil {
			return false, ErrNativeACMEApprovalChanged
		}
		return denied()
	}
	if e != nil {
		return denied()
	}
	return activate(p.Intent.PreviousFingerprint, receipt)
}

func withNativeResumedRenewalProof(ctx context.Context, path string, manifestSHA [32]byte, pinned bool, p NativeResumedACMERenewalRecovery, activate func(string, acmeissuer.VerifiedRenewal) (bool, error)) (bool, error) {
	denied := func() (bool, error) { return false, fail("acme_native_recovery_denied") }
	intent, err := json.Marshal(p.Intent)
	if err != nil {
		return denied()
	}
	approval := nativeACMERecoveryApproval{path: path, binding: manifestSHA, intent: intent, expires: p.ExpiresAt}
	if approval.Check(ctx, p.Intent) != nil {
		return denied()
	}
	prior, store, closeStores, err := openNativeResumedRenewalStores(ctx, p)
	if err != nil {
		return denied()
	}
	defer closeStores()
	proof, err := restoreNativeResumedACMEProof(ctx, prior, store, p.Intent.Names[0], p.Approval, approval)
	if approval.Check(ctx, p.Intent) != nil {
		if pinned && ctx.Err() == nil {
			return false, ErrNativeACMEApprovalChanged
		}
		return denied()
	}
	if err != nil {
		return denied()
	}
	return activate(p.Intent.PreviousFingerprint, proof)
}

// Opens only already-enrolled stores. The second store is read-only even if
// the owning process held writer admission before shutting down.
func openNativeResumedRenewalStores(ctx context.Context, p NativeResumedACMERenewalRecovery) (*ACMEIssueLedger, *ACMEVaultRecoveryStore, func(), error) {
	return openNativeResumedRenewalStoresWith(ctx, p, OpenACMEVault)
}

func openNativeResumedRenewalOutcomeStores(ctx context.Context, p NativeResumedACMERenewalRecovery) (*ACMEIssueLedger, *ACMEVaultRecoveryStore, func(), error) {
	return openNativeResumedRenewalStoresWith(ctx, p, openACMEVaultForOutcome)
}

func openNativeResumedRenewalStoresWith(ctx context.Context, p NativeResumedACMERenewalRecovery, open func(string, string, ACMEVaultBinding) (*ACMEVault, error)) (*ACMEIssueLedger, *ACMEVaultRecoveryStore, func(), error) {
	old, err := open(p.Predecessor.Vault, p.Predecessor.Master, p.Binding)
	if err != nil {
		return nil, nil, nil, err
	}
	os, err := old.RecoveryStore(p.Binding, p.Predecessor.Installation)
	if err != nil {
		old.Close()
		return nil, nil, nil, err
	}
	prior, err := OpenACMEIssueLedger(ctx, os)
	if err != nil {
		old.Close()
		return nil, nil, nil, err
	}
	next, err := open(p.Renewal.Vault, p.Renewal.Master, p.Binding)
	if err != nil {
		old.Close()
		return nil, nil, nil, err
	}
	closeStores := func() { next.Close(); old.Close() }
	store, err := next.RecoveryStore(p.Binding, p.Renewal.Installation)
	if err != nil {
		closeStores()
		return nil, nil, nil, err
	}
	return prior, store, closeStores, nil
}
