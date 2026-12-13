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
	"sync/atomic"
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
	stopped atomic.Bool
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
	return withNativeRenewalProof(ctx, w.path, tls.host, w, tls.activateSealedNativeRecovery)
}

type nativeACMERecoveryApproval struct {
	path    string
	binding [32]byte
	intent  []byte
	expires time.Time
	watch   *NativeACMERenewalWatch
}

func (a nativeACMERecoveryApproval) revoked() error {
	if a.watch != nil {
		a.watch.stopped.Store(true)
		return ErrNativeACMEApprovalChanged
	}
	return acmeissuer.ErrDenied
}

func (a nativeACMERecoveryApproval) denied() (bool, error) {
	if a.watch != nil && a.watch.stopped.Load() {
		return false, ErrNativeACMEApprovalChanged
	}
	return false, fail("acme_native_recovery_denied")
}

func (a nativeACMERecoveryApproval) Check(ctx context.Context, got acmeissuer.Intent) error {
	if ctx == nil || ctx.Err() != nil {
		return acmeissuer.ErrDenied
	}
	if (a.watch != nil && a.watch.stopped.Load()) || !time.Now().Before(a.expires) {
		return a.revoked()
	}
	canonical, e := json.Marshal(got)
	if e != nil || !bytes.Equal(canonical, a.intent) {
		return acmeissuer.ErrDenied
	}
	raw, e := readLocalPrivateInput(a.path, nativeACMERecoveryLimit)
	defer clear(raw)
	if ctx.Err() != nil {
		return acmeissuer.ErrDenied
	}
	if e != nil || sha256.Sum256(raw) != a.binding || !time.Now().Before(a.expires) || (a.watch != nil && a.watch.stopped.Load()) {
		return a.revoked()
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
	return withNativeRenewalProof(ctx, manifestPath, tls.host, nil, tls.activateSealedNativeRecovery)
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
		applied, recoveryErr = readNativeRenewalProof(ctx, manifest, m.host, pinned, pinned == nil, m.activateSealedNativeRecovery)
		return
	}
	// A failed normal open is not an approval to overwrite a later input.
	raw, readErr := readLocalPrivateInput(path, 96<<10)
	pin := sha256.Sum256(raw)
	clear(raw)
	if readErr != nil {
		return nil, false, fail("acme_native_recovery_denied"), startupErr
	}
	var next string
	var stillApproved func() bool
	applied, recoveryErr = readNativeRenewalProof(ctx, manifest, u.Hostname(), pinned, pinned == nil, func(previous string, proof acmeissuer.VerifiedRenewal, allowed func() bool) (bool, error) {
		result, ok := proof.ReplacementFor(previous)
		if !ok {
			return false, fail("acme_native_recovery_denied")
		}
		next = result.Fingerprint
		stillApproved = allowed
		return stageAuthorizedColdManagementRenewal(origin, path, previous, proof, func(current [32]byte) bool {
			return current == pin && allowed()
		})
	})
	if recoveryErr != nil {
		return nil, false, recoveryErr, startupErr
	}
	m, startupErr = LoadReloadableManagementTLS(path, origin)
	if startupErr != nil {
		return nil, false, recoveryErr, startupErr
	}
	release := pinSealedManagementSource(path, m.last, stillApproved)
	if release == nil || hex.EncodeToString(m.leaf[:]) != next {
		if release != nil {
			release()
		}
		m.Close()
		if pinned != nil && pinned.stopped.Load() {
			return nil, false, ErrNativeACMEApprovalChanged, ErrNativeACMEApprovalChanged
		}
		return nil, false, nil, fail("acme_native_recovery_leaf")
	}
	release()
	return
}

// A sealed order proves issuance. Publication still requires this exact
// manifest to be current after the TLS temporary file has been synced.
type nativeRecoveryActivation func(string, acmeissuer.VerifiedRenewal, func() bool) (bool, error)

func activateNativeProof(ctx context.Context, approval nativeACMERecoveryApproval, intent acmeissuer.Intent, proof acmeissuer.VerifiedRenewal, activate nativeRecoveryActivation) (bool, error) {
	revoked := false
	allowed := func() bool {
		if !revoked && approval.Check(ctx, intent) != nil {
			revoked = true
		}
		return !revoked
	}
	changed, err := activate(intent.PreviousFingerprint, proof, allowed)
	if revoked {
		return approval.denied()
	}
	return changed, err
}

func withNativeRenewalProof(ctx context.Context, manifestPath, host string, pinned *NativeACMERenewalWatch, activate nativeRecoveryActivation) (bool, error) {
	return readNativeRenewalProof(ctx, manifestPath, host, pinned, false, activate)
}

// Only an explicit startup recovery may select a two-window policy. The
// runtime watcher and manual hot recovery remain single-policy operations.
func readNativeRenewalProof(ctx context.Context, manifestPath, host string, pinned *NativeACMERenewalWatch, startup bool, activate nativeRecoveryActivation) (bool, error) {
	denied := func() (bool, error) { return false, fail("acme_native_recovery_denied") }
	if runtime.GOOS != "linux" || !filepath.IsAbs(manifestPath) || filepath.Clean(manifestPath) != manifestPath ||
		ctx == nil || ctx.Err() != nil || host == "" {
		return denied()
	}
	raw, e := readLocalPrivateInput(manifestPath, nativeACMERecoveryLimit)
	defer clear(raw)
	now := time.Now()
	fingerprint := sha256.Sum256(raw)
	if ctx.Err() != nil {
		return denied()
	}
	if pinned != nil && (pinned.stopped.Load() || e != nil || fingerprint != pinned.digest || !now.Before(pinned.expires)) {
		pinned.stopped.Store(true)
		return false, ErrNativeACMEApprovalChanged
	}
	if e != nil {
		return denied()
	}
	if startup && pinned == nil && nativeACMERecoveryVersion(raw) == 3 {
		p, second, ok := decodeNativeAutoRenewalPolicy(raw, now)
		if !ok || second == "" || p.Intent.Names[0] != host {
			return denied()
		}
		intent, err := json.Marshal(p.Intent)
		if err != nil {
			return denied()
		}
		// This value is only a reader for the sealed generation chain. It has
		// no HTTP-01 address. Do not call Load/Run or admit a journal writer.
		a := NativeAutoACMERenewal{policy: p, secondID: second, authority: nativeACMERecoveryApproval{
			path: manifestPath, binding: fingerprint, intent: intent, expires: p.ExpiresAt,
		}}
		if a.authority.Check(ctx, p.Intent) != nil {
			return denied()
		}
		prior, next, closeStores, err := openNativeResumedRenewalOutcomeStores(ctx, p)
		if err != nil {
			return denied()
		}
		defer closeStores()
		st, err := a.rollingState(ctx, prior, next, host)
		if err != nil || st.second == nil {
			return denied()
		}
		approval, selected, proof := a.authority, p.Intent, st.firstProof
		if st.hasSecondResult {
			approval, selected, proof = st.secondAuthority, st.secondIntent, st.secondProof
		}
		// Recheck the sealed head of each generation while holding both stores.
		if _, err := st.view.Load(ctx, p.Approval.PreviousID); err != nil {
			return denied()
		}
		if _, err := st.first.Load(ctx); err != nil {
			return denied()
		}
		if rows, err := st.second.Load(ctx); err != nil || (!st.hasSecondResult && len(rows) != 0) {
			// No fallback to an older leaf after an interrupted second attempt.
			return denied()
		}
		if _, ok := proof.ReplacementFor(selected.PreviousFingerprint); !ok || approval.Check(ctx, selected) != nil {
			return denied()
		}
		return activateNativeProof(ctx, approval, selected, proof, activate)
	}
	if nativeACMERecoveryVersion(raw) == 2 {
		p, ok := decodeNativeResumedACMERecovery(raw, now)
		if !ok || p.Intent.Names[0] != host {
			return denied()
		}
		return withNativeResumedRenewalProof(ctx, manifestPath, fingerprint, pinned, p, activate)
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
	approval := nativeACMERecoveryApproval{path: manifestPath, binding: fingerprint, intent: intent, expires: p.ExpiresAt, watch: pinned}
	if approval.Check(ctx, p.Intent) != nil {
		return approval.denied()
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
		return approval.denied()
	}
	if e != nil {
		return denied()
	}
	return activateNativeProof(ctx, approval, p.Intent, receipt, activate)
}

func withNativeResumedRenewalProof(ctx context.Context, path string, manifestSHA [32]byte, pinned *NativeACMERenewalWatch, p NativeResumedACMERenewalRecovery, activate nativeRecoveryActivation) (bool, error) {
	denied := func() (bool, error) { return false, fail("acme_native_recovery_denied") }
	intent, err := json.Marshal(p.Intent)
	if err != nil {
		return denied()
	}
	approval := nativeACMERecoveryApproval{path: path, binding: manifestSHA, intent: intent, expires: p.ExpiresAt, watch: pinned}
	if approval.Check(ctx, p.Intent) != nil {
		return approval.denied()
	}
	prior, store, closeStores, err := openNativeResumedRenewalStores(ctx, p)
	if err != nil {
		return denied()
	}
	defer closeStores()
	proof, err := restoreNativeResumedACMEProof(ctx, prior, store, p.Intent.Names[0], p.Approval, approval)
	if approval.Check(ctx, p.Intent) != nil {
		return approval.denied()
	}
	if err != nil {
		return denied()
	}
	return activateNativeProof(ctx, approval, p.Intent, proof, activate)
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
