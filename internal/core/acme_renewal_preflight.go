package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"path/filepath"
	"runtime"
	"time"

	"happy.local/happy/internal/acmeissuer"
	"happy.local/happy/internal/managementorigin"
)

const acmeRenewalPreflightPolicyLimit = 8 << 10

type nativeACMEPredecessorPolicy struct {
	Version          int              `json:"version"`
	Vault            string           `json:"vault"`
	Master           string           `json:"master"`
	Binding          ACMEVaultBinding `json:"binding"`
	Installation     string           `json:"installation"`
	OriginSHA256     string           `json:"issuedOriginSHA256"`
	ManagementOrigin string           `json:"managementOrigin"`
	Certificate      string           `json:"certificate"`
	ExpiresAt        time.Time        `json:"expiresAt"`
}

// ACMEPredecessorStatus reports the sealed predecessor. The live confirmation
// is an optional point-in-time local TLS observation, not issuance authority.
type ACMEPredecessorStatus struct {
	State             string    `json:"state"`
	Fingerprint       string    `json:"fingerprint"`
	DueAt             time.Time `json:"dueAt"`
	ExpiresAt         time.Time `json:"expiresAt"`
	LiveLeafConfirmed bool      `json:"liveLeafConfirmed,omitempty"`
}

// The account URL comes only from a proven ledger checkpoint. It is kept
// private for building a future separately authorized issuance transaction.
type acmeRenewalPredecessor struct {
	state              ACMEPredecessorStatus
	account            string
	issuerCertificates [][]byte
}

// InspectNativeACMERenewalPredecessor reads owner-private policy, a public
// leaf and existing encrypted custody only. It performs no CA or app I/O.
func InspectNativeACMERenewalPredecessor(ctx context.Context, path string) (ACMEPredecessorStatus, error) {
	return inspectNativeACMERenewalPredecessor(ctx, path, false)
}

// InspectNativeACMERenewalPredecessorLive additionally dials only the reviewed
// local listener. The trust anchors come from the sealed issuance record.
func InspectNativeACMERenewalPredecessorLive(ctx context.Context, path string) (ACMEPredecessorStatus, error) {
	return inspectNativeACMERenewalPredecessor(ctx, path, true)
}

func inspectNativeACMERenewalPredecessor(ctx context.Context, path string, live bool) (ACMEPredecessorStatus, error) {
	denied := func() (ACMEPredecessorStatus, error) {
		return ACMEPredecessorStatus{}, fail("acme_renewal_preflight_unavailable")
	}
	absolute := func(p string) bool { return filepath.IsAbs(p) && filepath.Clean(p) == p && p != "/" }
	if runtime.GOOS != "linux" || ctx == nil || ctx.Err() != nil || !absolute(path) {
		return denied()
	}
	raw, e := readLocalPrivateInput(path, acmeRenewalPreflightPolicyLimit)
	defer clear(raw)
	var policy nativeACMEPredecessorPolicy
	keys := []string{"version", "vault", "master", "binding", "installation", "issuedOriginSHA256", "managementOrigin", "certificate", "expiresAt"}
	allowed := make(map[string]bool, len(keys))
	for _, key := range keys {
		allowed[key] = true
	}
	now := time.Now()
	if e != nil || !validACMEPreflightPolicy(raw, &policy, keys, allowed) ||
		!absolute(policy.Certificate) || !policy.ExpiresAt.After(now) || policy.ExpiresAt.After(now.Add(24*time.Hour)) ||
		!acmeRecoveryHash(policy.OriginSHA256) {
		return denied()
	}
	origin, e := managementorigin.Parse(policy.ManagementOrigin)
	if e != nil {
		return denied()
	}
	pemBytes, e := readLocalPrivateInput(policy.Certificate, 32<<10)
	defer clear(pemBytes)
	if e != nil {
		return denied()
	}
	selected, e := parsePublicCertificates(pemBytes)
	if e != nil || len(selected) != 1 {
		return denied()
	}
	vault, e := OpenACMEVault(policy.Vault, policy.Master, policy.Binding)
	if e != nil {
		return denied()
	}
	defer vault.Close()
	store, e := vault.RecoveryStore(policy.Binding, policy.Installation)
	if e != nil {
		return denied()
	}
	ledger, e := OpenACMEIssueLedger(ctx, store)
	if e != nil {
		return denied()
	}
	pred, e := ledger.readRenewalPredecessor(ctx, policy.OriginSHA256, origin.Hostname(), selected[0].Raw, time.Now())
	if e != nil {
		return denied()
	}
	valid := func() bool {
		policyCheck, pe := readLocalPrivateInput(path, acmeRenewalPreflightPolicyLimit)
		defer clear(policyCheck)
		leafCheck, le := readLocalPrivateInput(policy.Certificate, 32<<10)
		defer clear(leafCheck)
		now := time.Now()
		return pe == nil && le == nil && bytes.Equal(raw, policyCheck) && bytes.Equal(pemBytes, leafCheck) &&
			ctx.Err() == nil && now.Before(policy.ExpiresAt) && now.Before(pred.state.ExpiresAt)
	}
	if !valid() {
		return denied()
	}
	if live {
		roots := x509.NewCertPool()
		for _, der := range pred.issuerCertificates {
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				return denied()
			}
			roots.AddCert(cert)
		}
		if len(pred.issuerCertificates) == 0 {
			return denied()
		}
		if err := confirmLoopbackManagementLeafWithRoots(ctx, origin, roots, sha256.Sum256(selected[0].Raw)); err != nil {
			return ACMEPredecessorStatus{}, fail("acme_renewal_preflight_live_unconfirmed")
		}
		window := observedCertificateRenewalWindow(selected[0], time.Now())
		if window == nil || !valid() || vault.checkStore() != nil {
			return denied()
		}
		pred.state.State = window.Status
		pred.state.LiveLeafConfirmed = true
	}
	return pred.state, nil
}

func validACMEPreflightPolicy(raw []byte, policy *nativeACMEPredecessorPolicy, keys []string, allowed map[string]bool) bool {
	fields, e := wolExactObject(raw, keys, keys)
	if e != nil || strictObject(raw, allowed, policy) != nil || policy.Version != 1 {
		return false
	}
	_, e = wolExactObject(fields["binding"], []string{"owner", "epoch"}, []string{"owner", "epoch"})
	return e == nil
}

// readRenewalPredecessor binds one currently valid exact leaf, ordering
// account and authority across restart. Reopening never grants a write lease.
func (l *ACMEIssueLedger) readRenewalPredecessor(ctx context.Context, originSHA, host string, der []byte, now time.Time) (acmeRenewalPredecessor, error) {
	denied := func() (acmeRenewalPredecessor, error) {
		return acmeRenewalPredecessor{}, fail("acme_renewal_predecessor_unavailable")
	}
	v, e := l.acquire(ctx)
	if e != nil {
		return denied()
	}
	defer l.release(v)
	p, _, env, history, result, e := l.snapshot(v)
	defer clearACMERecovery(&p)
	if e != nil || result == nil || acmeIssuePhase(history) != "issued" ||
		acmeManagementHash(env.Origin) != originSHA || len(env.Origin.Intent.Names) != 1 ||
		env.Origin.Intent.Names[0] != host || !bytes.Equal(der, result.Chain[0]) ||
		acmeissuer.ValidateRecoveryResultChain(env.Origin, result.Chain) != nil {
		return denied()
	}
	account := ""
	for _, checkpoint := range history.Steps {
		if checkpoint.Phase == "account-observed" {
			account = checkpoint.KID
			break
		}
	}
	leaf, e := x509.ParseCertificate(result.Chain[0])
	if e != nil || account == "" || !now.Before(leaf.NotAfter) {
		return denied()
	}
	window := observedCertificateRenewalWindow(leaf, now)
	if window == nil || v.checkStore() != nil || acmeIssueReadLive(ctx, v) != nil {
		return denied()
	}
	return acmeRenewalPredecessor{state: ACMEPredecessorStatus{
		State: window.Status, Fingerprint: result.Fingerprint,
		DueAt: window.StartsAt, ExpiresAt: leaf.NotAfter.UTC(),
	}, account: account, issuerCertificates: env.Origin.IssuerCertificates}, nil
}
