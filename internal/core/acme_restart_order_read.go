package core

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"sync/atomic"
	"time"

	"happy.local/happy/internal/acmeissuer"
)

type nativeResumedStatusReceipt struct {
	Version       int
	Approval      acmeissuer.RecoveryApproval
	Phase, Status string
}

// The only account signing adapter used by the native status inquiry. It
// never leaves the fixed read path. It signs once, only after the independently
// approved audit intent is sealed (certificate mode admits a second fixed role).
// The transport checks each authored JWS role.
type nativeResumedOrderQuerySigner struct {
	ctx             context.Context
	view            acmeRestartHistoryView
	journal         *acmeRestartRenewalJournal
	audit           nativeResumedStatusAudit
	authority       acmeissuer.ResumedOrderReadAuthority
	readApproval    acmeissuer.ResumedOrderReadApproval
	origin          acmeissuer.RecoveryOrigin
	auditBranch     string
	intentReceipt   nativeResumedStatusReceipt
	intentCommitted atomic.Bool
	signatures      atomic.Uint32
	certReady       atomic.Bool
	certURL         string
}

func (*nativeResumedOrderQuerySigner) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[private native ACME order status signer]")
}
func (*nativeResumedOrderQuerySigner) MarshalJSON() ([]byte, error) {
	return []byte(`"[private native ACME order status signer]"`), nil
}

func prepareNativeResumedOrderInspection(ctx context.Context, prior *ACMEIssueLedger, renewal *ACMEVaultRecoveryStore, host string,
	approval acmeissuer.ResumedOrderReadApproval, authority acmeissuer.ResumedOrderReadAuthority, timeout time.Duration,
) (*nativeResumedOrderQuerySigner, *acmeissuer.RecoveryReader, error) {
	signer, options, err := prepareNativeResumedRead(ctx, prior, renewal, host, approval, authority, timeout, "")
	if err != nil {
		return nil, nil, err
	}
	r, err := acmeissuer.OpenResumedOrderReader(ctx, options)
	if err != nil {
		return nil, nil, err
	}
	return signer, r, nil
}

func prepareNativeResumedRead(ctx context.Context, prior *ACMEIssueLedger, renewal *ACMEVaultRecoveryStore, host string,
	approval acmeissuer.ResumedOrderReadApproval, authority acmeissuer.ResumedOrderReadAuthority, timeout time.Duration, certURL string,
) (*nativeResumedOrderQuerySigner, acmeissuer.ResumedOrderReadOptions, error) {
	denied := func() (*nativeResumedOrderQuerySigner, acmeissuer.ResumedOrderReadOptions, error) {
		return nil, acmeissuer.ResumedOrderReadOptions{}, acmeissuer.ErrDenied
	}
	if ctx == nil || ctx.Err() != nil {
		return denied()
	}
	j, err := openRestartACMERenewalJournal(ctx, prior, renewal, approval.Renewal)
	if err != nil || j.writer {
		return denied()
	}
	view := acmeRestartHistoryView{prior: prior, seal: j.seal, host: host, readOnlyStatus: true}
	raw, _, err := view.snapshot(ctx)
	if err != nil {
		return denied()
	}
	h, err := acmeissuer.DecodeRecoveryHistory(raw)
	if err != nil {
		return denied()
	}
	rows, err := j.Load(ctx)
	if err != nil || len(rows) < 2 || acmeManagementHash(rows) != approval.JournalSHA256 {
		return denied()
	}
	observed := rows[1]
	bound, ok := acmeissuer.DecodeResumedOrderBinding(observed.OrderBinding)
	if !ok || observed.Phase != "order-observed" {
		return denied()
	}
	a := approval.Renewal
	receipt := acmeissuer.RecoveryApproval{ID: approval.ID, Owner: h.Origin.Owner, Current: a.Binding,
		OriginalID: a.ID, PrefixHash: approval.JournalSHA256, KID: bound.AccountURL, OrderURL: observed.OrderURL,
		AccountSPKI: h.Origin.Intent.AccountSPKI, LeafSPKI: a.NextLeafSPKI}
	namespace := "resumed-read-v1-"
	if certURL != "" {
		namespace = "resumed-cert-v1-"
	}
	signer := &nativeResumedOrderQuerySigner{certURL: certURL, ctx: ctx, view: view, journal: j, authority: authority,
		readApproval: approval, origin: h.Origin,
		auditBranch:   namespace + acmeVaultHash([]byte(a.PreviousID+":"+observed.OrderURL)),
		intentReceipt: nativeResumedStatusReceipt{Version: 1, Approval: receipt, Phase: "intent"}}
	signer.audit = nativeResumedStatusAudit{order: signer}
	return signer, acmeissuer.ResumedOrderReadOptions{Predecessor: view, Journal: j, Audit: signer.audit, AccountKey: signer,
		Authority: authority, Approval: approval, Timeout: timeout}, nil
}

// inspectNativeResumedACMEOrder is intentionally not a startup operation. The
// caller supplies a separate live approval. The audit namespace is fixed in
// the approved renewal vault, not a separately selectable second receipt.
func inspectNativeResumedACMEOrder(parent context.Context, prior *ACMEIssueLedger, renewal *ACMEVaultRecoveryStore, host string,
	approval acmeissuer.ResumedOrderReadApproval, authority acmeissuer.ResumedOrderReadAuthority, timeout time.Duration,
) (acmeissuer.RecoveryObservation, error) {
	if parent == nil || parent.Err() != nil || timeout <= 0 || timeout > 30*time.Second {
		return acmeissuer.RecoveryObservation{}, acmeissuer.ErrDenied
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	_, reader, err := prepareNativeResumedOrderInspection(ctx, prior, renewal, host, approval, authority, timeout)
	if err != nil {
		return acmeissuer.RecoveryObservation{}, err
	}
	defer reader.Close()
	return reader.Inspect(ctx)
}

func (s *nativeResumedOrderQuerySigner) eligible() bool {
	if s == nil || s.ctx.Err() != nil || s.authority.CheckResumedOrderRead(s.ctx, s.readApproval) != nil {
		return false
	}
	rows, err := s.journal.Load(s.ctx)
	return err == nil && acmeManagementHash(rows) == s.readApproval.JournalSHA256 && s.ctx.Err() == nil
}

func (s *nativeResumedOrderQuerySigner) intentWasSealed() bool {
	if !s.intentCommitted.Load() {
		return false
	}
	raw, err := s.audit.Load(s.ctx, s.auditBranch)
	want, encode := json.Marshal(s.intentReceipt)
	return err == nil && encode == nil && len(raw) > 0 && bytes.Equal(raw, want) && s.ctx.Err() == nil
}

func (s *nativeResumedOrderQuerySigner) Public() crypto.PublicKey {
	if !s.eligible() {
		return nil
	}
	pub, _, err := s.accountAction(nil)
	if err != nil || !s.eligible() {
		return nil
	}
	return pub
}

func (s *nativeResumedOrderQuerySigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.SHA256 || len(digest) != sha256.Size ||
		!s.eligible() || !s.intentWasSealed() || !s.consumeSignature() {
		return nil, acmeissuer.ErrDenied
	}
	_, sig, err := s.accountAction(digest)
	if err != nil || !s.intentWasSealed() || !s.eligible() {
		clear(sig)
		return nil, acmeissuer.ErrDenied
	}
	return sig, nil
}

// The certificate slot opens only after the fixed reader validates the exact
// prior order and its certificate role. No other path enables a second sign.
func (s *nativeResumedOrderQuerySigner) enableCertificate(ctx context.Context, target string) error {
	if ctx.Err() != nil || target == "" || target != s.certURL || s.signatures.Load() != 1 ||
		!s.eligible() || !s.intentWasSealed() || !s.certReady.CompareAndSwap(false, true) {
		return acmeissuer.ErrDenied
	}
	return nil
}

func (s *nativeResumedOrderQuerySigner) consumeSignature() bool {
	if s.certReady.Load() {
		return s.signatures.CompareAndSwap(1, 2)
	}
	return s.signatures.CompareAndSwap(0, 1)
}

func (s *nativeResumedOrderQuerySigner) accountAction(digest []byte) (crypto.PublicKey, []byte, error) {
	denied := func() (crypto.PublicKey, []byte, error) { return nil, nil, acmeissuer.ErrDenied }
	prior := s.view.prior
	v, err := prior.acquire(s.ctx)
	if err != nil {
		return denied()
	}
	defer prior.release(v)
	r, _, e, h, result, err := prior.snapshot(v)
	defer clearACMERecovery(&r)
	a := s.readApproval.Renewal
	if err != nil || result == nil || acmeIssuePhase(h) != "issued" || e.HistorySHA256 != a.HistorySHA256 ||
		result.Fingerprint != a.PreviousFingerprint || acmeManagementHash(e.Origin) != s.view.seal.OriginSHA256 ||
		e.Origin.Owner != s.origin.Owner || e.Origin.AccountRef != s.origin.AccountRef ||
		e.Origin.Intent.AccountSPKI != s.origin.Intent.AccountSPKI {
		return denied()
	}
	p, err := v.decrypt()
	defer clearACMEPayload(&p)
	if err != nil {
		return denied()
	}
	for _, item := range p.Items {
		ref := item.Ref
		if ref.ID != e.Origin.AccountRef || ref.Purpose != "account" || ref.VaultID != e.Origin.Owner.Vault || ref.SPKI != e.Origin.Intent.AccountSPKI {
			continue
		}
		key, err := x509.ParsePKCS8PrivateKey(item.PKCS8)
		priv, ok := key.(*ecdsa.PrivateKey)
		if err != nil || !ok {
			return denied()
		}
		defer priv.D.SetInt64(0)
		if acmeVaultSPKI(priv.Public()) != ref.SPKI {
			return denied()
		}
		var signature []byte
		if digest != nil {
			signature, err = ecdsa.SignASN1(rand.Reader, priv, digest)
			if err != nil || !ecdsa.VerifyASN1(&priv.PublicKey, digest, signature) {
				clear(signature)
				return denied()
			}
			if v.checkpoint("resumed.status.sign.after") != nil || v.checkStore() != nil {
				v.fence()
				clear(signature)
				return denied()
			}
		}
		if v.checkStore() != nil || acmeIssueReadLive(s.ctx, v) != nil {
			clear(signature)
			return denied()
		}
		return &priv.PublicKey, signature, nil
	}
	return denied()
}
