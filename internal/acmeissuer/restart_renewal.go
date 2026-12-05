package acmeissuer

import (
	"context"
	"crypto/x509"
	"time"

	"golang.org/x/crypto/acme"
)

// IssuedHistoryReader is the read side of the authenticated durable predecessor
// store. A native owner must supply the exact sealed completed issuance. It is
// not permissible to implement this with caller-submitted unchecked JSON.
type IssuedHistoryReader interface {
	Load(context.Context, string) ([]byte, error)
}

// RenewalResumeApproval describes exactly one separately approved renewal.
// The persisted predecessor supplies the account URI. The caller must never
// make up that URI or change the approval on retries and process restart.
// Reuse of the predecessor authorization is off by default and must be
// explicitly included in this separately sealed approval.
type RenewalResumeApproval struct {
	PreviousID, HistorySHA256, PreviousFingerprint string
	ID, NextLeafSPKI                               string
	Binding                                        Binding
	AllowPriorValidAuthorization                   bool `json:",omitempty"`
}

type resumedRenewal struct {
	previous                                 IssuedHistoryReader
	approval                                 RenewalResumeApproval
	nonceURL, priorOrder, priorAuthorization string
	earlierOrder                             string
}

// NewResumedRenewal constructs a due-only controller for a sealed earlier
// issuance. It signs nothing and performs no CA traffic. The caller must
// combine owner/effect/key authority with a distinct atomic durable journal
// bound to this predecessor and approval. Its first intent must be
// compare-and-swap admitted, even across two concurrent processes. This
// controller refuses a nonempty journal; it never retries an unknown order.
func NewResumedRenewal(ctx context.Context, o Options, previous IssuedHistoryReader, chain [][]byte, a RenewalResumeApproval) (*Controller, error) {
	return newResumedRenewal(ctx, o, previous, chain, a, nil)
}

// NewContinuedRenewal binds a second approved window to an authenticated
// terminal proof and the original secret-free account history, not a caller
// supplied successor hash alone.
func NewContinuedRenewal(ctx context.Context, o Options, previous IssuedHistoryReader, proof VerifiedRenewal, a RenewalResumeApproval) (*Controller, error) {
	r, ok := proof.ReplacementFor(proof.previous)
	if !ok || r.Fingerprint != a.PreviousFingerprint || proof.sealedOrder == "" || a.AllowPriorValidAuthorization {
		return nil, ErrDenied
	}
	return newResumedRenewal(ctx, o, previous, r.Chain, a, &proof)
}

func newResumedRenewal(ctx context.Context, o Options, previous IssuedHistoryReader, chain [][]byte, a RenewalResumeApproval, step *VerifiedRenewal) (*Controller, error) {
	if ctx == nil || ctx.Err() != nil || nilEffectValue(previous) || nilEffectValue(o.EffectGate) ||
		nilEffectValue(o.Journal) || nilEffectValue(o.Authority) || !recoveryToken(a.PreviousID) ||
		!recoveryToken(a.ID) || a.PreviousID == a.ID || !recoveryToken(a.Binding.Owner) ||
		!recoveryToken(a.Binding.Session) || a.Binding.Revision == 0 || !recoveryDigest(a.PreviousFingerprint) ||
		!recoveryDigest(a.HistorySHA256) || !recoveryDigest(a.NextLeafSPKI) {
		return nil, ErrDenied
	}
	freeze := &resumedRenewal{previous: previous, approval: a}
	raw, err := freeze.read(ctx)
	if err != nil {
		return nil, err
	}
	h, err := DecodeRecoveryHistory(raw)
	if err != nil || len(h.Steps) == 0 || h.Steps[len(h.Steps)-1].Phase != "issued" {
		return nil, ErrUnknown
	}
	old := h.Origin.Intent
	if old.Purpose != "issue" || old.ID != a.PreviousID || old.Binding.Owner != a.Binding.Owner ||
		h.Origin.Owner.OwnerID != a.Binding.Owner || a.Binding.Revision <= old.Binding.Revision ||
		old.DirectoryURL != o.DirectoryURL || old.Address != o.Address || old.TermsURL != o.TermsURL ||
		o.TransportRoots == nil || o.IssuerRoots == nil || len(old.Names) != 1 ||
		old.AccountSPKI == a.NextLeafSPKI {
		return nil, ErrDenied
	}
	if step != nil {
		from := step.sealedIntent
		if from.Purpose != "renew" || from.Binding.Owner != old.Binding.Owner || from.Binding.Revision <= old.Binding.Revision ||
			a.Binding.Revision <= from.Binding.Revision || a.ID == from.ID || from.AccountSPKI != old.AccountSPKI ||
			from.LeafSPKI != old.LeafSPKI || from.LeafSPKI != a.NextLeafSPKI ||
			from.DirectoryURL != old.DirectoryURL || from.Address != old.Address || from.TermsURL != old.TermsURL ||
			len(from.Names) != 1 || from.Names[0] != old.Names[0] || !recoveryURL(h.Origin, step.sealedOrder) {
			return nil, ErrDenied
		}
	}
	accountSPKI, err := publicKey(o.AccountKey)
	if err != nil || recoveryHash(accountSPKI) != old.AccountSPKI {
		return nil, ErrDenied
	}
	tp, ip, err := recoveryTrust(h.Origin)
	if err != nil || !tp.Equal(o.TransportRoots) || !ip.Equal(o.IssuerRoots) ||
		ValidateRecoveryResultChain(h.Origin, chain) != nil || recoveryHash(chain[0]) != a.PreviousFingerprint {
		return nil, ErrDenied
	}
	leaf, err := x509.ParseCertificate(chain[0])
	now := time.Now()
	if err != nil || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) || !leaf.NotBefore.Before(leaf.NotAfter) {
		return nil, ErrDenied
	}
	kid, priorOrder, priorAuthorization := "", "", ""
	for _, step := range h.Steps {
		switch step.Phase {
		case "account-observed":
			kid = step.KID
		case "order-observed":
			priorOrder = step.OrderURL
			if len(step.AuthURLs) == 1 {
				priorAuthorization = step.AuthURLs[0]
			}
		}
	}
	if kid == "" || priorOrder == "" || a.AllowPriorValidAuthorization && priorAuthorization == "" || ctx.Err() != nil {
		return nil, ErrDenied
	}
	if step != nil {
		if step.sealedOrder == priorOrder || step.sealedOrder == h.Origin.NonceURL {
			return nil, ErrDenied
		}
		freeze.earlierOrder = priorOrder
		priorOrder, priorAuthorization = step.sealedOrder, ""
	}
	// Clone the verified roots even if the owner changes the original pools.
	o.TransportRoots, o.IssuerRoots = tp, ip
	c, err := New(o)
	if err != nil {
		return nil, err
	}
	freeze.nonceURL, freeze.priorOrder, freeze.priorAuthorization = h.Origin.NonceURL, priorOrder, priorAuthorization
	c.resumed = freeze
	c.client = &acme.Client{KID: acme.KeyID(kid)}
	c.last, c.lastBinding = a.PreviousFingerprint, a.Binding
	c.lastNames = append([]string(nil), old.Names...)
	c.lastIssued, c.lastExpiry = leaf.NotBefore, leaf.NotAfter
	return c, nil
}

func (r *resumedRenewal) read(ctx context.Context) ([]byte, error) {
	if ctx.Err() != nil {
		return nil, ErrDenied
	}
	// Authenticated read only, no branch creation or writable authority.
	raw, err := r.previous.Load(ctx, r.approval.PreviousID)
	if err != nil || len(raw) == 0 || len(raw) > 256<<10 || recoveryHash(raw) != r.approval.HistorySHA256 || ctx.Err() != nil {
		return nil, ErrUnknown
	}
	return raw, nil
}

func (r *resumedRenewal) permits(request Request) bool {
	a := r.approval
	if a.ID != request.ID || a.Binding != request.Binding || a.PreviousFingerprint != request.PreviousFingerprint {
		return false
	}
	pub, err := publicKey(request.LeafKey)
	return err == nil && recoveryHash(pub) == a.NextLeafSPKI
}

// mayReuseAuthorization allows only the authorization identified by the
// authenticated predecessor. The new order is still required to reference it
// over the original pinned TLS origin and under the original account key.
// The CA-reported expiration must cover the whole bounded attempt.
func (r *resumedRenewal) mayReuseAuthorization(ctx context.Context, authorization string, expires time.Time) bool {
	deadline, ok := ctx.Deadline()
	return r.approval.AllowPriorValidAuthorization && r.priorAuthorization != "" &&
		authorization == r.priorAuthorization && ok && expires.After(deadline)
}

// retiredOrder rejects URLs observed in either completed generation.
func (r *resumedRenewal) retiredOrder(candidate string) bool {
	return candidate != "" && (candidate == r.priorOrder || candidate == r.earlierOrder)
}
