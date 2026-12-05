package acmeissuer

import (
	"bytes"
	"context"
	"crypto"
	"encoding/json"
	"fmt"
	"io"
	"time"
)

// ResumedOrderReadApproval separately permits one status-only read. The journal
// digest binds the exact observed order and authorization/finalize/account roles.
type ResumedOrderReadApproval struct {
	ID            string
	Renewal       RenewalResumeApproval
	JournalSHA256 string
}

type ResumedOrderReadAuthority interface {
	CheckResumedOrderRead(context.Context, ResumedOrderReadApproval) error
}

type ResumedOrderReadOptions struct {
	Predecessor IssuedHistoryReader
	Journal     RenewalRecordReader
	Audit       RecoveryStore
	AccountKey  crypto.Signer
	Authority   ResumedOrderReadAuthority
	Approval    ResumedOrderReadApproval
	Timeout     time.Duration
}

func (ResumedOrderReadOptions) Format(state fmt.State, _ rune) {
	io.WriteString(state, "[private resumed ACME order read options]")
}
func (ResumedOrderReadOptions) MarshalJSON() ([]byte, error) {
	return []byte(`"[private resumed ACME order read options]"`), nil
}

type resumedReadAuthority struct {
	authority ResumedOrderReadAuthority
	approval  ResumedOrderReadApproval
	exact     RecoveryApproval
}

func (a resumedReadAuthority) CheckRecovery(ctx context.Context, got RecoveryApproval) error {
	if got != a.exact {
		return ErrDenied
	}
	return a.authority.CheckResumedOrderRead(ctx, a.approval)
}

func (o ResumedOrderReadOptions) snapshot(ctx context.Context) ([]Record, []byte, error) {
	if ctx.Err() != nil {
		return nil, nil, ErrDenied
	}
	r, err := o.Journal.Load(ctx)
	if err != nil || (len(r) < 2 || len(r) > 4) {
		return nil, nil, ErrUnknown
	}
	raw, err := json.Marshal(r)
	if err != nil || len(raw) > 32<<10 || recoveryHash(raw) != o.Approval.JournalSHA256 || ctx.Err() != nil {
		return nil, nil, ErrUnknown
	}
	return r, raw, nil
}

// OpenResumedOrderReader constructs a one-shot status query, with no signing
// or network on open. Only an authenticated bound order is readable. Audit
// must be a native, independent CAS namespace; neither the original issuance
// nor the renewal ledger is written. The read does not resume or finalize a
// challenge, fetch a certificate, or mint an account signer.
func OpenResumedOrderReader(ctx context.Context, o ResumedOrderReadOptions) (*RecoveryReader, error) {
	return openResumedOrderReader(ctx, o, nil)
}

func openResumedOrderReader(ctx context.Context, o ResumedOrderReadOptions, cert *resumedCertificateFetch) (*RecoveryReader, error) {
	a, r := o.Approval, o.Approval.Renewal
	if ctx == nil || ctx.Err() != nil || nilEffectValue(o.Predecessor) || nilEffectValue(o.Journal) ||
		nilEffectValue(o.Audit) || nilEffectValue(o.Authority) || nilEffectValue(o.AccountKey) ||
		o.Timeout <= 0 || o.Timeout > 30*time.Second || !recoveryToken(a.ID) || a.ID == r.ID ||
		!recoveryToken(r.ID) || !recoveryToken(r.PreviousID) || r.ID == r.PreviousID ||
		!recoveryToken(r.Binding.Owner) || !recoveryToken(r.Binding.Session) ||
		!recoveryDigest(r.HistorySHA256) || !recoveryDigest(r.PreviousFingerprint) ||
		!recoveryDigest(r.NextLeafSPKI) || !recoveryDigest(a.JournalSHA256) ||
		o.Authority.CheckResumedOrderRead(ctx, a) != nil || ctx.Err() != nil {
		return nil, ErrDenied
	}
	freeze := resumedRenewal{previous: o.Predecessor, approval: r}
	old, err := freeze.read(ctx)
	if err != nil {
		return nil, err
	}
	h, err := DecodeRecoveryHistory(old)
	if err != nil || len(h.Steps) == 0 || h.Steps[len(h.Steps)-1].Phase != "issued" {
		return nil, ErrUnknown
	}
	prior := h.Origin.Intent
	if prior.Purpose != "issue" || prior.ID != r.PreviousID || prior.Binding.Owner != r.Binding.Owner ||
		r.Binding.Owner != h.Origin.Owner.OwnerID || r.Binding.Revision <= prior.Binding.Revision ||
		len(prior.Names) != 1 || prior.AccountSPKI == r.NextLeafSPKI {
		return nil, ErrDenied
	}
	roots, issuerRoots, err := recoveryTrust(h.Origin)
	if err != nil {
		return nil, ErrDenied
	}
	pub, err := publicKey(o.AccountKey)
	if err != nil || recoveryHash(pub) != prior.AccountSPKI {
		return nil, ErrDenied
	}
	kid, oldOrder := "", ""
	for _, step := range h.Steps {
		switch step.Phase {
		case "account-observed":
			kid = step.KID
		case "order-observed":
			oldOrder = step.OrderURL
		}
	}
	rows, journalPin, err := o.snapshot(ctx)
	if err != nil {
		return nil, err
	}
	intent := prior
	intent.ID, intent.Purpose, intent.Binding = r.ID, "renew", r.Binding
	intent.LeafSPKI, intent.PreviousFingerprint = r.NextLeafSPKI, r.PreviousFingerprint
	intentRaw, err := json.Marshal(intent)
	if err != nil {
		return nil, ErrDenied
	}
	hash := recoveryHash(intentRaw)
	for _, row := range rows {
		if row.ID != r.ID || row.Binding != r.Binding || row.IntentSHA256 != hash || row.Fingerprint != "" || row.RenewalChain != "" {
			return nil, ErrUnknown
		}
	}
	start, seen := rows[0], rows[1]
	if start.Phase != "intent" || start.OrderURL != "" || start.OrderBinding != "" || seen.Phase != "order-observed" {
		return nil, ErrUnknown
	}
	rest := rows[2:]
	finalizing := len(rest) > 0 && rest[0].Phase == "finalize-intent"
	if finalizing {
		if rest[0].OrderURL != seen.OrderURL || rest[0].OrderBinding != "" {
			return nil, ErrUnknown
		}
		rest = rest[1:]
	}
	if len(rest) > 1 || len(rest) == 1 && (rest[0].Phase != "unknown" || rest[0].OrderURL != seen.OrderURL || rest[0].OrderBinding != "") {
		return nil, ErrUnknown
	}
	binding, valid := DecodeResumedOrderBinding(seen.OrderBinding)
	nonce := h.Origin.NonceURL
	if !valid || !binding.ValidFor(prior.DirectoryURL, seen.OrderURL) || kid == "" || oldOrder == "" ||
		binding.AccountURL != kid || seen.OrderURL == oldOrder || seen.OrderURL == nonce ||
		binding.AuthorizationURL == oldOrder || binding.AuthorizationURL == nonce ||
		binding.FinalizeURL == oldOrder || binding.FinalizeURL == nonce {
		return nil, ErrUnknown
	}
	receipt := RecoveryApproval{ID: a.ID, Owner: h.Origin.Owner, Current: r.Binding,
		OriginalID: r.ID, PrefixHash: a.JournalSHA256, KID: kid, OrderURL: seen.OrderURL,
		AccountSPKI: prior.AccountSPKI, LeafSPKI: r.NextLeafSPKI}
	order := RecoveryCheckpoint{OrderURL: seen.OrderURL, FinalizeURL: binding.FinalizeURL,
		AuthURLs: []string{binding.AuthorizationURL}}
	d := &recoveryReaderData{
		o: RecoveryReadOptions{Store: o.Audit, AccountKey: o.AccountKey, Authority: resumedReadAuthority{o.Authority, a, receipt},
			Approval: receipt, Timeout: o.Timeout, MaxRequests: 4},
		h: h, branch: "resumed-read-v1-" + recoveryHash([]byte(r.PreviousID+":"+seen.OrderURL)), head: recoveryHash(nil), pub: pub, roots: roots, order: order, finalized: finalizing, resumedStatus: true,
	}
	if cert != nil {
		certURL := cert.url
		if !finalizing || !recoveryURL(h.Origin, certURL) || certURL == oldOrder ||
			certURL == nonce || certURL == kid || certURL == seen.OrderURL ||
			certURL == binding.AuthorizationURL || certURL == binding.FinalizeURL || certURL == prior.DirectoryURL {
			return nil, ErrDenied
		}
		d.branch = "resumed-cert-v1-" + recoveryHash([]byte(r.PreviousID+":"+seen.OrderURL))
		d.issuerRoots = issuerRoots
	}
	d.recheckSource = func(ctx context.Context) error {
		pr, e := freeze.read(ctx)
		if e != nil || !bytes.Equal(pr, old) {
			return ErrUnknown
		}
		_, jr, e := o.snapshot(ctx)
		if e != nil || !bytes.Equal(jr, journalPin) {
			return ErrUnknown
		}
		return nil
	}
	reader := &RecoveryReader{d}
	if err = reader.check(ctx); err != nil {
		return nil, err
	}
	return reader, nil
}
