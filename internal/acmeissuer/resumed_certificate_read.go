package acmeissuer

import (
	"context"
	"crypto"
	"crypto/x509"
	"fmt"
	"io"
	"time"
)

// ResumedCertificateReadApproval is distinct from status-only authority. It
// pins both the interrupted order journal and one exact certificate resource.
type ResumedCertificateReadApproval struct {
	ID                            string
	Renewal                       RenewalResumeApproval
	JournalSHA256, CertificateURL string
}

type ResumedCertificateReadAuthority interface {
	CheckResumedCertificateRead(context.Context, ResumedCertificateReadApproval) error
}

type ResumedCertificateReadOptions struct {
	Predecessor  IssuedHistoryReader
	Journal      RenewalRecordReader
	Audit        RecoveryStore
	AccountKey   crypto.Signer
	PreviousLeaf []byte
	Approval     ResumedCertificateReadApproval
	Authority    ResumedCertificateReadAuthority
	Timeout      time.Duration
	// BeforeCertificateRead may admit a second role-bound signature only after
	// the approved order confirms the exact certificate resource.
	BeforeCertificateRead func(context.Context, string) error
}

func (ResumedCertificateReadOptions) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[private resumed ACME certificate read options]")
}

func (ResumedCertificateReadOptions) MarshalJSON() ([]byte, error) {
	return []byte(`"[private resumed ACME certificate read options]"`), nil
}

type resumedCertificateFetch struct {
	url         string
	previous    *x509.Certificate
	fingerprint string
	result      Result
	beforeRead  func(context.Context, string) error
}

type certificateStatusAuthority struct {
	authority ResumedCertificateReadAuthority
	approval  ResumedCertificateReadApproval
	status    ResumedOrderReadApproval
}

func (a certificateStatusAuthority) CheckResumedOrderRead(ctx context.Context, status ResumedOrderReadApproval) error {
	if status != a.status {
		return ErrDenied
	}
	return a.authority.CheckResumedCertificateRead(ctx, a.approval)
}

// FetchResumedOrderCertificate retrieves a candidate from one already-finalized
// order through its original authenticated account. The supplied Audit must
// be a separate, durable CAS namespace. Nothing is issued, installed, or
// committed to the original journal, and the Result is not a VerifiedRenewal.
func FetchResumedOrderCertificate(ctx context.Context, o ResumedCertificateReadOptions) (Result, error) {
	a := o.Approval
	if ctx == nil || ctx.Err() != nil || nilEffectValue(o.Authority) ||
		len(o.PreviousLeaf) == 0 || len(o.PreviousLeaf) > 16<<10 {
		return Result{}, ErrDenied
	}
	der := append([]byte(nil), o.PreviousLeaf...)
	previous, err := x509.ParseCertificate(der)
	if err != nil || recoveryHash(der) != a.Renewal.PreviousFingerprint {
		return Result{}, ErrDenied
	}
	fetch := &resumedCertificateFetch{url: a.CertificateURL, previous: previous, fingerprint: a.Renewal.PreviousFingerprint, beforeRead: o.BeforeCertificateRead}
	status := ResumedOrderReadApproval{ID: a.ID, Renewal: a.Renewal, JournalSHA256: a.JournalSHA256}
	reader, err := openResumedOrderReader(ctx, ResumedOrderReadOptions{
		Predecessor: o.Predecessor, Journal: o.Journal, Audit: o.Audit, AccountKey: o.AccountKey,
		Approval: status, Authority: certificateStatusAuthority{o.Authority, a, status}, Timeout: o.Timeout,
	}, fetch)
	if err != nil {
		return Result{}, err
	}
	defer reader.Close()
	_, err = reader.inspect(ctx, fetch)
	if err != nil {
		return Result{}, err
	}
	return fetch.result, nil
}

func checkResumedCertificate(chain [][]byte, names []string, issuerRoots *x509.CertPool, nextSPKI, oldSPKI string, fetch *resumedCertificateFetch) (Result, error) {
	if _, err := encodeRenewalChain(chain); err != nil || issuerRoots == nil ||
		recoveryHash(fetch.previous.RawSubjectPublicKeyInfo) != oldSPKI {
		return Result{}, ErrDenied
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil || recoveryHash(leaf.RawSubjectPublicKeyInfo) != nextSPKI ||
		!leaf.NotAfter.After(fetch.previous.NotAfter) ||
		validateChain(chain, leaf.RawSubjectPublicKeyInfo, names, issuerRoots) != nil {
		return Result{}, ErrDenied
	}
	fingerprint := recoveryHash(chain[0])
	if fingerprint == fetch.fingerprint {
		return Result{}, ErrDenied
	}
	return Result{Chain: chain, Fingerprint: fingerprint}, nil
}
