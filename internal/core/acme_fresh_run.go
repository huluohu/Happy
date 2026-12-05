package core

import (
	"context"
	"crypto/x509"
	"time"

	"happy.local/happy/internal/acmeissuer"
)

// This is a component-local outcome, never an inventory or serving publication.
// Neither the private signers nor certificate authority are returned to callers.
type freshRunResult struct{ Status, Fingerprint string }

// run has no caller-selected keys, controller options, callbacks or stores.
// All authority comes from the one consumed, frozen, acknowledged native grant.
func (r *freshIssueRunner) run(parent context.Context) (freshRunResult, error) {
	ctx, release, e := r.begin(parent)
	if e != nil {
		return freshRunResult{}, e
	}
	defer release()
	if e = r.check(ctx); e != nil {
		return freshRunResult{}, e
	}
	grant := r.data.grant
	transportRoots, issuerRoots := x509.NewCertPool(), x509.NewCertPool()
	for _, set := range []struct {
		ders [][]byte
		pool *x509.CertPool
	}{{grant.origin.TransportCertificates, transportRoots}, {grant.origin.IssuerCertificates, issuerRoots}} {
		if len(set.ders) == 0 {
			return freshRunResult{}, fail("acme_fresh_trust")
		}
		for _, der := range set.ders {
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				return freshRunResult{}, fail("acme_fresh_trust")
			}
			set.pool.AddCert(cert)
		}
	}
	authority := freshAuthority{runner: r}
	controller, e := acmeissuer.New(acmeissuer.Options{
		DirectoryURL: grant.origin.Intent.DirectoryURL, Address: grant.origin.Intent.Address, TermsURL: grant.origin.Intent.TermsURL,
		TransportRoots: transportRoots, IssuerRoots: issuerRoots, AccountKey: freshPurposeSigner{runner: r, role: "account"},
		Authority: authority, Journal: grant.ledger.Journal(), Broker: grant.source.broker, EffectGate: freshProtocolGate{runner: r}, Timeout: 30 * time.Second, MaxRequests: 64,
	})
	if e != nil {
		return freshRunResult{}, e
	}
	// Registered after release: protocol cancellation/join and Broker clearing
	// finish before the enclosing admitted run lease is released.
	defer controller.Close()
	issued, e := controller.IssueRecorded(ctx, acmeissuer.Request{ID: grant.origin.Intent.ID, Binding: grant.origin.Intent.Binding, Names: append([]string(nil), grant.origin.Intent.Names...), LeafKey: freshPurposeSigner{runner: r, role: "leaf"}}, grant.origin, grant.ledger.HistoryStore(), authority)
	if e != nil {
		return freshRunResult{}, e
	}
	if e = r.check(ctx); e != nil {
		return freshRunResult{}, e
	}
	if e = acmeissuer.ValidateRecoveryResultChain(grant.origin, issued.Chain); e != nil {
		return freshRunResult{}, e
	}
	result := ACMEIssueResult{OriginalID: grant.origin.Intent.ID, OriginSHA256: acmeManagementHash(grant.origin), LeafRef: grant.leaf.ID, LeafSPKI: grant.leaf.SPKI, Chain: issued.Chain, Fingerprint: issued.Fingerprint}
	if e = grant.ledger.CommitResult(ctx, result); e != nil {
		return freshRunResult{}, e
	}
	if e = r.check(ctx); e != nil {
		return freshRunResult{}, e
	}
	return freshRunResult{Status: "issued-not-published", Fingerprint: issued.Fingerprint}, nil
}
