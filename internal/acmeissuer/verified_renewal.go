package acmeissuer

import "context"

// VerifiedRenewal can only be issued by a controller after its authenticated
// due renewal completed and its journal accepted the issued record.
type VerifiedRenewal struct {
	previous     string
	issued       Result
	sealedIntent Intent
	sealedOrder  string
	archived     bool
}

func (c *Controller) RenewVerifiedWhenDue(ctx context.Context, r Request) (VerifiedRenewal, error) {
	issued, err := c.RenewWhenDue(ctx, r)
	if err != nil {
		return VerifiedRenewal{}, err
	}
	return VerifiedRenewal{previous: r.PreviousFingerprint, issued: issued}, nil
}

// ReplacementFor returns a copy of public bytes for the exact predecessor.
func (v VerifiedRenewal) ReplacementFor(previous string) (Result, bool) {
	if v.archived {
		return Result{}, false
	}
	return v.LinkFor(previous)
}

// LinkFor returns public evidence, including retired generations. It does not
// admit the certificate for deployment; use ReplacementFor for live TLS.
func (v VerifiedRenewal) LinkFor(previous string) (Result, bool) {
	if v.previous == "" || v.previous != previous || v.issued.Fingerprint == "" || len(v.issued.Chain) == 0 {
		return Result{}, false
	}
	out := Result{Fingerprint: v.issued.Fingerprint, Chain: make([][]byte, len(v.issued.Chain))}
	for i, der := range v.issued.Chain {
		out.Chain[i] = append([]byte(nil), der...)
	}
	return out, true
}
