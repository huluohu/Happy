package acmeissuer

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/url"
	"strings"
	"time"
)

const maxRenewalChain = 86 << 10 // 64 KiB of DER plus JSON/base64 overhead

// RenewalRecordReader supplies an authenticated, consistent journal snapshot.
type RenewalRecordReader interface {
	Load(context.Context) ([]Record, error)
}

func encodeRenewalChain(chain [][]byte) (string, error) {
	if len(chain) < 1 || len(chain) > 5 {
		return "", ErrDenied
	}
	total := 0
	for _, der := range chain {
		if len(der) == 0 || len(der) > 16<<10 {
			return "", ErrDenied
		}
		total += len(der)
	}
	b, e := json.Marshal(chain)
	if e != nil || total > 64<<10 || len(b) > maxRenewalChain {
		return "", ErrDenied
	}
	return string(b), nil
}

func verifyRenewalRestoreIntent(i Intent, capability *OwnedDNS01) bool {
	d, e := url.Parse(i.DirectoryURL)
	host, port, ae := net.SplitHostPort(i.Address)
	ip := net.ParseIP(host)
	return i.Purpose == "renew" && tokenPattern.MatchString(i.ID) &&
		i.Binding.Owner != "" && len(i.Binding.Owner) <= 128 &&
		i.Binding.Session != "" && len(i.Binding.Session) <= 128 && i.Binding.Revision != 0 &&
		(namesValid(i.Names) || i.DNS01Binding != "" && validOwnedDNS01Pair(i.Names)) && recoveryDigest(i.PreviousFingerprint) && recoveryDigest(i.AccountSPKI) &&
		recoveryDigest(i.LeafSPKI) && i.AccountSPKI != i.LeafSPKI &&
		e == nil && d.Scheme == "https" && d.Port() != "" && strings.HasSuffix(d.Path, "/directory") &&
		ae == nil && ip != nil && (ip.IsLoopback() && (capability == nil || capability.private == nil) ||
		capability.admitsPrivateIssuer(i.DirectoryURL, i.Address) && capability.Binding() == i.DNS01Binding && capability.accepts(i.Names)) && port == d.Port() &&
		recoveryURL(RecoveryOrigin{Intent: i}, i.DirectoryURL)
}

// RestoreVerifiedRenewal reconstitutes an already-issued result using an
// authenticated, durable snapshot from the caller's journal. There is no
// account key, transport, CA lookup, issuance, or mutation in this path. The
// caller must supply the exact still-approved intent and the enrolled issuer
// trust. A known intent without a clean terminal issued record stays fenced. If
// the journal records an observed order, the issued chain must come from
// that exact order; this does not continue incomplete orders.
func RestoreVerifiedRenewal(ctx context.Context, journal RenewalRecordReader, authority Authority, expected Intent, enrolledRoots *x509.CertPool) (VerifiedRenewal, error) {
	if expected.DNS01Binding != "" || expected.DNS01AccountURL != "" || expected.DNS01PreviousOrderURL != "" {
		return VerifiedRenewal{}, ErrDenied
	}
	return restoreVerifiedRenewal(ctx, journal, authority, expected, enrolledRoots, false, nil)
}

// RestoreArchivedRenewal links an already authenticated terminal order to a
// later generation. It never qualifies that certificate for live TLS.
func RestoreArchivedRenewal(ctx context.Context, journal RenewalRecordReader, authority Authority, expected Intent, enrolledRoots *x509.CertPool) (VerifiedRenewal, error) {
	if expected.DNS01Binding != "" || expected.DNS01AccountURL != "" || expected.DNS01PreviousOrderURL != "" {
		return VerifiedRenewal{}, ErrDenied
	}
	return restoreVerifiedRenewal(ctx, journal, authority, expected, enrolledRoots, true, nil)
}

func restoreVerifiedRenewal(ctx context.Context, journal RenewalRecordReader, authority Authority, expected Intent, enrolledRoots *x509.CertPool, archived bool, capability *OwnedDNS01) (VerifiedRenewal, error) {
	if ctx == nil || ctx.Err() != nil || nilEffectValue(journal) || nilEffectValue(authority) ||
		enrolledRoots == nil || !verifyRenewalRestoreIntent(expected, capability) {
		return VerifiedRenewal{}, ErrDenied
	}
	expected.Names = append([]string(nil), expected.Names...)
	freshlyApproved := func() bool {
		copyIntent := expected
		copyIntent.Names = append([]string(nil), expected.Names...)
		return ctx.Err() == nil && authority.Check(ctx, copyIntent) == nil && ctx.Err() == nil
	}
	if !freshlyApproved() {
		return VerifiedRenewal{}, ErrDenied
	}
	want, err := json.Marshal(expected)
	if err != nil {
		return VerifiedRenewal{}, ErrDenied
	}
	records, err := journal.Load(ctx)
	if err != nil || len(records) > 1024 || ctx.Err() != nil {
		return VerifiedRenewal{}, ErrUnknown
	}
	intentDigest := recoveryHash(want)
	var issue *Record
	intentFound, finalizeSeen := false, false
	observedOrder := ""
	validOrder := func(raw string) bool {
		return raw != expected.DirectoryURL && recoveryURL(RecoveryOrigin{Intent: expected}, raw)
	}
	for idx := range records {
		row := &records[idx]
		if row.ID != expected.ID {
			continue
		}
		if row.Binding != expected.Binding || row.IntentSHA256 != intentDigest || issue != nil ||
			row.Phase != "order-observed" && row.OrderBinding != "" {
			return VerifiedRenewal{}, ErrUnknown
		}
		switch row.Phase {
		case "intent":
			if intentFound || row.Fingerprint != "" || row.OrderURL != "" || row.RenewalChain != "" {
				return VerifiedRenewal{}, ErrUnknown
			}
			intentFound = true
		case "order-observed":
			if !intentFound || observedOrder != "" || !validOrder(row.OrderURL) || row.Fingerprint != "" || row.RenewalChain != "" {
				return VerifiedRenewal{}, ErrUnknown
			}
			if row.OrderBinding != "" {
				b, ok := DecodeResumedOrderBinding(row.OrderBinding)
				if !ok || !b.ValidFor(expected.DirectoryURL, row.OrderURL) {
					return VerifiedRenewal{}, ErrUnknown
				}
			}
			observedOrder = row.OrderURL
		case "finalize-intent":
			if finalizeSeen || observedOrder == "" || row.OrderURL != observedOrder || row.Fingerprint != "" || row.RenewalChain != "" {
				return VerifiedRenewal{}, ErrUnknown
			}
			finalizeSeen = true
		case "issued":
			if !intentFound || !recoveryDigest(row.Fingerprint) || row.Fingerprint == expected.PreviousFingerprint ||
				!validOrder(row.OrderURL) || (observedOrder != "" && row.OrderURL != observedOrder) {
				return VerifiedRenewal{}, ErrUnknown
			}
			issue = row
		default:
			return VerifiedRenewal{}, ErrUnknown
		}
	}
	if issue == nil || len(issue.RenewalChain) == 0 || len(issue.RenewalChain) > maxRenewalChain {
		return VerifiedRenewal{}, ErrUnknown
	}
	var chain [][]byte
	if json.Unmarshal([]byte(issue.RenewalChain), &chain) != nil {
		return VerifiedRenewal{}, ErrUnknown
	}
	body, err := encodeRenewalChain(chain)
	if err != nil || body != issue.RenewalChain || recoveryHash(chain[0]) != issue.Fingerprint {
		return VerifiedRenewal{}, ErrUnknown
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil || recoveryHash(leaf.RawSubjectPublicKeyInfo) != expected.LeafSPKI {
		return VerifiedRenewal{}, ErrDenied
	}
	when := time.Now()
	retired := archived && !when.Before(leaf.NotAfter)
	if retired {
		// The journal already proved an issued terminal result. Validate the
		// retired chain in a historical interval, not as a live endpoint.
		when = leaf.NotBefore
		for _, der := range chain[1:] {
			c, e := x509.ParseCertificate(der)
			if e != nil {
				return VerifiedRenewal{}, ErrDenied
			}
			if c.NotBefore.After(when) {
				when = c.NotBefore
			}
		}
		if !when.Before(leaf.NotAfter) {
			return VerifiedRenewal{}, ErrDenied
		}
	}
	if validateChainAtMode(chain, leaf.RawSubjectPublicKeyInfo, expected.Names, enrolledRoots, when, expected.DNS01Binding != "") != nil {
		return VerifiedRenewal{}, ErrDenied
	}
	if !freshlyApproved() {
		return VerifiedRenewal{}, ErrDenied
	}
	return VerifiedRenewal{previous: expected.PreviousFingerprint, issued: Result{Chain: chain, Fingerprint: issue.Fingerprint}, sealedIntent: expected, sealedOrder: observedOrder, archived: retired}, nil
}
