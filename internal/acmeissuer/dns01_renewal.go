package acmeissuer

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strings"
	"time"
)

// NewOwnedDNS01Renewal admits one successor to an enrolled exact-host
// HTTPS leaf. The caller must own and pin both the account URL and the
// predecessor, and must exclusively create a durable journal for this attempt.
func NewOwnedDNS01Renewal(o Options, r Request, previous [][]byte, accountURL, previousOrder string) (*Controller, error) {
	if o.DNS01 == nil || o.EffectGate != nil || o.TermsURL != "" || !o.DNS01.accepts(r.Names) ||
		!validOwnedDNS01ManagementNames(r.Names) || len(previous) == 0 || o.IssuerRoots == nil ||
		!validOwnedDNS01Account(o.DirectoryURL, accountURL) || !validOwnedDNS01PreviousOrder(o.DirectoryURL, accountURL, previousOrder) {
		return nil, ErrDenied
	}
	pub, err := publicKey(r.LeafKey)
	leaf, parse := x509.ParseCertificate(previous[0])
	now := time.Now()
	if err != nil || parse != nil || recoveryHash(previous[0]) != r.PreviousFingerprint ||
		validateChainAtMode(previous, pub, r.Names, o.IssuerRoots, now, true) != nil {
		return nil, ErrDenied
	}
	if now.Before(time.Unix(leaf.NotAfter.Unix()-(leaf.NotAfter.Unix()-leaf.NotBefore.Unix())/3, 0)) {
		return nil, ErrRenewalNotDue
	}
	c, err := newController(o, true)
	if err != nil {
		return nil, err
	}
	c.last, c.lastBinding, c.lastNames = r.PreviousFingerprint, r.Binding, append([]string(nil), r.Names...)
	c.lastIssued, c.lastExpiry = leaf.NotBefore, leaf.NotAfter
	c.dnsRenewalAccount, c.dnsRenewalPriorOrder = accountURL, previousOrder
	return c, nil
}

func validOwnedDNS01Account(directory, account string) bool {
	d, e := url.Parse(directory)
	u, ue := url.Parse(account)
	if e != nil || ue != nil || u.ForceQuery || u.Opaque != "" || u.String() != account || len(account) > 2048 ||
		account == directory || !strings.HasSuffix(d.Path, "/directory") {
		return false
	}
	g := guardedTransport{origin: d.Scheme + "://" + d.Host, prefix: strings.TrimSuffix(d.Path, "directory")}
	return g.inOrigin(account) && u.Path != g.prefix
}

// A verified prior order locator is a denylist entry, not a new resource
// grant. The next order may not return that old locator as any ACME role.
func validOwnedDNS01PreviousOrder(directory, account, previous string) bool {
	return previous == "" || previous != account && validOwnedDNS01Account(directory, previous)
}

// OwnedDNS01AccountURL is the public ACME account reference observed on a
// completed one-shot issue. Failed or unfinished controllers never export it.
func (c *Controller) OwnedDNS01AccountURL() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.o.DNS01 == nil || c.closed || c.busy || c.last == "" || c.client == nil ||
		!validOwnedDNS01Account(c.o.DirectoryURL, string(c.client.KID)) {
		return ""
	}
	return string(c.client.KID)
}

func OwnedDNS01RenewalIntent(o Options, r Request, accountURL, previousOrder string) (Intent, error) {
	a, e := publicKey(o.AccountKey)
	l, le := publicKey(r.LeafKey)
	if e != nil || le != nil || o.DNS01 == nil || o.TermsURL != "" {
		return Intent{}, ErrDenied
	}
	ah, lh := sha256.Sum256(a), sha256.Sum256(l)
	i := Intent{Purpose: "renew", ID: r.ID, Binding: r.Binding, Names: append([]string(nil), r.Names...),
		DirectoryURL: o.DirectoryURL, Address: o.Address, AccountSPKI: hex.EncodeToString(ah[:]),
		LeafSPKI: hex.EncodeToString(lh[:]), PreviousFingerprint: r.PreviousFingerprint,
		DNS01Binding: o.DNS01.Binding(), DNS01AccountURL: accountURL, DNS01PreviousOrderURL: previousOrder}
	if !verifyRenewalRestoreIntent(i, o.DNS01) || !validOwnedDNS01Account(i.DirectoryURL, accountURL) ||
		!validOwnedDNS01PreviousOrder(i.DirectoryURL, accountURL, previousOrder) ||
		!o.DNS01.accepts(i.Names) || !validOwnedDNS01ManagementNames(i.Names) {
		return Intent{}, ErrDenied
	}
	return i, nil
}

type ownedDNS01TerminalReader []Record

func (r ownedDNS01TerminalReader) Load(context.Context) ([]Record, error) { return r, nil }

func validOwnedDNS01ManagementNames(names []string) bool {
	return len(names) == 1 && ownedTestName(names[0]) || validOwnedDNS01Pair(names)
}

// RestoreOwnedDNS01Renewal validates the complete DNS proof journal, not just
// a certificate on disk. This path makes no connections or DNS changes.
func RestoreOwnedDNS01Renewal(ctx context.Context, journal RenewalRecordReader, authority Authority, i Intent, roots *x509.CertPool) (VerifiedRenewal, error) {
	return restoreOwnedDNS01Renewal(ctx, journal, authority, i, roots, false, nil)
}

// RestoreArchivedOwnedDNS01Renewal supplies authenticated historical
// lineage; expired leaf material cannot be used for a live replacement.
func RestoreArchivedOwnedDNS01Renewal(ctx context.Context, journal RenewalRecordReader, authority Authority, i Intent, roots *x509.CertPool) (VerifiedRenewal, error) {
	return restoreOwnedDNS01Renewal(ctx, journal, authority, i, roots, true, nil)
}

// RestorePrivateRenewal verifies an already issued journal using the exact
// dedicated peer capability. It does not make network requests.
func (d *OwnedDNS01) RestorePrivateRenewal(ctx context.Context, journal RenewalRecordReader, authority Authority, i Intent, roots *x509.CertPool, archive bool) (VerifiedRenewal, error) {
	if !d.admitsPrivateIssuer(i.DirectoryURL, i.Address) {
		return VerifiedRenewal{}, ErrDenied
	}
	return restoreOwnedDNS01Renewal(ctx, journal, authority, i, roots, archive, d)
}

func restoreOwnedDNS01Renewal(ctx context.Context, journal RenewalRecordReader, authority Authority, i Intent, roots *x509.CertPool, archive bool, capability *OwnedDNS01) (VerifiedRenewal, error) {
	if ctx == nil || ctx.Err() != nil || nilEffectValue(journal) || nilEffectValue(authority) ||
		!verifyRenewalRestoreIntent(i, capability) || !validOwnedDNS01ManagementNames(i.Names) || i.TermsURL != "" ||
		!recoveryDigest(i.DNS01Binding) || !validOwnedDNS01Account(i.DirectoryURL, i.DNS01AccountURL) ||
		!validOwnedDNS01PreviousOrder(i.DirectoryURL, i.DNS01AccountURL, i.DNS01PreviousOrderURL) {
		return VerifiedRenewal{}, ErrDenied
	}
	rows, err := journal.Load(ctx)
	if err != nil || len(rows) != 2+4*len(i.Names) {
		return VerifiedRenewal{}, ErrUnknown
	}
	first, last := rows[0], rows[len(rows)-1]
	if first.Phase != "intent" || last.Phase != "issued" || first.DNS01Value != "" || last.DNS01Value != "" ||
		first.DNS01Name != "" || last.DNS01Name != "" || last.OrderURL == i.DNS01AccountURL || last.OrderURL == i.DNS01PreviousOrderURL {
		return VerifiedRenewal{}, ErrUnknown
	}
	for _, row := range rows {
		if row.Binding != i.Binding || row.ID != i.ID || row.IntentSHA256 != first.IntentSHA256 || row.OrderBinding != "" {
			return VerifiedRenewal{}, ErrUnknown
		}
	}
	phases := []string{"dns-add-intent", "dns-active", "dns-delete-intent", "dns-clean"}
	values := map[string]bool{}
	for slot, name := range i.Names {
		phaseRows := rows[1+slot*len(phases) : 1+(slot+1)*len(phases)]
		value := phaseRows[0].DNS01Value
		proof, encodingErr := base64.RawURLEncoding.Strict().DecodeString(value)
		if encodingErr != nil || len(proof) != sha256.Size || value != base64.RawURLEncoding.EncodeToString(proof) || values[value] {
			return VerifiedRenewal{}, ErrUnknown
		}
		values[value] = true
		if len(i.Names) == 1 {
			name = ""
		} // v1 records intentionally omit the single proof name
		for k, row := range phaseRows {
			if row.Phase != phases[k] || row.OrderURL != last.OrderURL || row.DNS01Value != value ||
				row.DNS01Name != name || row.Fingerprint != "" || row.RenewalChain != "" {
				return VerifiedRenewal{}, ErrUnknown
			}
		}
	}
	return restoreVerifiedRenewal(ctx, ownedDNS01TerminalReader{first, last}, authority, i, roots, archive, capability)
}
