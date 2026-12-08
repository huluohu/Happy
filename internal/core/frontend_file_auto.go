package core

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"time"
)

type frontendFileSourcePin struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}

type frontendFileAutoGrant struct {
	Anchor          string                `json:"anchor"`
	Pin             frontendFileSourcePin `json:"pin"`
	Owner           string                `json:"owner"`
	Epoch           string                `json:"epoch"`
	AuthVersion     uint64                `json:"authVersion"`
	IdentityVersion uint64                `json:"identityVersion"`
	Frame           string                `json:"frame"`
}

func frontendFileAutoFrame(row frontendTLSPolicy, rules []Spec, source string) string {
	raw, _ := json.Marshal(struct {
		Listen, Source, Job string
		Revision            uint64
		Hosts               []string
		Routes              []Spec
	}{row.Listen, source, row.JobID, row.Revision, row.Hosts, rules})
	return certificateHash(raw)
}

func (g *Gateway) frontendFileAutoAuthorizedLocked(a *frontendFileAutoGrant, row frontendTLSPolicy, rules []Spec, source string) bool {
	if a == nil || g.state.Identity == nil || a.Epoch != g.state.Identity.Epoch() ||
		a.IdentityVersion != g.state.Identity.Version() || a.Frame != frontendFileAutoFrame(row, rules, source) {
		return false
	}
	owner, e := g.state.Identity.Resolve(a.Owner, a.AuthVersion)
	return e == nil && owner.Role == "owner" && !owner.Scoped
}

// Reading status checks only the grant frame and directory identity, never
// reads key bytes and never adopts a new directory or changes the listener.
func (g *Gateway) frontendFileAutoPausedLocked(row frontendTLSPolicy, rules []Spec) bool {
	if row.FileAuto == nil {
		return false
	}
	if !g.frontendFileAutoAuthorizedLocked(row.FileAuto, row, rules, row.FileSource) {
		return true
	}
	root, pin, e := g.frontendFileSourceRootLocked(row.FileSource)
	if e != nil {
		return true
	}
	root.Close()
	return pin != row.FileAuto.Pin
}

// The reviewed final CA is this source's only trust anchor. Do not use the
// machine's trust store or dynamically trust a new certificate from the folder.
func frontendFileTrustedChain(public, pin string, now time.Time) (string, time.Time, error) {
	chain, e := parsePublicCertificates([]byte(public))
	refused := fail("frontend_tls_file_trust_refused")
	if e != nil || len(chain) < 2 || chain[0].IsCA {
		return "", time.Time{}, refused
	}
	ca := chain[len(chain)-1]
	anchor := certificateHash(ca.Raw)
	if !ca.BasicConstraintsValid || !ca.IsCA || ca.KeyUsage&x509.KeyUsageCertSign == 0 || (pin != "" && anchor != pin) {
		return "", time.Time{}, refused
	}
	for i := 0; i+1 < len(chain); i++ {
		if chain[i].CheckSignatureFrom(chain[i+1]) != nil {
			return "", time.Time{}, refused
		}
	}
	roots, via := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(ca)
	for _, x := range chain[1 : len(chain)-1] {
		via.AddCert(x)
	}
	if _, e = chain[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: via, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); e != nil {
		return "", time.Time{}, refused
	}
	return anchor, chain[0].NotAfter, nil
}

func (g *Gateway) disableFrontendFileAutoLocked(row frontendTLSPolicy) error {
	next := clone(g.state)
	if next.Version >= 9007199254740991 {
		return fail("capacity")
	}
	for i := range next.TLSListeners {
		if next.TLSListeners[i].Listen == row.Listen && next.TLSListeners[i].Certificate == row.Certificate {
			next.TLSListeners[i].FileAuto = nil
		}
	}
	if next.AppliedVersion == next.Version {
		next.AppliedVersion++
	}
	next.Version++
	if e := g.writer.Save(next); e != nil {
		g.fence(next)
		g.stopFrontendListenerLocked(row.Listen)
		return fail("outcome_unknown")
	}
	g.state = next
	g.frontendFileApproval = nil
	g.frontendManualApproval = nil
	g.cancelInvalidBackendPreflightsLocked()
	return nil
}

// WatchFrontendFileSources is confined to a private HTTPS deployment and polls
// only owner-approved local file pairs. An absent/invalid pair never replaces
// selected custody material. No supplier lookup or remote network is needed.
func (g *Gateway) WatchFrontendFileSources(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if ctx.Err() == nil {
				g.checkFrontendFileSources()
			}
		}
	}
}

func (g *Gateway) checkFrontendFileSources() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || !g.frontendManualEnabled || g.state.WriteBlocked {
		return
	}
	for _, saved := range copyFrontendPolicies(g.state.TLSListeners) {
		if saved.FileAuto == nil || g.state.WriteBlocked {
			continue
		}
		row, rules, ok := g.frontendFileFrameLocked(saved.Listen, frontendFileSlotHost(saved))
		grant := row.FileAuto
		if !ok || !g.frontendFileAutoAuthorizedLocked(grant, row, rules, row.FileSource) {
			continue
		}
		g.rotateFrontendFileSourceLocked(row, rules, grant)
	}
}

func (g *Gateway) rotateFrontendFileSourceLocked(row frontendTLSPolicy, rules []Spec, grant *frontendFileAutoGrant) {
	old, e := g.frontendCertificateLocked(row.Certificate)
	if e != nil || old.CertificateSHA256 != row.CertificateSHA256 {
		return
	}
	current, e := parsePublicCertificates([]byte(old.CertificatePEM))
	if e != nil || certificateHash(current[0].Raw) != row.LeafSHA256 {
		return
	}
	raw, key, pin, e := g.frontendFileCandidateLocked(row.FileSource)
	defer clear(key)
	if e != nil || pin != grant.Pin || certificateHash(raw) == row.CertificateSHA256 {
		return
	}
	cert, e := g.frontendFileCertificateLocked(row, raw)
	if e != nil {
		return
	}
	now := g.now()
	_, expiry, e := frontendFileTrustedChain(cert.CertificatePEM, grant.Anchor, now)
	if e != nil || !expiry.After(current[0].NotAfter) {
		return
	}
	chain, e := parsePublicCertificates(raw)
	if e != nil || frontendFileUsableUntil(chain).Before(frontendFileUsableUntil(current)) {
		return
	}
	// The same durable sidecar -> state -> runtime transaction used by the
	// interactive owner flow also handles ambiguous commits and preserves A.
	_ = g.publishFrontendFileSourceLocked(row, rules, row.FileSource, grant, cert, raw, key, grant.Owner, certificateHash(chain[0].Raw), now)
}

func frontendFileUsableUntil(chain []*x509.Certificate) time.Time {
	until := chain[0].NotAfter
	for _, c := range chain[1:] {
		if c.NotAfter.Before(until) {
			until = c.NotAfter
		}
	}
	return until
}
