package core

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/acmeissuer"
	"io"
	"net"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const acmePreviewBlocked = "durable_issuer_uninstalled"

type acmeInstallationInput struct {
	Version               int              `json:"version"`
	ID                    string           `json:"id"`
	IssuerID              string           `json:"issuerId"`
	AccountID             string           `json:"accountId"`
	SourceService         string           `json:"sourceService"`
	IdentityEpoch         string           `json:"identityEpoch"`
	Binding               ACMEVaultBinding `json:"binding"`
	Account               ACMEVaultRef     `json:"account"`
	Leaves                []ACMEVaultRef   `json:"leaves"`
	DirectoryURL          string           `json:"directoryURL"`
	Address               string           `json:"address"`
	TermsURL              string           `json:"termsURL"`
	TransportCertificates [][]byte         `json:"transportCertificates"`
	IssuerCertificates    [][]byte         `json:"issuerCertificates"`
}
type ACMEInstallation struct{ data *acmeInstallationData }
type acmeInstallationData struct {
	input                             acmeInstallationInput
	vault                             *ACMEVault
	description                       ACMEVaultDescription
	hash, transportTrust, issuerTrust string
	closed, installed                 atomic.Bool
}

func (ACMEInstallation) Format(s fmt.State, _ rune) { io.WriteString(s, "[private ACME installation]") }
func (*acmeInstallationData) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[private ACME installation]")
}
func (ACMEInstallation) MarshalJSON() ([]byte, error) {
	return []byte(`"[private ACME installation]"`), nil
}
func (i *ACMEInstallation) Close() {
	if i != nil && i.data != nil {
		i.data.closed.Store(true)
	}
}
func acmeManagementHash(v any) string {
	b, _ := json.Marshal(v)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func acmeTrustManifest(certs [][]byte) (string, bool) {
	if len(certs) < 1 || len(certs) > 8 {
		return "", false
	}
	seen := map[string]bool{}
	for _, der := range certs {
		if len(der) > 16<<10 {
			return "", false
		}
		c, e := x509.ParseCertificate(der)
		h := certificateHash(der)
		if e != nil || seen[h] || !c.IsCA || !c.BasicConstraintsValid || c.KeyUsage&x509.KeyUsageCertSign == 0 {
			return "", false
		}
		seen[h] = true
	}
	return acmeManagementHash(certs), true
}
func acmeManagementDNS(s string) bool {
	if len(s) > 253 || !strings.HasSuffix(s, ".test") || net.ParseIP(s) != nil {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
func acmeNativeURLs(c acmeInstallationInput) bool {
	u, e := url.Parse(c.DirectoryURL)
	host, port, ae := net.SplitHostPort(c.Address)
	ip := net.ParseIP(host)
	n, pe := strconv.Atoi(port)
	if e != nil || ae != nil || pe != nil || n < 1 || n > 65535 || ip == nil || !ip.IsLoopback() || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" || u.Port() == "" || port != u.Port() || !acmeManagementDNS(u.Hostname()) || !strings.HasSuffix(u.Path, "/directory") || strings.Contains(u.Path, "..") || strings.Contains(u.Path, "//") || strings.Contains(c.DirectoryURL, "%") {
		return false
	}
	if c.TermsURL != "" {
		t, e := url.Parse(c.TermsURL)
		if e != nil || t.Scheme != "https" || t.Host != u.Host || t.User != nil || t.RawQuery != "" || t.ForceQuery || t.Fragment != "" || t.RawPath != "" || !strings.HasPrefix(t.Path, "/") || strings.Contains(t.Path, "..") || strings.Contains(c.TermsURL, "%") {
			return false
		}
	}
	return true
}
func OpenACMEInstallation(path string, v *ACMEVault) (*ACMEInstallation, error) {
	if v == nil || v.acmeVaultData == nil {
		return nil, fail("acme_installation_invalid")
	}
	raw, e := readLocalPrivateInput(path, 128<<10)
	if e != nil {
		return nil, fail("acme_installation_invalid")
	}
	defer clear(raw)
	var c acmeInstallationInput
	if !acmeVaultCanonical(raw, &c) || c.Version != 1 || !namePattern.MatchString(c.ID) || !namePattern.MatchString(c.IssuerID) || !namePattern.MatchString(c.AccountID) || !namePattern.MatchString(c.SourceService) || !validWOLHex(c.IdentityEpoch, 64) || !validWOLHex(c.Binding.Owner, 64) || c.Binding.Epoch == 0 || !acmeNativeURLs(c) || c.Account.Purpose != "account" || len(c.Leaves) < 1 || len(c.Leaves) > 8 {
		return nil, fail("acme_installation_invalid")
	}
	transport, ok := acmeTrustManifest(c.TransportCertificates)
	issuer, ok2 := acmeTrustManifest(c.IssuerCertificates)
	if !ok || !ok2 {
		return nil, fail("acme_installation_invalid")
	}
	description, e := v.DescribeRefs(context.Background(), c.Binding, c.ID, c.Account, c.Leaves)
	if e != nil {
		return nil, fail("acme_installation_invalid")
	}
	return &ACMEInstallation{&acmeInstallationData{input: c, vault: v, description: description, hash: acmeManagementHash(c), transportTrust: transport, issuerTrust: issuer}}, nil
}

type acmeApproval struct {
	review    ACMEReview
	principal Principal
	intent    acmeissuer.Intent
}
type acmeManagementController struct {
	installation                   *ACMEInstallation
	principal                      Principal
	configVersion, identityVersion uint64
	sourceHash                     string
	plans                          map[string]*acmeApproval
}

func (g *Gateway) acmeOwnerLocked(p Principal, write bool) error {
	if e := g.authorizeLocked(p, write); e != nil {
		return e
	}
	if g.state.Identity == nil || !auditFullAccess(p) || !g.liveAuthorityLocked(p) || !p.authority.issued {
		return fail("forbidden")
	}
	return nil
}
func (i *ACMEInstallation) live() bool {
	if i == nil || i.data == nil || i.data.closed.Load() {
		return false
	}
	v := i.data.vault
	v.life.Lock()
	defer v.life.Unlock()
	return !v.closed && !v.fenced
}
func acmeSourceDNS(s Spec) (string, bool) {
	if validateHTTPHost(s) != nil {
		return "", false
	}
	host, _, e := net.SplitHostPort(s.HTTPHost)
	return host, e == nil && acmeManagementDNS(host)
}
func (g *Gateway) acmeSourceLocked(name string) (Spec, bool) {
	for _, s := range g.state.Services {
		if s.Name != name {
			continue
		}
		host, port, e := net.SplitHostPort(s.Listen)
		n, pe := strconv.Atoi(port)
		ip := net.ParseIP(host)
		_, dns := acmeSourceDNS(s)
		return s, e == nil && pe == nil && n >= 1024 && n <= 65535 && n != g.managementPort && ip != nil && ip.IsLoopback() && s.Kind == "http" && s.Enabled && (s.FrontendProtocol == "" || s.FrontendProtocol == "http") && s.HTTPPathPrefix == "" && !s.HTTPStripPrefix && dns
	}
	return Spec{}, false
}
func (g *Gateway) InstallACME(p Principal, i *ACMEInstallation) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.acmeOwnerLocked(p, true); e != nil {
		return e
	}
	if g.acme != nil || !i.live() || i.data.input.Binding.Owner != p.Actor || i.data.input.IdentityEpoch != p.IdentityEpoch {
		return fail("acme_installation_invalid")
	}
	source, ok := g.acmeSourceLocked(i.data.input.SourceService)
	if !ok {
		return fail("acme_source_invalid")
	}
	if !i.data.installed.CompareAndSwap(false, true) {
		return fail("acme_installation_invalid")
	}
	g.acme = &acmeManagementController{installation: i, principal: p, configVersion: g.state.Version, identityVersion: g.state.Identity.Version(), sourceHash: acmeManagementHash(source), plans: map[string]*acmeApproval{}}
	return nil
}
func (g *Gateway) acmeInstallationLiveLocked(p Principal) bool {
	c := g.acme
	if c == nil || !c.installation.live() || g.acmeOwnerLocked(c.principal, true) != nil || g.acmeOwnerLocked(p, true) != nil || p.authority != c.principal.authority || p.Actor != c.principal.Actor || p.IdentityEpoch != c.principal.IdentityEpoch || g.state.Version != c.configVersion || g.state.Identity.Version() != c.identityVersion || c.installation.data.input.IdentityEpoch != p.IdentityEpoch {
		return false
	}
	s, ok := g.acmeSourceLocked(c.installation.data.input.SourceService)
	return ok && acmeManagementHash(s) == c.sourceHash
}
func (g *Gateway) ACMEStatus(p Principal) (ACMEStatus, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.acmeOwnerLocked(p, false); e != nil {
		return ACMEStatus{}, e
	}
	s := ACMEStatus{Runtime: "off", BlockedReason: acmePreviewBlocked}
	if g.acmeInstallationLiveLocked(p) {
		s.Runtime = "preview_only"
		s.Available = true
		s.Installation = g.acme.installation.data.input.ID
	}
	return s, nil
}

// PreviewACME has no signer, broker, network or persistence side effects. It is
// deliberately not an execute authorization or a substitute for durable issuance.
func (g *Gateway) PreviewACME(ctx context.Context, p Principal, d ACMEDraft) (ACMEReview, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.acmeOwnerLocked(p, true); e != nil {
		return ACMEReview{}, e
	}
	if ctx == nil || ctx.Err() != nil {
		return ACMEReview{}, fail("acme_cancelled")
	}
	if !g.acmeInstallationLiveLocked(p) {
		return ACMEReview{}, fail("acme_unavailable")
	}
	c := g.acme
	native := c.installation.data
	cfg := native.input
	source, _ := g.acmeSourceLocked(cfg.SourceService)
	dns, _ := acmeSourceDNS(source)
	if (d.Operation != "acme.issue" && d.Operation != "acme.renew") || d.Installation != cfg.ID || d.Account != cfg.AccountID || d.SourceService != cfg.SourceService || !namePattern.MatchString(d.CertificateName) || len(d.Names) != 1 || d.Names[0] != dns || !d.AcceptTerms || (d.Version != 0 && d.Version != g.state.Version) {
		return ACMEReview{}, fail("acme_draft_invalid")
	}
	var leaf ACMEVaultRef
	for _, ref := range cfg.Leaves {
		if ref.ID == d.LeafID {
			leaf = ref
			break
		}
	}
	if leaf.ID == "" {
		return ACMEReview{}, fail("acme_draft_invalid")
	}
	exists := false
	for _, s := range g.state.Services {
		if s.Name != d.CertificateName {
			continue
		}
		exists = true
		if d.Operation != "acme.renew" || s.Kind != "certificate" || s.CertificateSHA256 == "" || d.PreviousFingerprint != s.CertificateSHA256 {
			return ACMEReview{}, fail("acme_certificate_conflict")
		}
	}
	if d.Operation == "acme.issue" && d.PreviousFingerprint != "" || d.Operation == "acme.renew" && (!exists || !validWOLHex(d.PreviousFingerprint, 64)) {
		return ACMEReview{}, fail("acme_certificate_conflict")
	}
	for id, a := range c.plans {
		if !g.now().Before(a.review.Expires) {
			delete(c.plans, id)
		}
	}
	if len(c.plans) >= 32 {
		return ACMEReview{}, fail("capacity")
	}
	r := ACMEReview{ID: NewID(), Operation: d.Operation, Installation: cfg.ID, Issuer: cfg.IssuerID, Account: cfg.AccountID, SourceService: cfg.SourceService, SourceHost: source.HTTPHost, SourceHash: c.sourceHash, LeafID: leaf.ID, CertificateName: d.CertificateName, Names: append([]string(nil), d.Names...), Version: g.state.Version, PreviousFingerprint: d.PreviousFingerprint, AcceptTerms: d.AcceptTerms, ConfigVersion: c.configVersion, IdentityVersion: c.identityVersion, InstallationHash: native.hash, AccountSPKI: cfg.Account.SPKI, LeafSPKI: leaf.SPKI, TransportTrust: native.transportTrust, IssuerTrust: native.issuerTrust, Expires: g.now().Add(2 * time.Minute), BlockedReason: acmePreviewBlocked}
	intent := acmeissuer.Intent{Purpose: strings.TrimPrefix(d.Operation, "acme."), ID: r.ID, Binding: acmeissuer.Binding{Owner: p.Actor, Session: p.Session, Revision: c.configVersion}, Names: append([]string(nil), d.Names...), DirectoryURL: cfg.DirectoryURL, Address: cfg.Address, TermsURL: cfg.TermsURL, AccountSPKI: cfg.Account.SPKI, LeafSPKI: leaf.SPKI, PreviousFingerprint: d.PreviousFingerprint}
	c.plans[r.ID] = &acmeApproval{review: r, principal: p, intent: intent}
	r.Names = append([]string(nil), r.Names...)
	return r, nil
}

// This check is private and does not expose any execution or signing capability.
func (g *Gateway) acmeApprovalLiveLocked(p Principal, id string) error {
	if !g.acmeInstallationLiveLocked(p) {
		return fail("acme_unavailable")
	}
	a := g.acme.plans[id]
	if a == nil || a.principal.authority != p.authority || !g.now().Before(a.review.Expires) || !reflect.DeepEqual(a.intent.Names, a.review.Names) || a.review.InstallationHash != g.acme.installation.data.hash {
		return fail("acme_unavailable")
	}
	return nil
}
