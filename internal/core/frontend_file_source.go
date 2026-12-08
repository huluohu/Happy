package core

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"syscall"
	"time"
)

const frontendFileSourceDirectory = "certificate-sources"

var frontendFileSourceName = regexp.MustCompile("^[a-z0-9][a-z0-9_-]{0,47}$")

type FrontendFileSourceCommand struct {
	Host      string `json:"host,omitempty"`
	Automatic bool   `json:"automatic,omitempty"`
	Action    string `json:"action"`
	Listen    string `json:"listen"`
	Source    string `json:"source"`
	Version   uint64 `json:"version"`
	Review    string `json:"review,omitempty"`
	Confirm   bool   `json:"confirm,omitempty"`
}
type FrontendFileSourceReview struct {
	Host         string    `json:"host,omitempty"`
	TrustAnchor  string    `json:"trustAnchor,omitempty"`
	Token        string    `json:"token"`
	Listen       string    `json:"listen"`
	Directory    string    `json:"directory"`
	Hosts        []string  `json:"hosts"`
	PreviousLeaf string    `json:"previousLeaf"`
	NextLeaf     string    `json:"nextLeaf"`
	Expires      time.Time `json:"expires"`
}
type FrontendFileSourceReply struct {
	Review *FrontendFileSourceReview `json:"review,omitempty"`
}
type frontendFileSourceApproval struct {
	grant                            *frontendFileAutoGrant
	view                             FrontendFileSourceReview
	p                                Principal
	version, identityVersion         uint64
	source, frame, certHash, keyHash string
}

func frontendFileCertName(listen string) string {
	return "file-source-" + certificateHash([]byte(listen))[:20]
}

// The representative is only the selector. Every hostname of the selected
// certificate remains in the review and the saved authority frame.
func frontendFileSlotHost(r frontendTLSPolicy) string {
	if len(r.Hosts) == 0 {
		return ""
	}
	return slices.Min(r.Hosts)
}

func frontendFileCertNameFor(r frontendTLSPolicy, multiple bool) string {
	if !multiple {
		return frontendFileCertName(r.Listen)
	}
	return frontendFileCertName(r.Listen + "\x00" + frontendFileSlotHost(r))
}

func (g *Gateway) frontendFileFrameLocked(listen, host string) (frontendTLSPolicy, []Spec, bool) {
	rows := g.frontendPoliciesLocked(listen)
	if len(rows) == 1 && host == "" {
		host = frontendFileSlotHost(rows[0])
	}
	for _, row := range rows {
		if host != "" && frontendFileSlotHost(row) == host {
			return g.frontendCustodyFrameLocked(row)
		}
	}
	return frontendTLSPolicy{}, nil, false
}

func (g *Gateway) frontendFileSourceRootLocked(source string) (*os.Root, frontendFileSourcePin, error) {
	var pin frontendFileSourcePin
	refused := fail("frontend_tls_file_source_refused")
	if !frontendFileSourceName.MatchString(source) {
		return nil, pin, refused
	}
	parent, e := openLocalPrivateInputRoot(filepath.Join(filepath.Dir(g.path), frontendFileSourceDirectory))
	if e != nil {
		return nil, pin, refused
	}
	defer parent.Close()
	root, e := openLocalPrivateInputRoot(filepath.Join(filepath.Dir(g.path), frontendFileSourceDirectory, source))
	if e != nil {
		return nil, pin, refused
	}
	info, e := root.Stat(".")
	if e != nil {
		root.Close()
		return nil, pin, refused
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		pin = frontendFileSourcePin{Device: uint64(stat.Dev), Inode: uint64(stat.Ino)}
	}
	return root, pin, nil
}

func (g *Gateway) frontendFileCandidateLocked(source string) (cert, key []byte, pin frontendFileSourcePin, e error) {
	refused := fail("frontend_tls_file_source_refused")
	root, pin, e := g.frontendFileSourceRootLocked(source)
	if e != nil {
		return nil, nil, pin, e
	}
	defer root.Close()
	cert, e = localRead(root, "fullchain.pem", 64<<10)
	if e != nil || len(cert) == 0 {
		return nil, nil, pin, refused
	}
	key, e = localRead(root, "privkey.pem", 4<<10)
	if e != nil || len(key) == 0 {
		clear(key)
		return nil, nil, pin, refused
	}
	// Bound the view to a complete stable pair. Repeated read also detects
	// in-place writes that keep the same inode while another file is read.
	c2, ce := localRead(root, "fullchain.pem", 64<<10)
	k2, ke := localRead(root, "privkey.pem", 4<<10)
	defer clear(k2)
	if ce != nil || ke != nil || !bytes.Equal(cert, c2) || !bytes.Equal(key, k2) {
		clear(key)
		return nil, nil, pin, refused
	}
	return cert, key, pin, nil
}

func (g *Gateway) frontendFileCertificateLocked(row frontendTLSPolicy, raw []byte) (Spec, error) {
	name := frontendFileCertNameFor(row, len(g.frontendPoliciesLocked(row.Listen)) > 1)
	// A generated certificate is dedicated to one listener; never change
	// a shared public inventory record behind other consumers' backs.
	for _, r := range g.state.TLSListeners {
		if r.Certificate == name && (r.Listen != row.Listen || frontendFileSlotHost(r) != frontendFileSlotHost(row)) {
			return Spec{}, fail("frontend_tls_certificate_in_use")
		}
	}
	if g.state.FTP != nil {
		for _, r := range g.state.FTP.Services {
			if r.Certificate == name {
				return Spec{}, fail("frontend_tls_certificate_in_use")
			}
		}
	}
	for _, s := range g.state.Services {
		if s.Name == name && (row.Certificate != name || s.Kind != "certificate") {
			return Spec{}, fail("frontend_tls_certificate_in_use")
		}
	}
	cert := Spec{Kind: "certificate", Name: name, Enabled: true, CertificatePEM: string(raw), CertificateSHA256: certificateHash(raw)}
	if e := validateCertificateSpec(cert); e != nil {
		return Spec{}, e
	}
	chain, e := parsePublicCertificates(raw)
	if e != nil {
		return Spec{}, e
	}
	for _, host := range row.Hosts {
		if !certCoversPattern(chain[0], host) {
			return Spec{}, fail("frontend_tls_hostname_mismatch")
		}
	}
	return cert, nil
}

func sameFileApprovalActor(a, b Principal) bool {
	return a.authority == b.authority && a.Actor == b.Actor && a.Session == b.Session && a.AuthVersion == b.AuthVersion && a.IdentityEpoch == b.IdentityEpoch
}

func (g *Gateway) ManageFrontendFileSource(p Principal, in FrontendFileSourceCommand) (FrontendFileSourceReply, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out FrontendFileSourceReply
	if e := g.frontendTLSOwnerLocked(p); e != nil {
		return out, e
	}
	if in.Version != g.state.Version {
		return out, fail("config_conflict")
	}
	row, rules, ok := g.frontendFileFrameLocked(in.Listen, in.Host)
	if !ok || !frontendFileSourceName.MatchString(in.Source) {
		return out, fail("frontend_tls_file_source_refused")
	}
	for _, peer := range g.state.TLSListeners {
		if peer.Listen == row.Listen && peer.Certificate != row.Certificate && peer.FileSource == in.Source {
			return out, fail("frontend_tls_file_source_refused")
		}
	}
	if in.Action == "disable-auto" {
		if !in.Confirm || in.Automatic || in.Review != "" || row.FileSource != in.Source || row.FileAuto == nil {
			return out, fail("confirmation_required")
		}
		return out, g.disableFrontendFileAutoLocked(row)
	}
	now := g.now()
	frame := string(frontendManualAAD(p.IdentityEpoch, row, rules))
	d := g.frontendFileApproval
	preview := in.Action == "preview"
	if preview {
		if in.Review != "" || in.Confirm {
			return out, fail("invalid_input")
		}
		g.frontendFileApproval = nil
	} else {
		if d == nil || !sameFileApprovalActor(d.p, p) || in.Review != d.view.Token || in.Listen != d.view.Listen || in.Host != d.view.Host || in.Source != d.source ||
			d.frame != frame || d.version != g.state.Version || d.identityVersion != g.state.Identity.Version() || !now.Before(d.view.Expires) {
			return out, fail("approval_binding")
		}
		if in.Action == "cancel" && !in.Confirm {
			g.frontendFileApproval = nil
			return out, nil
		}
		if in.Action != "install" || !in.Confirm || in.Automatic != (d.grant != nil) {
			return out, fail("confirmation_required")
		}
		// A failed or stale confirmation cannot resume when a publisher writes again.
		g.frontendFileApproval = nil
	}
	raw, key, pin, e := g.frontendFileCandidateLocked(in.Source)
	if e != nil {
		return out, e
	}
	defer clear(key)
	keyHash := certificateHash(key)
	if !preview && (d.certHash != certificateHash(raw) || d.keyHash != keyHash) {
		return out, fail("config_conflict")
	}
	cert, e := g.frontendFileCertificateLocked(row, raw)
	if e != nil {
		return out, e
	}
	if g.state.Version >= 9007199254740991 {
		return out, fail("capacity")
	}
	var grant *frontendFileAutoGrant
	if in.Automatic {
		anchor, _, e := frontendFileTrustedChain(cert.CertificatePEM, "", now)
		if e != nil || pin.Inode == 0 {
			return out, fail("frontend_tls_file_trust_refused")
		}
		grant = &frontendFileAutoGrant{Anchor: anchor, Pin: pin, Owner: p.Actor, Epoch: p.IdentityEpoch,
			AuthVersion: p.AuthVersion, IdentityVersion: g.state.Identity.Version(),
			Frame: frontendFileAutoFrame(row, rules, in.Source)}
		if !g.frontendFileAutoAuthorizedLocked(grant, row, rules, in.Source) {
			return out, fail("frontend_tls_file_trust_refused")
		}
		if !preview && *d.grant != *grant {
			return out, fail("config_conflict")
		}
	}
	binding := frontendTLSMaterialBinding{Owner: p.Actor, Certificate: cert.Name, Revision: g.state.Version + 1}
	if preview {
		provider, e := newFrontendTLSProvider()
		if e != nil {
			return out, e
		}
		defer provider.close()
		m, e := provider.stage(binding, raw, key, now)
		if e != nil {
			return out, e
		}
		v := FrontendFileSourceReview{Host: in.Host, Token: NewID(), Listen: row.Listen, Directory: filepath.Join(filepath.Dir(g.path), frontendFileSourceDirectory, in.Source),
			Hosts: append([]string{}, row.Hosts...), PreviousLeaf: row.LeafSHA256, NextLeaf: m.Fingerprint, Expires: now.Add(2 * time.Minute)}
		if grant != nil {
			v.TrustAnchor = grant.Anchor
		}
		g.frontendFileApproval = &frontendFileSourceApproval{grant: grant, view: v, p: p, version: g.state.Version, identityVersion: g.state.Identity.Version(), source: in.Source, frame: frame, certHash: cert.CertificateSHA256, keyHash: keyHash}
		copy := v
		copy.Hosts = append([]string{}, v.Hosts...)
		out.Review = &copy
		return out, nil
	}
	return out, g.publishFrontendFileSourceLocked(row, rules, in.Source, grant, cert, raw, key, p.Actor, d.view.NextLeaf, now)
}

func (g *Gateway) publishFrontendFileSourceLocked(row frontendTLSPolicy, rules []Spec, source string, grant *frontendFileAutoGrant, cert Spec, raw, key []byte, owner, expectedLeaf string, now time.Time) (e error) {
	if g.state.Version >= 9007199254740991 {
		return fail("capacity")
	}
	binding := frontendTLSMaterialBinding{Owner: owner, Certificate: cert.Name, Revision: g.state.Version + 1}
	if g.frontendTLSProvider == nil {
		g.frontendTLSProvider, e = newFrontendTLSProvider()
		if e != nil {
			return e
		}
	}
	m, e := g.frontendTLSProvider.stage(binding, raw, key, now)
	if e != nil {
		return e
	}
	keep := false
	defer func() {
		if !keep {
			_ = g.frontendTLSProvider.lock(m.ID)
		}
	}()
	if m.Fingerprint != expectedLeaf || g.frontendTLSProvider.activate(m.ID, binding, now) != nil {
		return fail("frontend_tls_material_invalid")
	}
	newRow := row
	newRow.FileSource = source
	newRow.FileAuto = grant
	newRow.ManualCustody = NewID()
	newRow.Certificate, newRow.CertificateSHA256 = cert.Name, cert.CertificateSHA256
	newRow.LeafSHA256, newRow.SPKI, newRow.MaterialID = m.Fingerprint, m.SPKI, m.ID
	newRow.MaterialOwner, newRow.MaterialRevision = binding.Owner, binding.Revision
	next := clone(g.state)
	next.Services = replaceCertificateFileSpec(next.Services, cert)
	for i := range next.TLSListeners {
		if next.TLSListeners[i].Listen == row.Listen && next.TLSListeners[i].Certificate == row.Certificate {
			next.TLSListeners[i] = newRow
		}
	}
	if next.AppliedVersion == next.Version {
		next.AppliedVersion++
	}
	next.Version++
	if !validFrontendTLSPolicies(next) {
		return fail("frontend_tls_state_invalid")
	}
	if e = validateServices(next.Services); e != nil {
		return e
	}
	if e = stateCapacity(next); e != nil {
		return e
	}
	before := g.state
	g.state = next
	candidate, e := g.frontendRuntimeLocked(newRow)
	g.state = before
	if e != nil {
		return e
	}
	// A separate immutable filename for B prevents destruction of A while
	// the old state still names it. Only the state commit can select B.
	if e = g.sealFrontendManualLocked(newRow, rules, key); e != nil {
		return e
	}
	if e = g.writer.Save(next); e != nil {
		g.fence(next)
		g.stopFrontendListenerLocked(row.Listen)
		return fail("outcome_unknown")
	}
	g.state = next
	g.frontendManualApproval = nil
	g.cancelInvalidBackendPreflightsLocked()
	if h := g.httpListeners[row.Listen]; h != nil && h.tlsEnabled && h.installFrontendRuntime(candidate) {
		// Existing listeners retain the exact same live upstream and port.
	} else if e = g.applyFrontendTLSLocked(newRow); e != nil {
		return fail("outcome_unknown")
	}
	keep = true
	g.frontendReleaseUnreferencedLocked(before.TLSListeners, false)
	if row.ManualCustody != "" {
		g.forgetFrontendManualFileLocked(row)
	}
	return nil
}
func replaceCertificateFileSpec(services []Spec, cert Spec) []Spec {
	for i := range services {
		if services[i].Name == cert.Name {
			services[i] = cert
			return services
		}
	}
	return append(services, cert)
}
