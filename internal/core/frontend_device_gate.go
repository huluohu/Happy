package core

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

const frontendDeviceLimit = 32

type frontendDeviceRow struct {
	ID      string    `json:"id"`
	Label   string    `json:"label"`
	Expires time.Time `json:"expires"`
	Revoked bool      `json:"revoked"`
	Root    []byte    `json:"root"`
}

type frontendDeviceDisk struct {
	Epoch    string                `json:"epoch"`
	Revision uint64                `json:"revision"`
	Host     string                `json:"host,omitempty"`
	Listen   string                `json:"listen,omitempty"`
	Devices  []frontendDeviceRow   `json:"devices"`
	CA       *frontendDeviceCADisk `json:"ca,omitempty"`
}

func (d *frontendDeviceDisk) UnmarshalJSON(raw []byte) error {
	type disk frontendDeviceDisk
	if strictObject(raw, map[string]bool{"epoch": true, "revision": true, "host": true, "listen": true, "devices": true, "ca": true}, (*disk)(d)) != nil || d.Epoch == "" || d.Revision == 0 {
		return fail("frontend_device_state_invalid")
	}
	return nil
}

func (d *frontendDeviceRow) UnmarshalJSON(raw []byte) error {
	type row frontendDeviceRow
	if strictObject(raw, map[string]bool{"id": true, "label": true, "expires": true, "revoked": true, "root": true}, (*row)(d)) != nil {
		return fail("frontend_device_state_invalid")
	}
	return nil
}

type FrontendDeviceInfo struct {
	CA      string    `json:"ca,omitempty"`
	ID      string    `json:"id"`
	Label   string    `json:"label"`
	Expires time.Time `json:"expires"`
	Revoked bool      `json:"revoked"`
}
type FrontendDeviceGateView struct {
	CA       *FrontendDeviceCAInfo `json:"ca,omitempty"`
	Revision uint64                `json:"revision"`
	Host     string                `json:"host,omitempty"`
	Listen   string                `json:"listen,omitempty"`
	Devices  []FrontendDeviceInfo  `json:"devices"`
}
type FrontendDeviceCommand struct {
	CertPEM       string  `json:"certPEM,omitempty"`
	KeyPEM        string  `json:"keyPEM,omitempty"`
	CAFingerprint string  `json:"caFingerprint,omitempty"`
	CAPassword    string  `json:"caPassword,omitempty"`
	Action        string  `json:"action"`
	Revision      *uint64 `json:"revision"`
	Confirm       bool    `json:"confirm"`
	Host          string  `json:"host,omitempty"`
	Listen        string  `json:"listen,omitempty"`
	Label         string  `json:"label,omitempty"`
	ID            string  `json:"id,omitempty"`
	Password      string  `json:"password,omitempty"`
}
type FrontendDeviceReply struct {
	CAReview *FrontendDeviceCAInfo  `json:"caReview,omitempty"`
	State    FrontendDeviceGateView `json:"state"`
	PFX      string                 `json:"pfx,omitempty"`
}

// Immutable view atomically replaced after private state is durably saved.
type frontendDeviceGate struct {
	host, listen string
	roots        *x509.CertPool
	allowed      map[string]time.Time
}

func frontendDeviceLabel(s string) bool {
	if s == "" || len(s) > 160 || !utf8.ValidString(s) || utf8.RuneCountInString(s) > 40 || strings.TrimSpace(s) != s {
		return false
	}
	for _, ch := range s {
		if unicode.IsControl(ch) || unicode.In(ch, unicode.Cf) {
			return false
		}
	}
	return true
}

func compileFrontendDeviceGate(d *frontendDeviceDisk) (*frontendDeviceGate, error) {
	if d == nil {
		return nil, nil
	}
	bad := fail("frontend_device_state_invalid")
	if d.Revision == 0 || len(d.Devices) > frontendDeviceLimit || (d.Host == "") != (d.Listen == "") {
		return nil, bad
	}
	if d.Host != "" {
		host, e := canonicalBusinessDomain(d.Host)
		a, err := netip.ParseAddrPort(d.Listen)
		if e != nil || host != d.Host || err != nil || !a.Addr().Is4() || a.Port() < 1024 || a.String() != d.Listen {
			return nil, bad
		}
	}
	v := &frontendDeviceGate{host: d.Host, listen: d.Listen, roots: x509.NewCertPool(), allowed: map[string]time.Time{}}
	if d.CA != nil {
		if _, err := d.CA.root(); err != nil {
			return nil, bad
		}
	}
	seen := map[string]bool{}
	for _, row := range d.Devices {
		if !frontendHex(row.ID, 32) || seen[row.ID] || !frontendDeviceLabel(row.Label) || row.Expires.IsZero() || len(row.Root) > 4096 {
			return nil, bad
		}
		c, e := frontendDeviceRoot(row.Root)
		if e != nil || row.Expires.After(c.NotAfter) || !row.Expires.After(c.NotBefore) {
			return nil, bad
		}
		seen[row.ID] = true
		if !row.Revoked {
			v.roots.AddCert(c)
			v.allowed[row.ID] = row.Expires
		}
	}
	return v, nil
}
func (v *frontendDeviceGate) protects(host string) bool {
	return v != nil && v.host != "" && frontendSNIEqual(host, v.host)
}
func (v *frontendDeviceGate) allows(host, listen string, cs *tls.ConnectionState, now time.Time) bool {
	if !v.protects(host) {
		return true
	}
	if listen != v.listen || cs == nil || cs.DidResume || !frontendSNIEqual(cs.ServerName, v.host) || len(cs.PeerCertificates) == 0 || len(cs.VerifiedChains) == 0 {
		return false
	}
	leaf := cs.PeerCertificates[0]
	return now.Before(v.allowed[certificateHash(leaf.Raw)]) && !now.Before(leaf.NotBefore) && now.Before(leaf.NotAfter)
}

func issueFrontendDevice(label, password string, now time.Time) (frontendDeviceRow, []byte, error) {
	return issueFrontendDeviceWithCA(label, password, now, nil, nil)
}

func issueFrontendDeviceWithCA(label, password string, now time.Time, root *x509.Certificate, signer crypto.Signer) (frontendDeviceRow, []byte, error) {
	var row frontendDeviceRow
	if !frontendDeviceLabel(label) || len(password) < 12 || len(password) > 96 || !utf8.ValidString(password) || strings.ContainsRune(password, 0) {
		return row, nil, fail("invalid_input")
	}
	bad := fail("storage_failed")
	now = now.UTC().Truncate(time.Second)
	start, end := now.Add(-time.Minute), now.Add(90*24*time.Hour)
	serial := func() (*big.Int, error) {
		v, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		if e == nil {
			v.Add(v, big.NewInt(1))
		}
		return v, e
	}
	if root == nil {
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			return row, nil, bad
		}
		rn, e := serial()
		if e != nil {
			return row, nil, bad
		}
		parent := &x509.Certificate{SerialNumber: rn, Subject: pkix.Name{CommonName: "Happy device " + rn.Text(16)}, NotBefore: start, NotAfter: end, IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign}
		raw, e := x509.CreateCertificate(rand.Reader, parent, parent, key.Public(), key)
		if e != nil {
			return row, nil, bad
		}
		root, e = x509.ParseCertificate(raw)
		if e != nil {
			return row, nil, bad
		}
		signer = key
	} else {
		if signer == nil || now.Before(root.NotBefore) || !now.Before(root.NotAfter) {
			return row, nil, fail("invalid_input")
		}
		if root.NotBefore.After(start) {
			start = root.NotBefore
		}
		if root.NotAfter.Before(end) {
			end = root.NotAfter
		}
	}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return row, nil, bad
	}
	ln, e := serial()
	if e != nil {
		return row, nil, bad
	}
	child := &x509.Certificate{SerialNumber: ln, Subject: pkix.Name{CommonName: label}, NotBefore: start, NotAfter: end, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, e := x509.CreateCertificate(rand.Reader, child, root, key.Public(), signer)
	if e != nil {
		return row, nil, bad
	}
	leaf, e := x509.ParseCertificate(der)
	if e != nil {
		return row, nil, bad
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	if _, e = leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, CurrentTime: now}); e != nil {
		return row, nil, fail("invalid_input")
	}
	pfx, e := pkcs12.Modern2023.Encode(key, leaf, []*x509.Certificate{root}, password)
	if e != nil {
		return row, nil, bad
	}
	return frontendDeviceRow{ID: certificateHash(der), Label: label, Expires: end, Root: root.Raw}, pfx, nil
}

func frontendDeviceGateStatus(d *frontendDeviceDisk) FrontendDeviceGateView {
	out := FrontendDeviceGateView{Devices: []FrontendDeviceInfo{}}
	if d == nil {
		return out
	}
	out.Revision, out.Host, out.Listen = d.Revision, d.Host, d.Listen
	if d.CA != nil {
		if root, e := d.CA.root(); e == nil {
			out.CA = frontendDeviceCAInfo(root)
		}
	}
	for _, x := range d.Devices {
		entry := FrontendDeviceInfo{ID: x.ID, Label: x.Label, Expires: x.Expires, Revoked: x.Revoked}
		if out.CA != nil && certificateHash(x.Root) == out.CA.Fingerprint {
			entry.CA = out.CA.Fingerprint
		}
		out.Devices = append(out.Devices, entry)
	}
	return out
}

func (g *Gateway) ReadFrontendDeviceGate(p Principal) (FrontendDeviceGateView, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.frontendTLSOwnerLocked(p); e != nil {
		return FrontendDeviceGateView{}, e
	}
	if g.frontendDeviceUnknown {
		return FrontendDeviceGateView{}, fail("recovery_required")
	}
	return frontendDeviceGateStatus(g.state.FrontendDevices), nil
}

func (g *Gateway) SetFrontendDeviceGate(p Principal, in FrontendDeviceCommand) (FrontendDeviceReply, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out FrontendDeviceReply
	if e := g.frontendTLSOwnerLocked(p); e != nil {
		return out, e
	}
	if g.closed || g.frontendDeviceUnknown {
		return out, fail("recovery_required")
	}
	d := frontendDeviceDisk{Epoch: g.state.Identity.Epoch(), Devices: []frontendDeviceRow{}}
	if old := g.state.FrontendDevices; old != nil {
		d = *old
		d.Devices = slices.Clone(old.Devices)
	}
	if in.Revision == nil || *in.Revision != d.Revision || d.Revision >= (1<<53)-1 {
		return out, fail("config_conflict")
	}
	bad := fail("invalid_input")
	emptyIssue := in.Host == "" && in.Listen == "" && in.ID == "" && in.Label == "" && in.Password == ""
	if in.Action == "review-ca" {
		if in.Confirm || d.CA != nil || !emptyIssue || in.KeyPEM != "" || in.CAFingerprint != "" || in.CAPassword != "" {
			return out, bad
		}
		root, e := frontendReviewedDeviceRoot(in.CertPEM, g.now())
		if e != nil {
			return out, e
		}
		out.State = frontendDeviceGateStatus(g.state.FrontendDevices)
		out.CAReview = frontendDeviceCAInfo(root)
		return out, nil
	}
	if !in.Confirm {
		return out, fail("config_conflict")
	}
	if in.Action != "import-ca" && (in.CertPEM != "" || in.KeyPEM != "") {
		return out, bad
	}
	if in.Action != "import-ca" && in.Action != "retire-ca" && in.Action != "issue" && in.Action != "reissue" && (in.CAFingerprint != "" || in.CAPassword != "") {
		return out, bad
	}
	issue := func(label string) (frontendDeviceRow, []byte, error) {
		if in.CAFingerprint == "" && in.CAPassword == "" {
			return issueFrontendDevice(label, in.Password, g.now())
		}
		if in.CAPassword == in.Password {
			return frontendDeviceRow{}, nil, bad
		}
		root, key, e := d.CA.unlock(in.CAFingerprint, in.CAPassword, d.Epoch, g.now())
		if e != nil {
			return frontendDeviceRow{}, nil, e
		}
		return issueFrontendDeviceWithCA(label, in.Password, g.now(), root, key)
	}
	var pfx []byte
	defer func() { clear(pfx) }()
	switch in.Action {
	case "import-ca":
		if !emptyIssue || d.CA != nil {
			return out, bad
		}
		root, e := frontendReviewedDeviceRoot(in.CertPEM, g.now())
		if e != nil || in.CAFingerprint != certificateHash(root.Raw) {
			return out, bad
		}
		d.CA, e = sealFrontendDeviceCA(root, in.CertPEM, in.KeyPEM, in.CAPassword, d.Epoch)
		if e != nil {
			return out, e
		}
	case "retire-ca":
		if !emptyIssue || d.CA == nil || in.CAPassword != "" || in.CAFingerprint != certificateHash(d.CA.Root) {
			return out, bad
		}
		// Removing the CA's key and revoking every one of its enrolled leaves
		// is one update. Bringing back the signer cannot revive the old rows.
		d.CA = nil
		for i := range d.Devices {
			if certificateHash(d.Devices[i].Root) == in.CAFingerprint {
				d.Devices[i].Revoked = true
			}
		}
	case "issue":
		if in.Host != "" || in.Listen != "" || in.ID != "" || len(d.Devices) >= frontendDeviceLimit {
			return out, bad
		}
		var row frontendDeviceRow
		var e error
		row, pfx, e = issue(in.Label)
		if e != nil {
			return out, e
		}
		d.Devices = append(d.Devices, row)
	case "reissue":
		if in.Host != "" || in.Listen != "" || in.Label != "" {
			return out, bad
		}
		idx := slices.IndexFunc(d.Devices, func(x frontendDeviceRow) bool { return x.ID == in.ID && !x.Revoked })
		if idx < 0 {
			return out, bad
		}
		var row frontendDeviceRow
		var e error
		expectedCA := ""
		if d.CA != nil && certificateHash(d.Devices[idx].Root) == certificateHash(d.CA.Root) {
			expectedCA = certificateHash(d.CA.Root)
		}
		if in.CAFingerprint != expectedCA {
			return out, bad
		}
		row, pfx, e = issue(d.Devices[idx].Label)
		if e != nil {
			return out, e
		}
		// The old leaf and its root leave the allowlist in the same durable
		// update that installs the replacement. No extra device slot is used.
		d.Devices[idx] = row
	case "revoke":
		if in.Password != "" || in.Label != "" || in.Host != "" || in.Listen != "" {
			return out, bad
		}
		idx := slices.IndexFunc(d.Devices, func(x frontendDeviceRow) bool { return x.ID == in.ID && !x.Revoked })
		if idx < 0 {
			return out, bad
		}
		d.Devices[idx].Revoked = true
	case "protect":
		if d.Host != "" || in.Password != "" || in.Label != "" || in.ID != "" {
			return out, bad
		}
		host, e := canonicalBusinessDomain(in.Host)
		policy, ok := g.frontendPolicyLocked(in.Listen)
		if e != nil || !ok || !policy.Enabled || policy.Pending || g.httpListeners[in.Listen] == nil || !slices.ContainsFunc(d.Devices, func(x frontendDeviceRow) bool { return !x.Revoked && g.now().Before(x.Expires) }) {
			return out, bad
		}
		if !slices.ContainsFunc(g.state.Services, func(x Spec) bool {
			return isHTTPService(x) && x.Enabled && x.Listen == in.Listen && x.HTTPHost == net.JoinHostPort(host, listenPortString(in.Listen))
		}) {
			return out, bad
		}
		approved := false
		for _, row := range g.frontendPoliciesLocked(in.Listen) {
			for _, name := range row.Hosts {
				if frontendSNIEqual(name, host) {
					approved = true
				}
			}
		}
		if !approved {
			return out, bad
		}
		d.Host, d.Listen = host, in.Listen
	case "clear":
		if d.Host == "" || in.Host != d.Host || in.Listen != d.Listen || in.Password != "" || in.Label != "" || in.ID != "" {
			return out, bad
		}
		d.Host, d.Listen = "", ""
	default:
		return out, bad
	}
	d.Revision++
	v, e := compileFrontendDeviceGate(&d)
	if e != nil {
		return out, e
	}
	next := g.state
	next.FrontendDevices = &d
	next.Schema = max(next.Schema, 4)
	if e = g.writer.Save(next); e != nil {
		g.frontendDeviceUnknown = true
		if old := g.frontendDeviceRuntime.Load(); old != nil && old.host != "" {
			v = &frontendDeviceGate{host: old.host, listen: old.listen}
		} else if d.Host != "" {
			v = &frontendDeviceGate{host: d.Host, listen: d.Listen}
		}
		g.frontendDeviceRuntime.Store(v)
		return out, fail("outcome_unknown")
	}
	g.state.FrontendDevices, g.state.Schema = &d, next.Schema
	g.frontendDeviceRuntime.Store(v)
	out.State = frontendDeviceGateStatus(&d)
	if len(pfx) > 0 {
		out.PFX = base64.StdEncoding.EncodeToString(pfx)
	}
	return out, nil
}

func listenPortString(address string) string { _, p, _ := net.SplitHostPort(address); return p }
