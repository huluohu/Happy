package core

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"time"
)

const frontendManualDirectory = "frontend-manual-custody-v1"
const frontendManualMaster = "local-seal"

type FrontendManualCustodyCommand struct {
	Action  string `json:"action"`
	Listen  string `json:"listen"`
	Version uint64 `json:"version"`
	Review  string `json:"review,omitempty"`
	Confirm bool   `json:"confirm,omitempty"`
}

type FrontendManualCustodyReview struct {
	Token   string    `json:"token"`
	Listen  string    `json:"listen"`
	Leaf    string    `json:"leaf"`
	Hosts   []string  `json:"hosts"`
	Remove  bool      `json:"remove"`
	Expires time.Time `json:"expires"`
}

type FrontendManualCustodyReply struct {
	Review *FrontendManualCustodyReview `json:"review,omitempty"`
}

type frontendManualApproval struct {
	review                   FrontendManualCustodyReview
	principal                Principal
	version, identityVersion uint64
	frame                    string
}

// ConfigureFrontendManualCustody is only called from trusted private HTTPS
// deployment startup. Failure affects only the opted-in listener, not management.
func (g *Gateway) ConfigureFrontendManualCustody() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if runtime.GOOS != "linux" || g.closed || g.state.WriteBlocked || g.state.Identity == nil || g.frontendManualEnabled {
		return false
	}
	parent, e := openLocalPrivateInputRoot(filepath.Dir(g.path))
	if e != nil {
		return false
	}
	parent.Close()
	g.frontendManualEnabled = true
	if root, e := g.frontendManualRootLocked(false); e == nil {
		defer root.Close()
		ready := map[string]frontendTLSPolicy{}
		for _, row := range copyFrontendPolicies(g.state.TLSListeners) {
			current, rules, ok := g.frontendCustodyFrameLocked(row)
			if !ok || current.ManualCustody == "" {
				continue
			}
			if g.restoreFrontendManualLocked(root, current, rules) {
				ready[row.Listen] = row
			}
		}
		// Stage every retained signer first. An incomplete group stays closed:
		// its listener is published only after the existing whole-group check.
		for _, row := range ready {
			if g.applyFrontendTLSLocked(row) != nil {
				g.stopFrontendListenerLocked(row.Listen)
			}
		}
	}
	return true
}

func frontendManualSlot(listen string) string {
	return "listener-" + certificateHash([]byte(listen)) + ".sealed"
}

func frontendManualRecord(row frontendTLSPolicy) string {
	if row.FileSource != "" {
		return "file-" + row.ManualCustody + ".sealed"
	}
	return frontendManualSlot(row.Listen)
}

func (g *Gateway) frontendManualRootLocked(create bool) (*os.Root, error) {
	data := filepath.Dir(g.path)
	parent, e := openLocalPrivateInputRoot(data)
	if e != nil {
		return nil, e
	}
	defer parent.Close()
	if create {
		if e = parent.Mkdir(frontendManualDirectory, 0700); e != nil && !errors.Is(e, os.ErrExist) {
			return nil, e
		}
		if e = syncOwnedDNSDir(parent); e != nil {
			return nil, e
		}
	}
	return openLocalPrivateInputRoot(filepath.Join(data, frontendManualDirectory))
}

func frontendManualWrite(root *os.Root, name string, raw []byte) error {
	temp := "next-" + NewID()
	f, e := root.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	defer root.Remove(temp)
	n, e := f.Write(raw)
	if e == nil && n != len(raw) {
		e = io.ErrShortWrite
	}
	if e == nil {
		e = f.Sync()
	}
	if c := f.Close(); e == nil {
		e = c
	}
	if e != nil {
		return e
	}
	if e = root.Rename(temp, name); e != nil {
		return e
	}
	return syncOwnedDNSDir(root)
}

func frontendManualAAD(epoch string, row frontendTLSPolicy, rules []Spec) []byte {
	// Only a validated, exact saved route/certificate policy can open this record.
	// Unattended authorization is independently validated and can be switched
	// off without rereading mutable input or unlocking the retained signer.
	row.FileAuto = nil
	raw, _ := json.Marshal(struct {
		Domain, Epoch string
		Policy        frontendTLSPolicy
		Routes        []Spec
	}{frontendManualDirectory, epoch, row, rules})
	return []byte(certificateHash(raw))
}

func (g *Gateway) frontendManualFrameLocked(listen string) (frontendTLSPolicy, []Spec, bool) {
	rows := g.frontendPoliciesLocked(listen)
	if !g.frontendManualEnabled || g.state.Identity == nil || g.state.WriteBlocked || len(rows) != 1 {
		return frontendTLSPolicy{}, nil, false
	}
	return g.frontendCustodyFrameLocked(rows[0])
}

func (g *Gateway) frontendCustodyFrameLocked(row frontendTLSPolicy) (frontendTLSPolicy, []Spec, bool) {
	listen := row.Listen
	if !g.frontendManualEnabled || g.state.Identity == nil || g.state.WriteBlocked ||
		!row.Enabled || row.Locked || row.Pending || len(row.HTTPHosts)+len(row.RedirectHosts) != 0 ||
		(g.nativeSharedTLS != nil && g.nativeSharedTLS.listen == listen) {
		return row, nil, false
	}
	found := false
	for _, job := range g.state.Jobs {
		if job.ID == row.JobID {
			found = job.Operation == frontendTLSOperation && job.Status == "succeeded" && job.Version == row.Revision
			break
		}
	}
	if !found {
		return row, nil, false
	}
	var rules []Spec
	for _, s := range g.state.Services {
		if s.Listen != listen {
			continue
		}
		if s.Kind != "http" || !s.Enabled || s.FrontendProtocol != "https" {
			return row, nil, false
		}
		rules = append(rules, copySpec(s))
	}
	slices.SortFunc(rules, func(a, b Spec) int {
		if a.Name < b.Name {
			return -1
		}
		if a.Name > b.Name {
			return 1
		}
		return 0
	})
	return row, rules, len(rules) > 0
}

func frontendManualReadMaster(root *os.Root, create bool) ([]byte, error) {
	b, e := localRead(root, frontendManualMaster, 32)
	if e == nil && b == nil && create {
		b = make([]byte, 32)
		if _, e = rand.Read(b); e == nil {
			e = frontendManualWrite(root, frontendManualMaster, b)
		}
	}
	if e != nil || len(b) != 32 {
		clear(b)
		return nil, fail("frontend_tls_custody_unavailable")
	}
	return b, nil
}

func (g *Gateway) restoreFrontendManualLocked(root *os.Root, row frontendTLSPolicy, rules []Spec) bool {
	key, e := frontendManualReadMaster(root, false)
	if e != nil {
		return false
	}
	defer clear(key)
	aead, e := frontendTLSCipher(key)
	if e != nil {
		return false
	}
	sealed, e := localRead(root, frontendManualRecord(row), 4224)
	if e != nil || len(sealed) <= aead.NonceSize() {
		return false
	}
	n := aead.NonceSize()
	raw, e := aead.Open(nil, sealed[:n], sealed[n:], frontendManualAAD(g.state.Identity.Epoch(), row, rules))
	if e != nil {
		return false
	}
	defer clear(raw)
	cert, e := g.frontendCertificateLocked(row.Certificate)
	if e != nil || cert.CertificateSHA256 != row.CertificateSHA256 {
		return false
	}
	if g.frontendTLSProvider == nil {
		g.frontendTLSProvider, e = newFrontendTLSProvider()
		if e != nil {
			return false
		}
	}
	m, e := g.frontendTLSProvider.stageExact(row.materialBinding(), []byte(cert.CertificatePEM), raw, g.now(), row.MaterialID)
	if e != nil {
		return false
	}
	if m.Fingerprint != row.LeafSHA256 || m.SPKI != row.SPKI ||
		g.frontendTLSProvider.activate(row.MaterialID, row.materialBinding(), g.now()) != nil {
		_ = g.frontendTLSProvider.lock(row.MaterialID)
		return false
	}
	return true
}

func (g *Gateway) ManageFrontendManualCustody(p Principal, in FrontendManualCustodyCommand, key []byte) (FrontendManualCustodyReply, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out FrontendManualCustodyReply
	if e := g.frontendTLSOwnerLocked(p); e != nil {
		return out, e
	}
	if in.Version != g.state.Version {
		return out, fail("config_conflict")
	}
	row, rules, ok := g.frontendManualFrameLocked(in.Listen)
	if !ok {
		return out, fail("frontend_tls_custody_unavailable")
	}
	now := g.now()
	frame := string(frontendManualAAD(p.IdentityEpoch, row, rules))
	if in.Action == "preview" || in.Action == "preview-remove" {
		remove := in.Action == "preview-remove"
		if in.Review != "" || in.Confirm || len(key) > 0 || remove != (row.ManualCustody != "") {
			return out, fail("invalid_input")
		}
		if !remove {
			if _, e := g.frontendRuntimeLocked(row); e != nil {
				return out, e
			}
		}
		r := FrontendManualCustodyReview{Token: NewID(), Listen: row.Listen, Leaf: row.LeafSHA256, Hosts: append([]string{}, row.Hosts...), Remove: remove, Expires: now.Add(2 * time.Minute)}
		g.frontendManualApproval = &frontendManualApproval{r, p, g.state.Version, g.state.Identity.Version(), frame}
		visible := r
		visible.Hosts = append([]string{}, r.Hosts...)
		out.Review = &visible
		return out, nil
	}
	d := g.frontendManualApproval
	if d == nil || in.Review != d.review.Token || in.Listen != d.review.Listen || (p.authority != d.principal.authority || p.Actor != d.principal.Actor || p.Session != d.principal.Session || p.AuthVersion != d.principal.AuthVersion || p.IdentityEpoch != d.principal.IdentityEpoch) ||
		d.identityVersion != g.state.Identity.Version() || d.version != g.state.Version || d.frame != frame || !now.Before(d.review.Expires) {
		return out, fail("approval_binding")
	}
	if in.Action == "cancel" && !in.Confirm && len(key) == 0 {
		g.frontendManualApproval = nil
		return out, nil
	}
	if !in.Confirm || (d.review.Remove && (in.Action != "remove" || len(key) != 0)) || (!d.review.Remove && (in.Action != "install" || len(key) == 0)) {
		return out, fail("confirmation_required")
	}
	next := clone(g.state)
	if next.Version >= 9007199254740991 {
		return out, fail("capacity")
	}
	wasApplied := next.AppliedVersion == next.Version
	newRow := row
	if d.review.Remove {
		newRow.ManualCustody = ""
		newRow.FileSource = ""
		newRow.FileAuto = nil
	} else {
		cert, e := g.frontendCertificateLocked(row.Certificate)
		if e != nil || cert.CertificateSHA256 != row.CertificateSHA256 {
			return out, fail("frontend_tls_certificate_unavailable")
		}
		if _, e = g.frontendRuntimeLocked(row); e != nil {
			return out, e
		}
		provider, e := newFrontendTLSProvider()
		if e != nil {
			return out, e
		}
		defer provider.close()
		m, e := provider.stage(row.materialBinding(), []byte(cert.CertificatePEM), key, now)
		if e != nil || m.Fingerprint != row.LeafSHA256 || m.SPKI != row.SPKI {
			return out, fail("frontend_tls_material_invalid")
		}
		newRow.ManualCustody = NewID()
		if e = g.sealFrontendManualLocked(newRow, rules, key); e != nil {
			return out, e
		}
	}
	for i := range next.TLSListeners {
		if next.TLSListeners[i].Listen == row.Listen {
			next.TLSListeners[i] = newRow
		}
	}
	next.Version++
	if wasApplied {
		next.AppliedVersion = next.Version
	}
	if e := stateCapacity(next); e != nil {
		return out, e
	}
	if !validFrontendTLSPolicies(next) {
		return out, fail("frontend_tls_state_invalid")
	}
	if e := g.writer.Save(next); e != nil {
		g.frontendManualApproval = nil
		g.fence(next)
		g.stopFrontendListenerLocked(row.Listen)
		return out, fail("outcome_unknown")
	}
	g.state = next
	g.frontendManualApproval = nil
	g.cancelInvalidBackendPreflightsLocked()
	if d.review.Remove {
		g.forgetFrontendManualFileLocked(row)
	}
	return out, nil
}

func (g *Gateway) sealFrontendManualLocked(row frontendTLSPolicy, rules []Spec, key []byte) error {
	root, e := g.frontendManualRootLocked(true)
	if e != nil {
		return fail("frontend_tls_custody_unavailable")
	}
	defer root.Close()
	name := frontendManualRecord(row)
	if previous, e := localRead(root, name, 4224); e != nil || (row.FileSource != "" && previous != nil) {
		return fail("frontend_tls_custody_unavailable")
	}
	allowNewMaster := true
	for _, policy := range g.state.TLSListeners {
		if policy.ManualCustody != "" {
			allowNewMaster = false
			break
		}
	}
	master, e := frontendManualReadMaster(root, allowNewMaster)
	if e != nil {
		return e
	}
	defer clear(master)
	aead, e := frontendTLSCipher(master)
	if e != nil {
		return fail("frontend_tls_custody_unavailable")
	}
	nonce := make([]byte, aead.NonceSize())
	if _, e = rand.Read(nonce); e != nil {
		return fail("frontend_tls_custody_unavailable")
	}
	sealed := aead.Seal(nonce, nonce, key, frontendManualAAD(g.state.Identity.Epoch(), row, rules))
	if e = frontendManualWrite(root, name, sealed); e != nil {
		return fail("frontend_tls_custody_unavailable")
	}
	return nil
}

func (g *Gateway) forgetFrontendManualFileLocked(row frontendTLSPolicy) {
	root, e := g.frontendManualRootLocked(false)
	if e != nil {
		return
	}
	defer root.Close()
	// After the state commit, leftover bytes (e.g. read-only disk) do not
	// constitute an approval and cannot be activated even if put back.
	if root.Remove(frontendManualRecord(row)) == nil {
		_ = syncOwnedDNSDir(root)
	}
}
