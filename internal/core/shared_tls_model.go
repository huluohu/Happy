package core

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
)

const sharedTLSModelPurpose = "listener-tls-model-v1"

type SharedTLSBindingDraft struct {
	Reference        SignerStageDraft
	ExpectedRevision uint64
}

// No real TLS config/signer/socket is exposed. Only synthetic test backends
// implement candidate/coordinator; production source remains unconfigured.
type sharedTLSModelCandidate interface {
	Binding() signerReferencePublication
	Check(context.Context) error
	Close() error
}
type sharedTLSModelBackend interface {
	signerReferenceBackend
	PrepareSharedTLS(context.Context, signerReferencePublication) (sharedTLSModelCandidate, error)
	// Atomically check signer generation/publication-head before invoking publish.
	// No gateway reentry, key export, deferred callback or mutation during prepare.
	PublishSharedTLS(context.Context, signerReferencePublication, sharedTLSModelCandidate, func() error) (signerReferenceDecision, error)
}
type SharedTLSModelObservation struct {
	Mode                string `json:"mode"`
	Revision            uint64 `json:"revision"`
	CertificateSHA256   string `json:"certificateSHA256"`
	SPKISHA256          string `json:"spkiSHA256"`
	ActualTLS           bool   `json:"actualTLS"`
	ActivationAvailable bool   `json:"activationAvailable"`
}
type sharedTLSModelVersion struct {
	publication               signerReferencePublication
	candidate                 sharedTLSModelCandidate
	refs                      int
	retired, closed, retained bool
}
type sharedTLSModelState struct {
	active *sharedTLSModelVersion
	fenced bool
}
type sharedTLSModelBorrowData struct {
	g        *Gateway
	version  *sharedTLSModelVersion
	released bool
}
type sharedTLSModelBorrow struct{ *sharedTLSModelBorrowData }

func (sharedTLSModelBorrow) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[synthetic TLS model lease]")
}
func (sharedTLSModelBorrow) MarshalJSON() ([]byte, error) {
	return []byte(`"[synthetic TLS model lease]"`), nil
}

func (g *Gateway) StageSharedTLSBinding(ctx context.Context, p Principal, d SharedTLSBindingDraft) (SignerStageView, error) {
	return g.stageSignerReference(ctx, p, d.Reference, sharedTLSModelPurpose, d.ExpectedRevision)
}
func (g *Gateway) CommitSharedTLSBinding(ctx context.Context, p Principal, id, key string) (SignerReferenceReceipt, error) {
	return g.commitSignerReference(ctx, p, id, key, sharedTLSModelPurpose)
}

// Exact distinct business DNS names only in this first model; IP/multi-cert and
// actual TLS protocol/transport are future qualification, not silently enabled.
func (g *Gateway) sharedTLSMaterialLocked(p signerReferencePublication, expected bool) ([]string, error) {
	bad := func() ([]string, error) { return nil, fail("tls_model_unavailable") }
	if p.Purpose != sharedTLSModelPurpose || p.TLSRevision >= 9007199254740991 {
		return bad()
	}
	state := g.sharedTLSModels[p.Listen]
	if expected {
		revision := uint64(0)
		if state != nil {
			if state.fenced {
				return bad()
			}
			if state.active != nil {
				revision = state.active.publication.TLSRevision + 1
			}
		}
		if revision != p.TLSRevision {
			return nil, fail("tls_model_conflict")
		}
	}
	var cert Spec
	for _, s := range g.state.Services {
		if s.Name == p.Binding.Certificate && s.Kind == "certificate" && s.Enabled {
			cert = s
			break
		}
	}
	observed, e := inspectPublicCertificates([]byte(cert.CertificatePEM), p.Hostname, g.now())
	if e != nil || observed.SHA256 != p.Binding.CertificateSHA256 || !observed.CurrentlyValid || observed.HostnameStatus != "matched" {
		return bad()
	}
	certs, e := parsePublicCertificates([]byte(cert.CertificatePEM))
	if e != nil || len(certs) == 0 {
		return bad()
	}
	names := []string{}
	primary := false
	for _, s := range g.state.Services {
		if s.Listen != p.Listen {
			continue
		}
		if !isHTTPService(s) {
			return bad()
		}
		host, _, e := net.SplitHostPort(s.HTTPHost)
		if e != nil || host == "" || net.ParseIP(host) != nil || !canonicalManagementHost(strings.ToLower(host)) || strings.EqualFold(host, g.managementHost) || strings.EqualFold(host, "localhost") || certs[0].VerifyHostname(host) != nil {
			return bad()
		}
		if strings.EqualFold(host, p.Hostname) {
			primary = true
		}
		found := false
		for _, name := range names {
			if strings.EqualFold(name, host) {
				found = true
			}
		}
		if !found {
			names = append(names, strings.ToLower(host))
		}
	}
	if !primary || len(names) == 0 || len(names) > 128 {
		return bad()
	}
	return names, nil
}
func prepareSharedTLSModel(ctx context.Context, b sharedTLSModelBackend, p signerReferencePublication) (v *sharedTLSModelVersion, err error) {
	defer func() {
		if recover() != nil {
			err = fail("tls_model_unavailable")
		}
	}()
	candidate, e := b.PrepareSharedTLS(ctx, p)
	if candidate != nil {
		v = &sharedTLSModelVersion{publication: p, candidate: candidate}
	}
	if e != nil || candidate == nil || ctx.Err() != nil {
		return v, fail("tls_model_unavailable")
	}
	if candidate.Binding() != p || candidate.Check(ctx) != nil {
		return v, fail("tls_model_unavailable")
	}
	return v, nil
}
func checkSharedTLSCandidate(ctx context.Context, c sharedTLSModelCandidate) (err error) {
	defer func() {
		if recover() != nil {
			err = fail("tls_model_unavailable")
		}
	}()
	if ctx == nil || ctx.Err() != nil || c.Check(ctx) != nil {
		return fail("tls_model_unavailable")
	}
	return nil
}
func closeSharedTLSCandidate(c sharedTLSModelCandidate) (err error) {
	defer func() {
		if recover() != nil {
			err = fail("tls_model_unavailable")
		}
	}()
	if c.Close() != nil {
		return fail("tls_model_unavailable")
	}
	return nil
}
func (g *Gateway) closeSharedTLSVersionLocked(v *sharedTLSModelVersion) {
	if v == nil || v.closed {
		return
	}
	v.closed = true
	if closeSharedTLSCandidate(v.candidate) != nil {
		g.sharedTLSCleanupFailed = true
		if v.retained {
			g.fenceSharedTLSLocked(v.publication.Listen)
		}
	}
}
func (g *Gateway) fenceSharedTLSLocked(listener string) {
	if g.sharedTLSModels == nil {
		g.sharedTLSModels = map[string]*sharedTLSModelState{}
	}
	state := g.sharedTLSModels[listener]
	if state == nil {
		state = &sharedTLSModelState{}
		g.sharedTLSModels[listener] = state
	}
	state.fenced = true
}
func (g *Gateway) closeSharedTLSModelsLocked() {
	for _, v := range g.sharedTLSVersions {
		v.retired = true
		if v.refs == 0 {
			g.closeSharedTLSVersionLocked(v)
		}
	}
}
func invokeSharedTLSModel(ctx context.Context, b sharedTLSModelBackend, p signerReferencePublication, c sharedTLSModelCandidate, publish func() error) (state string) {
	state = "unknown"
	defer func() {
		if recover() != nil {
			state = "unknown"
		}
	}()
	d, e := b.PublishSharedTLS(ctx, p, c, publish)
	if e == nil && d.ID == p.ID && d.Digest == p.Digest && (d.State == "confirmed" || d.State == "not_applied") {
		return d.State
	}
	return state
}

// Called with Gateway.mu held. Gate closes before return; a retained callback
// can only return an error later, never mutate Gateway state after this scope.
func (g *Gateway) publishSharedTLSModelLocked(ctx context.Context, p Principal, s *signerReferenceStage, v *sharedTLSModelVersion, b sharedTLSModelBackend) string {
	var gate sync.Mutex
	live := true
	called := false
	violation := false
	swapped := false
	var old *sharedTLSModelVersion
	publish := func() error {
		gate.Lock()
		defer gate.Unlock()
		if !live || called {
			violation = true
			return fail("reference_consumed")
		}
		called = true
		if ctx.Err() != nil {
			return fail("signer_cancelled")
		}
		if e := g.referenceOwnerLocked(p); e != nil {
			return e
		}
		if e := g.referenceJournalGuardLocked(true); e != nil {
			return e
		}
		if e := g.referenceCurrentLocked(s); e != nil {
			return e
		}
		if len(g.sharedTLSVersions) >= 64 {
			return fail("reference_capacity")
		}
		if g.sharedTLSModels == nil {
			g.sharedTLSModels = map[string]*sharedTLSModelState{}
		}
		state := g.sharedTLSModels[s.publication.Listen]
		if state == nil {
			state = &sharedTLSModelState{}
			g.sharedTLSModels[s.publication.Listen] = state
		}
		old = state.active
		if old != nil {
			old.retired = true
		}
		state.active = v
		v.retained = true
		g.sharedTLSVersions = append(g.sharedTLSVersions, v)
		swapped = true
		return nil
	}
	outcome := invokeSharedTLSModel(ctx, b, s.publication, v.candidate, publish)
	gate.Lock()
	live = false
	didSwap, bad := swapped, violation
	gate.Unlock()
	if bad || (outcome == "confirmed" && !didSwap) || (outcome == "not_applied" && didSwap) {
		outcome = "unknown"
	}
	if old != nil && old.refs == 0 {
		g.closeSharedTLSVersionLocked(old)
	}
	state := g.sharedTLSModels[s.publication.Listen]
	if outcome == "unknown" || state != nil && state.fenced {
		g.fenceSharedTLSLocked(s.publication.Listen)
		outcome = "unknown"
	}
	return outcome
}
func (g *Gateway) sharedTLSVersionUsableLocked(ctx context.Context, v *sharedTLSModelVersion) error {
	if g.closed || v.closed {
		return fail("tls_model_unavailable")
	}
	if _, e := g.sharedTLSMaterialLocked(v.publication, false); e != nil {
		return e
	}
	digest, _, e := g.referenceDigestLocked(v.publication)
	if e != nil || digest != v.publication.Digest {
		return fail("tls_model_unavailable")
	}
	return checkSharedTLSCandidate(ctx, v.candidate)
}
func (g *Gateway) acquireSharedTLSModel(ctx context.Context, listener, serverName string) (*sharedTLSModelBorrow, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.referenceJournalGuardLocked(false); e != nil {
		return nil, e
	}
	state := g.sharedTLSModels[listener]
	if state == nil || state.fenced || state.active == nil || g.sharedTLSBorrowCount >= 128 {
		return nil, fail("tls_model_unavailable")
	}
	names, e := g.sharedTLSMaterialLocked(state.active.publication, false)
	if e != nil {
		return nil, e
	}
	match := false
	for _, name := range names {
		if strings.EqualFold(name, serverName) {
			match = true
		}
	}
	if !match {
		return nil, fail("tls_model_unavailable")
	}
	if e = g.sharedTLSVersionUsableLocked(ctx, state.active); e != nil {
		return nil, e
	}
	state.active.refs++
	g.sharedTLSBorrowCount++
	return &sharedTLSModelBorrow{&sharedTLSModelBorrowData{g: g, version: state.active}}, nil
}
func (h *sharedTLSModelBorrow) Observe(ctx context.Context) (SharedTLSModelObservation, error) {
	if h == nil || h.sharedTLSModelBorrowData == nil {
		return SharedTLSModelObservation{}, fail("tls_model_unavailable")
	}
	g := h.g
	g.mu.Lock()
	defer g.mu.Unlock()
	if h.released {
		return SharedTLSModelObservation{}, fail("tls_model_unavailable")
	}
	if e := g.sharedTLSVersionUsableLocked(ctx, h.version); e != nil {
		return SharedTLSModelObservation{}, e
	}
	p := h.version.publication
	return SharedTLSModelObservation{Mode: "synthetic-listener-tls-contract", Revision: p.TLSRevision + 1, CertificateSHA256: p.Binding.CertificateSHA256, SPKISHA256: p.Binding.SPKI}, nil
}
func (h *sharedTLSModelBorrow) Release() {
	if h == nil || h.sharedTLSModelBorrowData == nil {
		return
	}
	g := h.g
	g.mu.Lock()
	defer g.mu.Unlock()
	if h.released {
		return
	}
	h.released = true
	h.version.refs--
	g.sharedTLSBorrowCount--
	if h.version.retired && h.version.refs == 0 {
		g.closeSharedTLSVersionLocked(h.version)
	}
}
