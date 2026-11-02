package core

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"time"
)

// This contract has no production source or public transport. Concrete reference
// stores exist only in synthetic test fixtures, never in product configuration.
type SignerStageDraft struct {
	Certificate, Fingerprint, Hostname, Listen string
	Version                                    uint64
	Reference                                  SignerReference
}
type SignerStageView struct {
	Purpose             string    `json:"purpose,omitempty"`
	ExpectedTLSRevision uint64    `json:"expectedTLSRevision,omitempty"`
	ID                  string    `json:"id"`
	State               string    `json:"state"`
	Certificate         string    `json:"certificate"`
	Fingerprint         string    `json:"fingerprint"`
	Digest              string    `json:"digest"`
	Version             uint64    `json:"version"`
	Affected            []string  `json:"affected"`
	Expires             time.Time `json:"expires"`
	ActivationAvailable bool      `json:"activationAvailable"`
}
type SignerReferenceReceipt struct {
	ID                  string `json:"id"`
	Digest              string `json:"digest"`
	State               string `json:"state"`
	Mode                string `json:"mode"`
	ActivationAvailable bool   `json:"activationAvailable"`
}
type signerReferenceAnchor struct{ Generation, Head uint64 }
type signerReferencePublication struct {
	Purpose                      string
	TLSRevision                  uint64
	ID, Digest, Listen, Hostname string
	Binding                      signerPairBinding
	Anchor                       signerReferenceAnchor
}

func (signerReferencePublication) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[signer publication redacted]")
}
func (signerReferencePublication) MarshalJSON() ([]byte, error) {
	return []byte(`"[signer publication redacted]"`), nil
}

type signerReferenceDecision struct{ ID, Digest, State string }

// All callbacks are trusted, bounded and context-cooperative, and MUST NOT
// reenter Gateway. Publish atomically validates reference/generation/head and
// stores exact transaction evidence; Lookup is metadata-only and never retries.
type signerReferenceBackend interface {
	signerPairSource
	CaptureReference(context.Context, signerPairBinding, string) (signerReferenceAnchor, error)
	PublishReference(context.Context, signerReferencePublication) (signerReferenceDecision, error)
	LookupReference(context.Context, signerReferencePublication) (signerReferenceDecision, error)
}
type signerReferenceStage struct {
	view        SignerStageView
	publication signerReferencePublication
	principal   Principal
	key         string
	checking    bool
}

func (signerReferenceStage) Format(s fmt.State, _ rune) { io.WriteString(s, "[signer stage redacted]") }
func (signerReferenceStage) MarshalJSON() ([]byte, error) {
	return []byte(`"[signer stage redacted]"`), nil
}
func referenceView(s *signerReferenceStage) SignerStageView {
	v := s.view
	v.Affected = append([]string(nil), v.Affected...)
	return v
}
func referenceReceipt(s *signerReferenceStage) SignerReferenceReceipt {
	mode := "synthetic-contract"
	if s.publication.Purpose == sharedTLSModelPurpose {
		mode = "synthetic-listener-tls-contract"
	}
	return SignerReferenceReceipt{ID: s.view.ID, Digest: s.view.Digest, State: s.view.State, Mode: mode}
}
func (g *Gateway) referenceOwnerLocked(p Principal) error {
	if e := g.authorizeLocked(p, true); e != nil {
		return e
	}
	if p.Role != "owner" || p.Scoped {
		return fail("forbidden")
	}
	return nil
}
func (g *Gateway) referenceOwnedLocked(p Principal, id string) (*signerReferenceStage, error) {
	if e := g.referenceOwnerLocked(p); e != nil {
		return nil, e
	}
	s := g.signerReferenceStages[id]
	if s == nil || s.principal.Actor != p.Actor || s.principal.Session != p.Session || s.principal.IdentityEpoch != p.IdentityEpoch || s.principal.AuthVersion != p.AuthVersion || s.principal.authority != p.authority {
		return nil, fail("reference_unavailable")
	}
	return s, nil
}
func (g *Gateway) referenceCurrentLocked(s *signerReferenceStage) error {
	if g.state.WriteBlocked {
		return fail("recovery_required")
	}
	if !g.now().Before(s.view.Expires) {
		return fail("reference_expired")
	}
	b := s.publication.Binding
	if s.publication.Purpose == sharedTLSModelPurpose {
		if _, e := g.sharedTLSMaterialLocked(s.publication, true); e != nil {
			return e
		}
	}
	if g.state.Version != b.Version {
		return fail("config_conflict")
	}
	identityVersion := uint64(0)
	if g.state.Identity != nil {
		identityVersion = g.state.Identity.Version()
	}
	if identityVersion != b.IdentityVersion {
		return fail("config_conflict")
	}
	// Config versions already bind changes; recomputation also guards aliasing or
	// internal accidental edits without a corresponding version increment.
	digest, _, e := g.referenceDigestLocked(s.publication)
	if e != nil || digest != s.view.Digest {
		return fail("config_conflict")
	}
	return nil
}
func (g *Gateway) referenceDigestLocked(p signerReferencePublication) (string, []string, error) {
	specs := []Spec{}
	for _, s := range g.state.Services {
		if s.Listen != p.Listen {
			continue
		}
		if s.Kind != "http" {
			return "", nil, fail("reference_listener_unavailable")
		}
		specs = append(specs, copySpec(s))
	}
	if len(specs) == 0 || len(specs) > 128 {
		return "", nil, fail("reference_listener_unavailable")
	}
	sort.Slice(specs, func(i, j int) bool { return specs[i].Name < specs[j].Name })
	names := make([]string, len(specs))
	for i, s := range specs {
		names[i] = s.Name
	}
	// Ref's public JSON deliberately redacts it: bind explicit length-framed
	// private metadata instead, then hash that with the complete public rule set.
	data := pairChallenge(p.Binding, nil)
	for _, field := range []string{p.ID, p.Listen, p.Hostname} {
		data = binary.BigEndian.AppendUint32(data, uint32(len(field)))
		data = append(data, field...)
	}
	data = binary.BigEndian.AppendUint64(data, p.Anchor.Generation)
	data = binary.BigEndian.AppendUint64(data, p.Anchor.Head)
	if p.Purpose != "" {
		data = binary.BigEndian.AppendUint32(data, uint32(len(p.Purpose)))
		data = append(data, p.Purpose...)
		data = binary.BigEndian.AppendUint64(data, p.TLSRevision)
	}
	raw, e := json.Marshal(specs)
	if e != nil {
		return "", nil, fail("reference_unavailable")
	}
	data = append(data, raw...)
	hash := sha256.Sum256(data)
	clear(data)
	return hex.EncodeToString(hash[:]), names, nil
}
func (g *Gateway) referencePendingLocked(listen string) bool {
	for _, s := range g.signerReferenceStages {
		if s.publication.Listen == listen && (s.view.State == "running" || s.view.State == "unknown") {
			return true
		}
	}
	return false
}
func (g *Gateway) enterReference(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if ctx == nil {
		return nil, nil, fail("reference_invalid")
	}
	if ctx.Err() != nil {
		return nil, nil, fail("signer_cancelled")
	}
	select {
	case g.signerReferenceBudget <- struct{}{}:
	default:
		return nil, nil, fail("signer_busy")
	}
	child, cancel := context.WithTimeout(ctx, 2*time.Second)
	return child, func() { cancel(); <-g.signerReferenceBudget }, nil
}
func captureReference(ctx context.Context, b signerReferenceBackend, p signerReferencePublication) (anchor signerReferenceAnchor, err error) {
	defer func() {
		if recover() != nil {
			err = fail("signer_unavailable")
		}
	}()
	anchor, err = b.CaptureReference(ctx, p.Binding, p.Listen)
	if err != nil || anchor.Generation == 0 {
		return signerReferenceAnchor{}, fail("signer_unavailable")
	}
	if ctx.Err() != nil {
		return signerReferenceAnchor{}, fail("signer_cancelled")
	}
	return anchor, nil
}
func referenceDecision(ctx context.Context, b signerReferenceBackend, p signerReferencePublication, lookup bool) (state string) {
	// Exceptions, contradictory/foreign/malformed evidence and lost replies never
	// mean rollback. A trusted exact confirmed result remains historical fact even
	// if cancellation arrives after publication; no automatic second write.
	state = "unknown"
	defer func() {
		if recover() != nil {
			state = "unknown"
		}
	}()
	var d signerReferenceDecision
	var e error
	if lookup {
		d, e = b.LookupReference(ctx, p)
	} else {
		d, e = b.PublishReference(ctx, p)
	}
	if e == nil && d.ID == p.ID && d.Digest == p.Digest && (d.State == "confirmed" || d.State == "not_applied") {
		return d.State
	}
	return state
}
func (g *Gateway) StageSignerReference(ctx context.Context, p Principal, d SignerStageDraft) (SignerStageView, error) {
	return g.stageSignerReference(ctx, p, d, "", 0)
}
func (g *Gateway) stageSignerReference(ctx context.Context, p Principal, d SignerStageDraft, purpose string, tlsRevision uint64) (SignerStageView, error) {
	g.mu.Lock()
	if e := g.referenceOwnerLocked(p); e != nil {
		g.mu.Unlock()
		return SignerStageView{}, e
	}
	if e := g.referenceJournalGuardLocked(true); e != nil {
		g.mu.Unlock()
		return SignerStageView{}, e
	}
	backend, ok := g.signerPairSource.(signerReferenceBackend)
	if !ok {
		g.mu.Unlock()
		return SignerStageView{}, fail("signer_unavailable")
	}
	if g.referencePendingLocked(d.Listen) {
		g.mu.Unlock()
		return SignerStageView{}, fail("outcome_pending")
	}
	if len(g.signerReferenceStages) >= 64 {
		g.mu.Unlock()
		return SignerStageView{}, fail("reference_capacity")
	}
	iv := uint64(0)
	if g.state.Identity != nil {
		iv = g.state.Identity.Version()
	}
	if len(d.Listen) > 64 || len(d.Hostname) > 253 || len(d.Fingerprint) != 64 {
		g.mu.Unlock()
		return SignerStageView{}, fail("reference_invalid")
	}
	publication := signerReferencePublication{Purpose: purpose, TLSRevision: tlsRevision, ID: NewID(), Listen: d.Listen, Hostname: d.Hostname, Binding: signerPairBinding{Reference: d.Reference, Actor: p.Actor, Session: p.Session, IdentityEpoch: p.IdentityEpoch, AuthVersion: p.AuthVersion, IdentityVersion: iv, Certificate: d.Certificate, CertificateSHA256: d.Fingerprint, Version: d.Version}}
	if purpose != "" {
		if purpose != sharedTLSModelPurpose || tlsRevision >= 9007199254740991 || g.signerReferenceJournal == nil || g.state.Identity == nil {
			g.mu.Unlock()
			return SignerStageView{}, fail("tls_model_unavailable")
		}
		if _, ok := backend.(sharedTLSModelBackend); !ok {
			g.mu.Unlock()
			return SignerStageView{}, fail("tls_model_unavailable")
		}
		if _, e := g.sharedTLSMaterialLocked(publication, true); e != nil {
			g.mu.Unlock()
			return SignerStageView{}, e
		}
	}
	if _, _, e := g.referenceDigestLocked(publication); e != nil {
		g.mu.Unlock()
		return SignerStageView{}, e
	}
	expires := g.now().Add(2 * time.Minute)
	g.mu.Unlock()
	ctx, release, e := g.enterReference(ctx)
	if e != nil {
		return SignerStageView{}, e
	}
	defer release()
	pair, e := g.InspectCertificateSignerPair(ctx, p, d.Certificate, d.Version, d.Fingerprint, d.Hostname, d.Reference)
	if e != nil {
		return SignerStageView{}, e
	}
	publication.Binding.SPKI = pair.SPKISHA256
	anchor, e := captureReference(ctx, backend, publication)
	if e != nil {
		return SignerStageView{}, e
	}
	publication.Anchor = anchor
	g.mu.Lock()
	defer g.mu.Unlock()
	if e = g.referenceOwnerLocked(p); e != nil {
		return SignerStageView{}, e
	}
	if e = g.referenceJournalGuardLocked(true); e != nil {
		return SignerStageView{}, e
	}
	if g.referencePendingLocked(d.Listen) {
		return SignerStageView{}, fail("outcome_pending")
	}
	if len(g.signerReferenceStages) >= 64 {
		return SignerStageView{}, fail("reference_capacity")
	}
	digest, names, e := g.referenceDigestLocked(publication)
	if e != nil {
		return SignerStageView{}, e
	}
	publication.Digest = digest
	s := &signerReferenceStage{publication: publication, principal: p, view: SignerStageView{Purpose: purpose, ExpectedTLSRevision: tlsRevision, ID: publication.ID, State: "staged", Certificate: d.Certificate, Fingerprint: d.Fingerprint, Digest: digest, Version: d.Version, Affected: names, Expires: expires}}
	if e = g.referenceCurrentLocked(s); e != nil {
		return SignerStageView{}, e
	}
	if ctx.Err() != nil {
		return SignerStageView{}, fail("signer_cancelled")
	}
	g.signerReferenceStages[s.view.ID] = s
	return referenceView(s), nil
}
func (g *Gateway) ApproveSignerReference(p Principal, id string) (SignerStageView, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	s, e := g.referenceOwnedLocked(p, id)
	if e != nil {
		return SignerStageView{}, e
	}
	if e = g.referenceJournalGuardLocked(true); e != nil {
		return SignerStageView{}, e
	}
	if s.view.State != "staged" {
		return SignerStageView{}, fail("reference_not_staged")
	}
	if e = g.referenceCurrentLocked(s); e != nil {
		if e.Error() == "reference_expired" {
			s.view.State = "expired"
		}
		return SignerStageView{}, e
	}
	s.view.State = "approved"
	return referenceView(s), nil
}
func (g *Gateway) CancelSignerReference(p Principal, id string) (SignerStageView, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	s, e := g.referenceOwnedLocked(p, id)
	if e != nil {
		return SignerStageView{}, e
	}
	if e = g.referenceJournalGuardLocked(true); e != nil {
		return SignerStageView{}, e
	}
	switch s.view.State {
	case "staged", "approved", "cancelled", "running":
		s.view.State = "cancelled"
		return referenceView(s), nil
	default:
		return SignerStageView{}, fail("outcome_pending")
	}
}
func (g *Gateway) CommitSignerReference(ctx context.Context, p Principal, id, key string) (SignerReferenceReceipt, error) {
	return g.commitSignerReference(ctx, p, id, key, "")
}
func (g *Gateway) commitSignerReference(ctx context.Context, p Principal, id, key, purpose string) (SignerReferenceReceipt, error) {
	g.mu.Lock()
	s, e := g.referenceOwnedLocked(p, id)
	if e != nil {
		g.mu.Unlock()
		return SignerReferenceReceipt{}, e
	}
	if e = g.referenceJournalGuardLocked(true); e != nil {
		g.mu.Unlock()
		return SignerReferenceReceipt{}, e
	}
	if s.publication.Purpose != purpose {
		g.mu.Unlock()
		return SignerReferenceReceipt{}, fail("reference_purpose_invalid")
	}
	if !signerReferenceName.MatchString(key) {
		g.mu.Unlock()
		return SignerReferenceReceipt{}, fail("reference_key_invalid")
	}
	if s.key != "" {
		if s.key != key {
			g.mu.Unlock()
			return SignerReferenceReceipt{}, fail("reference_consumed")
		}
		r := referenceReceipt(s)
		g.mu.Unlock()
		return r, nil
	}
	if g.referencePendingLocked(s.publication.Listen) {
		g.mu.Unlock()
		return SignerReferenceReceipt{}, fail("outcome_pending")
	}
	if s.view.State != "approved" {
		g.mu.Unlock()
		return SignerReferenceReceipt{}, fail("reference_not_approved")
	}
	if e = g.referenceCurrentLocked(s); e != nil {
		if e.Error() == "reference_expired" {
			s.view.State = "expired"
		}
		g.mu.Unlock()
		return SignerReferenceReceipt{}, e
	}
	ctx, release, e := g.enterReference(ctx)
	if e != nil {
		g.mu.Unlock()
		return SignerReferenceReceipt{}, e
	}
	defer release()
	// Consume once before proof; concurrent same-key caller observes running, not
	// another cryptographic/publishing attempt. This is not the product Job ledger.
	s.key = key
	s.view.State = "running"
	pub := s.publication
	backend, ok := g.signerPairSource.(signerReferenceBackend)
	g.mu.Unlock()
	if !ok {
		return g.referenceNotApplied(p, s, fail("signer_unavailable"))
	}
	_, e = g.InspectCertificateSignerPair(ctx, p, pub.Binding.Certificate, pub.Binding.Version, pub.Binding.CertificateSHA256, pub.Hostname, pub.Binding.Reference)
	if e != nil {
		return g.referenceNotApplied(p, s, e)
	}
	var version *sharedTLSModelVersion
	if purpose == sharedTLSModelPurpose {
		b, ok := backend.(sharedTLSModelBackend)
		if !ok {
			return g.referenceNotApplied(p, s, fail("tls_model_unavailable"))
		}
		var prepareErr error
		version, prepareErr = prepareSharedTLSModel(ctx, b, pub)
		if version != nil {
			defer func() {
				g.mu.Lock()
				defer g.mu.Unlock()
				if !version.retained {
					g.closeSharedTLSVersionLocked(version)
				}
			}()
		}
		if prepareErr != nil {
			return g.referenceNotApplied(p, s, prepareErr)
		}
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	if e = g.referenceOwnerLocked(p); e != nil {
		s.view.State = "not_applied"
		return SignerReferenceReceipt{}, e
	}
	if s.view.State == "cancelled" {
		return referenceReceipt(s), fail("reference_cancelled")
	}
	if e = g.referenceCurrentLocked(s); e != nil {
		s.view.State = "not_applied"
		return referenceReceipt(s), e
	}
	if ctx.Err() != nil {
		s.view.State = "not_applied"
		return referenceReceipt(s), fail("signer_cancelled")
	}
	// Cancellation cannot undo this bounded atomic provider operation. Source
	// evidence, not the caller's transport status, decides the recorded outcome.
	if e = g.referenceJournalBeginLocked(s); e != nil {
		s.view.State = "not_applied"
		return referenceReceipt(s), e
	}
	authErr := g.referenceOwnerLocked(p)
	e = authErr
	if e == nil {
		e = g.referenceCurrentLocked(s)
	}
	if e == nil && ctx.Err() != nil {
		e = fail("signer_cancelled")
	}
	if e != nil {
		s.view.State = "not_applied"
		finish := g.referenceJournalFinishLocked(s)
		if authErr != nil {
			return SignerReferenceReceipt{}, authErr
		}
		if finish != nil {
			return referenceReceipt(s), finish
		}
		return referenceReceipt(s), e
	}

	if purpose == sharedTLSModelPurpose {
		s.view.State = g.publishSharedTLSModelLocked(ctx, p, s, version, backend.(sharedTLSModelBackend))
	} else {
		s.view.State = referenceDecision(ctx, backend, pub, false)
	}
	if e = g.referenceJournalFinishLocked(s); e != nil {
		if purpose == sharedTLSModelPurpose {
			g.fenceSharedTLSLocked(pub.Listen)
		}
		return referenceReceipt(s), e
	}
	return referenceReceipt(s), nil
}
func (g *Gateway) referenceNotApplied(p Principal, s *signerReferenceStage, e error) (SignerReferenceReceipt, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if s.view.State != "cancelled" {
		s.view.State = "not_applied"
	}
	if auth := g.referenceOwnerLocked(p); auth != nil {
		return SignerReferenceReceipt{}, auth
	}
	return referenceReceipt(s), e
}
func (g *Gateway) ReadSignerReferenceReceipt(ctx context.Context, p Principal, id, key string) (SignerReferenceReceipt, error) {
	g.mu.Lock()
	s, e := g.referenceOwnedLocked(p, id)
	if e != nil {
		g.mu.Unlock()
		return SignerReferenceReceipt{}, e
	}
	if e = g.referenceJournalGuardLocked(false); e != nil {
		g.mu.Unlock()
		return SignerReferenceReceipt{}, e
	}
	if s.key == "" || s.key != key {
		g.mu.Unlock()
		return SignerReferenceReceipt{}, fail("reference_unavailable")
	}
	if s.view.State != "unknown" {
		r := referenceReceipt(s)
		g.mu.Unlock()
		return r, nil
	}
	if s.checking {
		g.mu.Unlock()
		return SignerReferenceReceipt{}, fail("signer_busy")
	}
	backend, ok := g.signerPairSource.(signerReferenceBackend)
	if !ok {
		r := referenceReceipt(s)
		g.mu.Unlock()
		return r, fail("signer_unavailable")
	}
	ctx, release, e := g.enterReference(ctx)
	if e != nil {
		g.mu.Unlock()
		return SignerReferenceReceipt{}, e
	}
	defer release()
	s.checking = true
	pub := s.publication
	g.mu.Unlock()
	state := referenceDecision(ctx, backend, pub, true)
	g.mu.Lock()
	defer g.mu.Unlock()
	s.checking = false
	if e = g.referenceOwnerLocked(p); e != nil {
		return SignerReferenceReceipt{}, e
	}
	s.view.State = state
	if e = g.referenceJournalFinishLocked(s); e != nil {
		return referenceReceipt(s), e
	}
	return referenceReceipt(s), nil
}
