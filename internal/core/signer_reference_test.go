package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSignerReferenceTransactionContractExists(t *testing.T) {
	g := openTest(t)
	for _, name := range []string{"StageSignerReference", "ApproveSignerReference", "CancelSignerReference", "CommitSignerReference", "ReadSignerReferenceReceipt"} {
		if !reflect.ValueOf(g).MethodByName(name).IsValid() {
			t.Fatalf("missing synthetic reference transaction method %s", name)
		}
	}
}

// Only this test file provides the in-memory synthetic publication backend.
type referenceFixture struct {
	*pairFixtureSource
	captureMode      string
	heads            map[string]uint64
	writes, lookups  int
	mode, lookupMode string
	records          map[string]signerReferencePublication
}

func (s *referenceFixture) CaptureReference(ctx context.Context, b signerPairBinding, listener string) (signerReferenceAnchor, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.captureMode == "panic" {
		panic("PRIVATE-CAPTURE-PANIC")
	}
	if s.captureMode == "error" {
		return signerReferenceAnchor{}, errors.New("PRIVATE-CAPTURE-ERROR")
	}
	if s.captureMode == "zero" {
		return signerReferenceAnchor{}, nil
	}
	if ctx.Err() != nil {
		return signerReferenceAnchor{}, ctx.Err()
	}
	if s.locked || s.deleted || b.Reference != s.ref || b.Actor != s.actor || b.Certificate != s.object {
		return signerReferenceAnchor{}, errors.New("PRIVATE-CAPTURE-SENTINEL")
	}
	return signerReferenceAnchor{Generation: s.generation, Head: s.heads[listener]}, nil
}
func (s *referenceFixture) PublishReference(ctx context.Context, p signerReferencePublication) (signerReferenceDecision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writes++
	if s.mode == "panic-before" {
		panic("PRIVATE-PUBLISH-PANIC")
	}
	if s.mode == "error-before" {
		return signerReferenceDecision{}, errors.New("PRIVATE-PUBLISH-SENTINEL")
	}
	if old, ok := s.records[p.ID]; ok {
		if old != p {
			return signerReferenceDecision{}, errors.New("PRIVATE-REPLAY")
		}
		return signerReferenceDecision{p.ID, p.Digest, "confirmed"}, nil
	}
	if ctx.Err() != nil || s.locked || s.deleted || p.Binding.Reference != s.ref || p.Anchor.Generation != s.generation || p.Anchor.Head != s.heads[p.Listen] {
		return signerReferenceDecision{p.ID, p.Digest, "not_applied"}, nil
	}
	s.records[p.ID] = p
	s.heads[p.Listen]++
	if s.mode == "lost" {
		return signerReferenceDecision{}, errors.New("PRIVATE-LOST-REPLY")
	}
	if s.mode == "panic-after" {
		panic("PRIVATE-PUBLISH-PANIC")
	}
	if s.mode == "wrong-receipt" {
		return signerReferenceDecision{"foreign", p.Digest, "confirmed"}, nil
	}
	return signerReferenceDecision{p.ID, p.Digest, "confirmed"}, nil
}
func (s *referenceFixture) LookupReference(ctx context.Context, p signerReferencePublication) (signerReferenceDecision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lookups++
	if s.lookupMode == "panic" {
		panic("PRIVATE-LOOKUP-PANIC")
	}
	if s.lookupMode == "error" {
		return signerReferenceDecision{}, errors.New("PRIVATE-LOOKUP-SENTINEL")
	}
	if s.lookupMode == "wrong" {
		return signerReferenceDecision{p.ID, "foreign", "confirmed"}, nil
	}
	if old, ok := s.records[p.ID]; ok && old == p {
		return signerReferenceDecision{p.ID, p.Digest, "confirmed"}, nil
	}
	return signerReferenceDecision{p.ID, p.Digest, "not_applied"}, nil
}
func referenceSetup(t *testing.T) (*Gateway, SignerStageDraft, *referenceFixture, time.Time) {
	t.Helper()
	g, cert, source, now := pairingFixture(t)
	for _, name := range []string{"reference-root", "reference-leaf"} {
		spec := Spec{Name: name, Kind: "http", Listen: "127.0.0.1:18601", Target: "127.0.0.1:19990", HTTPHost: "example.test:18601"}
		if name == "reference-leaf" {
			spec.HTTPPathPrefix = "/leaf"
		}
		applyShared(t, g, owner, spec, "fixture-"+name)
	}
	backend := &referenceFixture{pairFixtureSource: source, records: map[string]signerReferencePublication{}, heads: map[string]uint64{}}
	g.signerPairSource = backend
	snapshot, e := g.Snapshot(owner)
	if e != nil {
		t.Fatal(e)
	}
	return g, SignerStageDraft{Certificate: cert.Name, Fingerprint: cert.CertificateSHA256, Hostname: "example.test", Listen: "127.0.0.1:18601", Version: snapshot.Version, Reference: source.ref}, backend, now
}
func referenceStage(t *testing.T, g *Gateway, p Principal, d SignerStageDraft) SignerStageView {
	t.Helper()
	v, e := g.StageSignerReference(context.Background(), p, d)
	if e != nil {
		t.Fatal("stage", e)
	}
	return v
}
func referenceApprove(t *testing.T, g *Gateway, p Principal, v SignerStageView) {
	t.Helper()
	approved, e := g.ApproveSignerReference(p, v.ID)
	if e != nil || approved.State != "approved" {
		t.Fatal("approval", approved, e)
	}
}
func TestSignerReferenceRequiresExplicitApprovalAndPublishesOnce(t *testing.T) {
	g, d, s, _ := referenceSetup(t)
	before, _ := g.Snapshot(owner)
	rawBefore, _ := json.Marshal(before)
	v := referenceStage(t, g, owner, d)
	if v.State != "staged" || v.ActivationAvailable || v.Digest == "" || len(v.Affected) != 2 || s.writes != 0 {
		t.Fatal("invented stage", v)
	}
	if _, e := g.CommitSignerReference(context.Background(), owner, v.ID, "one-attempt"); e == nil {
		t.Fatal("proof used as approval")
	}
	referenceApprove(t, g, owner, v)
	r, e := g.CommitSignerReference(context.Background(), owner, v.ID, "one-attempt")
	if e != nil || r.State != "confirmed" || r.ActivationAvailable || r.Mode != "synthetic-contract" {
		t.Fatal("commit", r, e)
	}
	repeat, e := g.CommitSignerReference(context.Background(), owner, v.ID, "one-attempt")
	if e != nil || repeat != r || s.writes != 1 {
		t.Fatal("duplicate published", repeat, e, s.writes)
	}
	if _, e = g.CommitSignerReference(context.Background(), owner, v.ID, "different-attempt"); e == nil {
		t.Fatal("consumed approval reused")
	}
	if _, e = g.ApproveSignerReference(owner, v.ID); e == nil {
		t.Fatal("approval replay")
	}
	after, _ := g.Snapshot(owner)
	rawAfter, _ := json.Marshal(after)
	if string(rawAfter) != string(rawBefore) || len(g.forwards) != 0 {
		t.Fatal("synthetic publication changed product state/runtime")
	}
	raw, _ := json.Marshal(v)
	if strings.Contains(string(raw), s.ref.ID) || strings.Contains(string(raw), owner.Session) {
		t.Fatal("reference leaked")
	}
}
func TestSignerReferenceCancelledNeverPublishes(t *testing.T) {
	g, d, s, _ := referenceSetup(t)
	v := referenceStage(t, g, owner, d)
	cancelled, e := g.CancelSignerReference(owner, v.ID)
	if e != nil || cancelled.State != "cancelled" {
		t.Fatal(cancelled, e)
	}
	if _, e = g.ApproveSignerReference(owner, v.ID); e == nil {
		t.Fatal("cancel reapproved")
	}
	if _, e = g.CommitSignerReference(context.Background(), owner, v.ID, "cancel-key"); e == nil || s.writes != 0 {
		t.Fatal("cancel published", e)
	}
}

func TestSignerReferenceUnknownNeverReplaysAndReconcilesExactEvidence(t *testing.T) {
	for _, mode := range []string{"lost", "panic-before", "panic-after", "error-before", "wrong-receipt"} {
		t.Run(mode, func(t *testing.T) {
			g, d, s, _ := referenceSetup(t)
			v := referenceStage(t, g, owner, d)
			referenceApprove(t, g, owner, v)
			s.mode = mode
			r, e := g.CommitSignerReference(context.Background(), owner, v.ID, "lost-result")
			if e != nil || r.State != "unknown" {
				t.Fatal("uncertain write invented certainty", r, e)
			}
			r, e = g.CommitSignerReference(context.Background(), owner, v.ID, "lost-result")
			if e != nil || r.State != "unknown" || s.writes != 1 {
				t.Fatal("unknown replayed", r, e, s.writes)
			}
			if _, e = g.StageSignerReference(context.Background(), owner, d); e == nil {
				t.Fatal("pending listener restaged")
			}
			if _, e = g.CancelSignerReference(owner, v.ID); e == nil {
				t.Fatal("unknown pretended cancelled")
			}
			for _, bad := range []string{"error", "panic", "wrong"} {
				s.lookupMode = bad
				r, e = g.ReadSignerReferenceReceipt(context.Background(), owner, v.ID, "lost-result")
				if e != nil || r.State != "unknown" {
					t.Fatal("bad lookup trusted", bad, r, e)
				}
			}
			s.lookupMode = ""
			r, e = g.ReadSignerReferenceReceipt(context.Background(), owner, v.ID, "lost-result")
			expected := "confirmed"
			if mode == "panic-before" || mode == "error-before" {
				expected = "not_applied"
			}
			if e != nil || r.State != expected || s.writes != 1 || r.ActivationAvailable {
				t.Fatal("reconciliation", r, e, s.writes)
			}
			if _, e = g.ReadSignerReferenceReceipt(context.Background(), owner, v.ID, "wrong-key"); e == nil {
				t.Fatal("wrong receipt key")
			}
			if _, e = g.StageSignerReference(context.Background(), owner, d); e != nil {
				t.Fatal("resolved listener still fenced", e)
			}
		})
	}
}
func TestSignerReferenceSourceAndConfigInvalidation(t *testing.T) {
	for _, mode := range []string{"lock", "delete", "generation", "revision", "config", "sibling-alias", "expiry"} {
		t.Run(mode, func(t *testing.T) {
			g, d, s, now := referenceSetup(t)
			v := referenceStage(t, g, owner, d)
			referenceApprove(t, g, owner, v)
			switch mode {
			case "lock":
				s.locked = true
			case "delete":
				s.deleted = true
			case "generation":
				s.generation++
			case "revision":
				s.ref.Revision++
			case "config":
				g.state.Version++
			case "sibling-alias":
				g.state.Services[1].Target = "127.0.0.1:19991"
			case "expiry":
				g.now = func() time.Time { return now.Add(2 * time.Minute) }
			}
			r, e := g.CommitSignerReference(context.Background(), owner, v.ID, "invalid-reference")
			if mode == "generation" {
				if e != nil || r.State != "not_applied" || s.writes != 1 {
					t.Fatal("atomic generation bypass", r, e)
				}
			} else if e == nil || len(s.records) != 0 {
				t.Fatal("stale draft published", mode, r, e)
			}
			if r.ActivationAvailable || len(s.records) != 0 {
				t.Fatal("activation/publish invented")
			}
		})
	}
}
func TestSignerReferenceCancelDuringProofAndPendingSibling(t *testing.T) {
	g, d, s, _ := referenceSetup(t)
	a := referenceStage(t, g, owner, d)
	b := referenceStage(t, g, owner, d)
	referenceApprove(t, g, owner, a)
	referenceApprove(t, g, owner, b)
	s.entered = make(chan struct{}, 1)
	s.release = make(chan struct{})
	done := make(chan error, 1)
	go func() { _, e := g.CommitSignerReference(context.Background(), owner, a.ID, "in-flight"); done <- e }()
	awaitPairSignal(t, s.entered)
	if _, e := g.CommitSignerReference(context.Background(), owner, b.ID, "sibling-attempt"); e == nil {
		t.Error("sibling execution admitted during pending outcome")
	}
	if v, e := g.CancelSignerReference(owner, a.ID); e != nil || v.State != "cancelled" {
		t.Error("proof cannot be cancelled before dispatch", v, e)
	}
	close(s.release)
	select {
	case e := <-done:
		if e == nil {
			t.Error("cancelled proof published")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("proof stalled")
	}
	if s.writes != 0 || len(s.records) != 0 {
		t.Fatal("cancel published", s.writes)
	}
	s.entered = nil
	s.release = nil
	r, e := g.CommitSignerReference(context.Background(), owner, b.ID, "sibling-attempt")
	if e != nil || r.State != "confirmed" {
		t.Fatal("sibling approval was incorrectly consumed", r, e)
	}
}
func TestSignerReferenceAtomicHeadAndLostTransport(t *testing.T) {
	g, d, s, _ := referenceSetup(t)
	a := referenceStage(t, g, owner, d)
	b := referenceStage(t, g, owner, d)
	referenceApprove(t, g, owner, a)
	referenceApprove(t, g, owner, b)
	// A transport dropping the first exact result cannot authorize a second publish.
	if _, e := g.CommitSignerReference(context.Background(), owner, a.ID, "transport-key"); e != nil {
		t.Fatal(e)
	}
	recovered, e := g.ReadSignerReferenceReceipt(context.Background(), owner, a.ID, "transport-key")
	if e != nil || recovered.State != "confirmed" || s.writes != 1 {
		t.Fatal(recovered, e)
	}
	conflict, e := g.CommitSignerReference(context.Background(), owner, b.ID, "conflict-key")
	if e != nil || conflict.State != "not_applied" || len(s.records) != 1 {
		t.Fatal("head conflict overwrote prior", conflict, e)
	}
}
func TestSignerReferenceOwnerSessionScopeAndReturnedCopy(t *testing.T) {
	g, d, s, _ := referenceSetup(t)
	v := referenceStage(t, g, owner, d)
	v.Affected[0] = "caller-mutated"
	for _, p := range []Principal{{Actor: "viewer", Session: "view", Role: "viewer"}, {Actor: "other-owner", Session: owner.Session, Role: "owner"}, {Actor: owner.Actor, Session: "other-session", Role: "owner"}, {Actor: owner.Actor, Session: owner.Session, Role: "owner", Scoped: true, ServiceNames: map[string]bool{"reference-root": true}}} {
		allowedFreshSession := p.Actor == owner.Actor && p.Role == "owner" && !p.Scoped && p.Session != owner.Session
		if _, e := g.StageSignerReference(context.Background(), p, d); e == nil && !allowedFreshSession {
			t.Fatal("foreign source/role staged")
		}
		if _, e := g.ApproveSignerReference(p, v.ID); e == nil {
			t.Fatal("cross authority approved")
		}
		if _, e := g.CancelSignerReference(p, v.ID); e == nil {
			t.Fatal("cross authority cancelled")
		}
		if _, e := g.CommitSignerReference(context.Background(), p, v.ID, "foreign-key"); e == nil {
			t.Fatal("cross authority published")
		}
	}
	approved, e := g.ApproveSignerReference(owner, v.ID)
	if e != nil || approved.Affected[0] == "caller-mutated" {
		t.Fatal("public review aliases private stage", approved, e)
	}
	r, e := g.CommitSignerReference(context.Background(), owner, v.ID, "owned-key")
	if e != nil || r.State != "confirmed" || s.writes != 1 {
		t.Fatal(r, e)
	}
	other := owner
	other.Session = "other-session"
	if _, e = g.ReadSignerReferenceReceipt(context.Background(), other, v.ID, "owned-key"); e == nil {
		t.Fatal("cross-session receipt")
	}
}

func TestSignerReferenceProofConcurrentDuplicateAndInvalidation(t *testing.T) {
	for _, mode := range []string{"duplicate", "context", "expiry", "config", "fence", "close"} {
		t.Run(mode, func(t *testing.T) {
			g, d, s, now := referenceSetup(t)
			v := referenceStage(t, g, owner, d)
			referenceApprove(t, g, owner, v)
			s.entered = make(chan struct{}, 1)
			s.release = make(chan struct{})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { _, e := g.CommitSignerReference(ctx, owner, v.ID, "concurrent-key"); done <- e }()
			awaitPairSignal(t, s.entered)
			switch mode {
			case "duplicate":
				var wg sync.WaitGroup
				for i := 0; i < 16; i++ {
					wg.Add(1)
					go func() {
						defer wg.Done()
						r, e := g.CommitSignerReference(context.Background(), owner, v.ID, "concurrent-key")
						if e != nil || r.State != "running" {
							t.Error("duplicate state", r, e)
						}
					}()
				}
				wg.Wait()
				if _, e := g.CommitSignerReference(context.Background(), owner, v.ID, "different-key"); e == nil {
					t.Error("parallel approval reuse")
				}
			case "context":
				cancel()
			case "expiry":
				g.mu.Lock()
				g.now = func() time.Time { return now.Add(2 * time.Minute) }
				g.mu.Unlock()
			case "config":
				g.mu.Lock()
				g.state.Version++
				g.mu.Unlock()
			case "fence":
				g.mu.Lock()
				g.state.WriteBlocked = true
				g.mu.Unlock()
			case "close":
				g.Close()
			}
			close(s.release)
			select {
			case e := <-done:
				if (mode == "duplicate") != (e == nil) {
					t.Error("wrong proof result", mode, e)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("proof deadline")
			}
			want := 0
			if mode == "duplicate" {
				want = 1
			}
			if s.writes != want || len(g.signerReferenceBudget) != 0 || len(g.signerPairBudget) != 0 {
				t.Fatal("dispatch/budget", mode, s.writes)
			}
		})
	}
}
func TestSignerReferenceExistingApprovalBlockedByUnknown(t *testing.T) {
	g, d, s, now := referenceSetup(t)
	a := referenceStage(t, g, owner, d)
	b := referenceStage(t, g, owner, d)
	referenceApprove(t, g, owner, a)
	referenceApprove(t, g, owner, b)
	s.mode = "lost"
	if r, e := g.CommitSignerReference(context.Background(), owner, a.ID, "unknown-owner"); e != nil || r.State != "unknown" {
		t.Fatal(r, e)
	}
	if _, e := g.CommitSignerReference(context.Background(), owner, b.ID, "sibling-owner"); e == nil || s.writes != 1 {
		t.Fatal("existing approval bypassed unknown fence", e, s.writes)
	}
	g.mu.Lock()
	g.state.Version++
	g.now = func() time.Time { return now.Add(3 * time.Minute) }
	g.mu.Unlock()
	// Reconcile historical outcome despite expired approval/config change; never
	// assert that the reference is currently usable or activation authorized.
	r, e := g.ReadSignerReferenceReceipt(context.Background(), owner, a.ID, "unknown-owner")
	if e != nil || r.State != "confirmed" || r.ActivationAvailable || s.writes != 1 {
		t.Fatal(r, e)
	}
}
func TestSignerReferenceCapacityRedactionAndRestartFailClosed(t *testing.T) {
	g, d, s, _ := referenceSetup(t)
	first := referenceStage(t, g, owner, d)
	for i := 1; i < 64; i++ {
		referenceStage(t, g, owner, d)
	}
	acquisitions := s.acquires
	if _, e := g.StageSignerReference(context.Background(), owner, d); e == nil || s.acquires != acquisitions {
		t.Fatal("unbounded staging", e)
	}
	internal := g.signerReferenceStages[first.ID]
	for _, value := range []any{*internal, internal.publication} {
		raw, _ := json.Marshal(value)
		rendered := fmt.Sprintf("%+v %#v", value, value)
		for _, secret := range []string{s.ref.ID, owner.Session} {
			if strings.Contains(string(raw)+rendered, secret) {
				t.Fatal("private diagnostic leak")
			}
		}
	}
	path := g.path
	g.Close()
	restored, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer restored.Close()
	if len(restored.signerReferenceStages) != 0 || restored.signerPairSource != nil {
		t.Fatal("RAM reference became persistent authority")
	}
	if _, e = restored.ReadSignerReferenceReceipt(context.Background(), owner, first.ID, "unknown-key"); e == nil {
		t.Fatal("restart reconstructed receipt")
	}
	if _, e = restored.StageSignerReference(context.Background(), owner, d); e == nil {
		t.Fatal("production nil provider staged")
	}
}
func TestSignerReferenceEnrolledSessionRevocationDuringProof(t *testing.T) {
	g, d, s, _ := referenceSetup(t)
	if e := g.installIdentity(fixtureIdentity(t)); e != nil {
		t.Fatal(e)
	}
	controller, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "reference-controller")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueManagementSession(controller); e != nil {
		t.Fatal(e)
	}
	actor, chosen := issuedFixture(t, g, "reference-enrolled-session")
	s.actor = actor.Actor
	snapshot, e := g.Snapshot(actor)
	if e != nil {
		t.Fatal(e)
	}
	d.Version = snapshot.Version
	v := referenceStage(t, g, actor, d)
	referenceApprove(t, g, actor, v)
	approval, e := g.PreviewSelectiveSessions(controller, SessionRevokeDraft{TargetID: actor.Actor, Mode: "one", SessionID: chosen.ID}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	s.entered = make(chan struct{}, 1)
	s.release = make(chan struct{})
	done := make(chan error, 1)
	go func() {
		r, e := g.CommitSignerReference(context.Background(), actor, v.ID, "revoked-session-key")
		if r.ID != "" {
			done <- errors.New("revoked authority received receipt")
			return
		}
		done <- e
	}()
	awaitPairSignal(t, s.entered)
	if _, e = g.ExecuteAccountChange(controller, approval.ID, "revoke-reference-session"); e != nil {
		t.Fatal(e)
	}
	close(s.release)
	select {
	case e = <-done:
		code(t, e, "unauthorized")
	case <-time.After(3 * time.Second):
		t.Fatal("revoked proof stalled")
	}
	if s.writes != 0 {
		t.Fatal("revoked session published")
	}
	if _, e = g.ReadSignerReferenceReceipt(context.Background(), actor, v.ID, "revoked-session-key"); e == nil {
		t.Fatal("revoked session read")
	}
}

func TestSignerReferenceCaptureFailureAndRecovery(t *testing.T) {
	for _, mode := range []string{"panic", "error", "zero"} {
		t.Run(mode, func(t *testing.T) {
			g, d, s, _ := referenceSetup(t)
			s.captureMode = mode
			if v, e := g.StageSignerReference(context.Background(), owner, d); e == nil || v.ID != "" || strings.Contains(e.Error(), "PRIVATE") || len(g.signerReferenceStages) != 0 || len(g.signerReferenceBudget) != 0 {
				t.Fatal("capture failure leaked/staged", v, e)
			}
			s.captureMode = ""
			referenceStage(t, g, owner, d)
		})
	}
}
func TestSignerReferenceBoundedAdmissionAndInvalidListener(t *testing.T) {
	g, d, s, _ := referenceSetup(t)
	for _, bad := range []string{"127.0.0.1:19999", strings.Repeat("x", 1000)} {
		invalid := d
		invalid.Listen = bad
		acquires := s.acquires
		if _, e := g.StageSignerReference(context.Background(), owner, invalid); e == nil || s.acquires != acquires {
			t.Error("invalid listener accessed signer", e, s.acquires-acquires)
		}
	}
	s.acquireEntered = make(chan struct{}, 2)
	s.acquireRelease = make(chan struct{})
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() { _, e := g.StageSignerReference(context.Background(), owner, d); results <- e }()
	}
	awaitPairSignal(t, s.acquireEntered)
	awaitPairSignal(t, s.acquireEntered)
	if _, e := g.StageSignerReference(context.Background(), owner, d); e == nil || e.Error() != "signer_busy" {
		t.Error("unbounded staging", e)
	}
	close(s.acquireRelease)
	for i := 0; i < 2; i++ {
		select {
		case e := <-results:
			if e != nil {
				t.Error(e)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("admission stalled")
		}
	}
	if len(g.signerReferenceBudget) != 0 {
		t.Fatal("reference slots leaked")
	}
}

func TestSignerReferenceApprovalBindsCapturedAnchor(t *testing.T) {
	for _, field := range []string{"generation", "head"} {
		t.Run(field, func(t *testing.T) {
			g, d, _, _ := referenceSetup(t)
			v := referenceStage(t, g, owner, d)
			g.mu.Lock()
			if field == "generation" {
				g.signerReferenceStages[v.ID].publication.Anchor.Generation++
			} else {
				g.signerReferenceStages[v.ID].publication.Anchor.Head++
			}
			g.mu.Unlock()
			if _, e := g.ApproveSignerReference(owner, v.ID); e == nil {
				t.Fatal("approval omitted captured anchor", field)
			}
		})
	}
}
func TestSignerReferenceObservedExpiryCannotReapproveAfterClockRollback(t *testing.T) {
	g, d, _, now := referenceSetup(t)
	v := referenceStage(t, g, owner, d)
	referenceApprove(t, g, owner, v)
	g.now = func() time.Time { return now.Add(2 * time.Minute) }
	if _, e := g.CommitSignerReference(context.Background(), owner, v.ID, "expired-attempt"); e == nil {
		t.Fatal("expired approval accepted")
	}
	g.now = func() time.Time { return now }
	if _, e := g.CommitSignerReference(context.Background(), owner, v.ID, "expired-attempt"); e == nil {
		t.Fatal("observed expiry resurrected approval")
	}
}

func TestSignerReferenceDistinctListenersHaveIndependentHeadsAndUnknownFences(t *testing.T) {
	g, d, s, _ := referenceSetup(t)
	applyShared(t, g, owner, Spec{Name: "independent-listener", Kind: "http", Listen: "127.0.0.1:18602", Target: "127.0.0.1:19990", HTTPHost: "example.test:18602"}, "independent-fixture")
	state, e := g.Snapshot(owner)
	if e != nil {
		t.Fatal(e)
	}
	d.Version = state.Version
	a := referenceStage(t, g, owner, d)
	other := d
	other.Listen = "127.0.0.1:18602"
	b := referenceStage(t, g, owner, other)
	referenceApprove(t, g, owner, a)
	referenceApprove(t, g, owner, b)
	s.mode = "lost"
	if r, e := g.CommitSignerReference(context.Background(), owner, a.ID, "listener-a"); e != nil || r.State != "unknown" {
		t.Fatal(r, e)
	}
	s.mode = ""
	if r, e := g.CommitSignerReference(context.Background(), owner, b.ID, "listener-b"); e != nil || r.State != "confirmed" {
		t.Fatal("unrelated listener blocked/conflicted", r, e)
	}
	if len(s.records) != 2 || s.heads[d.Listen] != 1 || s.heads[other.Listen] != 1 {
		t.Fatal("listener heads folded", s.heads)
	}
	if _, e = g.StageSignerReference(context.Background(), owner, other); e != nil {
		t.Fatal("unrelated listener restage", e)
	}
	if _, e = g.StageSignerReference(context.Background(), owner, d); e == nil {
		t.Fatal("unknown listener fence disappeared")
	}
}
