package core

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSharedTLSModelContractExists(t *testing.T) {
	g := openTest(t)
	for _, name := range []string{"StageSharedTLSBinding", "CommitSharedTLSBinding"} {
		if !reflect.ValueOf(g).MethodByName(name).IsValid() {
			t.Fatalf("missing mock shared TLS binding contract %s", name)
		}
	}
}

// This backend never creates a socket/TLS config. Its coordinator models atomic
// source generation/head checking while the core swaps a metadata-only version.
type fakeSharedTLSBackend struct {
	*journalFixtureBackend
	mu                                  sync.Mutex
	keys                                map[string]*pairFixtureSource
	heads                               map[string]uint64
	txns                                map[string]signerReferencePublication
	prepares, publishes                 int
	closes                              map[string]int
	prepareMode, publishMode, closeMode string
	prepareEntered, prepareRelease      chan struct{}
	late                                func() error
}
type fakeTLSCandidate struct {
	source      *fakeSharedTLSBackend
	publication signerReferencePublication
	originalID  string
	closed      bool
}

func (c *fakeTLSCandidate) Binding() signerReferencePublication { return c.publication }
func (c *fakeTLSCandidate) Check(ctx context.Context) error {
	s := c.source
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.keys[c.publication.Binding.Reference.ID]
	if k == nil || c.closed {
		return errors.New("PRIVATE-CANDIDATE-STALE")
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if ctx.Err() != nil || k.locked || k.deleted || k.ref != c.publication.Binding.Reference || k.generation != c.publication.Anchor.Generation {
		return errors.New("PRIVATE-CANDIDATE-STALE")
	}
	return nil
}
func (c *fakeTLSCandidate) Close() error {
	s := c.source
	s.mu.Lock()
	defer s.mu.Unlock()
	if !c.closed {
		c.closed = true
		s.closes[c.originalID]++
	}
	if s.closeMode == "error" {
		return errors.New("PRIVATE-CLOSE-ERROR")
	}
	return nil
}
func (s *fakeSharedTLSBackend) Acquire(ctx context.Context, b signerPairBinding) (signerPairLease, error) {
	s.mu.Lock()
	k := s.keys[b.Reference.ID]
	s.mu.Unlock()
	if k == nil {
		return nil, errSignerPairStale
	}
	return k.Acquire(ctx, b)
}
func (s *fakeSharedTLSBackend) CaptureReference(ctx context.Context, b signerPairBinding, listen string) (signerReferenceAnchor, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.keys[b.Reference.ID]
	if k == nil {
		return signerReferenceAnchor{}, errSignerPairStale
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if ctx.Err() != nil || k.locked || k.deleted || k.ref != b.Reference || k.actor != b.Actor || k.object != b.Certificate {
		return signerReferenceAnchor{}, errSignerPairStale
	}
	return signerReferenceAnchor{Generation: k.generation, Head: s.heads[listen]}, nil
}
func (s *fakeSharedTLSBackend) PublishReference(ctx context.Context, p signerReferencePublication) (signerReferenceDecision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.publishes++
	s.txns[p.ID] = p
	s.heads[p.Listen]++
	return signerReferenceDecision{p.ID, p.Digest, "confirmed"}, nil
}
func (s *fakeSharedTLSBackend) LookupReference(ctx context.Context, p signerReferencePublication) (signerReferenceDecision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, ok := s.txns[p.ID]; ok && old == p {
		return signerReferenceDecision{p.ID, p.Digest, "confirmed"}, nil
	}
	return signerReferenceDecision{p.ID, p.Digest, "not_applied"}, nil
}
func (s *fakeSharedTLSBackend) LookupRecoveredReference(ctx context.Context, r signerJournalRecord) (signerReferenceDecision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, ok := s.txns[r.ID]; ok {
		if old.Digest != r.Digest || old.Binding.Actor != r.Actor || old.Binding.IdentityEpoch != r.Epoch {
			return signerReferenceDecision{}, errors.New("PRIVATE-HISTORY-CONFLICT")
		}
		return signerReferenceDecision{r.ID, r.Digest, "confirmed"}, nil
	}
	return signerReferenceDecision{r.ID, r.Digest, "not_applied"}, nil
}
func (s *fakeSharedTLSBackend) PrepareSharedTLS(ctx context.Context, p signerReferencePublication) (sharedTLSModelCandidate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prepares++
	if s.prepareEntered != nil {
		s.prepareEntered <- struct{}{}
		select {
		case <-s.prepareRelease:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	c := &fakeTLSCandidate{source: s, publication: p, originalID: p.ID}
	switch s.prepareMode {
	case "error":
		return nil, errors.New("PRIVATE-PREPARE-ERROR")
	case "partial":
		return c, errors.New("PRIVATE-PARTIAL-ERROR")
	case "panic":
		panic("PRIVATE-PREPARE-PANIC")
	case "binding":
		c.publication.Digest = "foreign"
	}
	return c, nil
}
func (s *fakeSharedTLSBackend) PublishSharedTLS(ctx context.Context, p signerReferencePublication, c sharedTLSModelCandidate, publish func() error) (signerReferenceDecision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.publishes++
	k := s.keys[p.Binding.Reference.ID]
	if k == nil {
		return signerReferenceDecision{p.ID, p.Digest, "not_applied"}, nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if ctx.Err() != nil || k.locked || k.deleted || k.ref != p.Binding.Reference || k.generation != p.Anchor.Generation || s.heads[p.Listen] != p.Anchor.Head {
		return signerReferenceDecision{p.ID, p.Digest, "not_applied"}, nil
	}
	switch s.publishMode {
	case "reject":
		return signerReferenceDecision{p.ID, p.Digest, "not_applied"}, nil
	case "error-before":
		return signerReferenceDecision{}, errors.New("PRIVATE-PUBLISH-ERROR")
	case "panic-before":
		panic("PRIVATE-PUBLISH-PANIC")
	case "no-swap":
		return signerReferenceDecision{p.ID, p.Digest, "confirmed"}, nil
	case "late":
		s.late = publish
		return signerReferenceDecision{p.ID, p.Digest, "not_applied"}, nil
	}
	if e := publish(); e != nil {
		return signerReferenceDecision{p.ID, p.Digest, "not_applied"}, nil
	}
	if s.publishMode == "double" {
		_ = publish()
	}
	s.txns[p.ID] = p
	s.heads[p.Listen]++
	switch s.publishMode {
	case "lost":
		return signerReferenceDecision{}, errors.New("PRIVATE-LOST-RESULT")
	case "panic-after":
		panic("PRIVATE-PUBLISH-PANIC")
	case "contradict":
		return signerReferenceDecision{p.ID, p.Digest, "not_applied"}, nil
	}
	return signerReferenceDecision{p.ID, p.Digest, "confirmed"}, nil
}
func tlsModelFixture(t *testing.T) (*Gateway, Principal, SharedTLSBindingDraft, *fakeSharedTLSBackend) {
	t.Helper()
	g, p, d, base, a := prepareJournalGateway(t, false)
	s := &fakeSharedTLSBackend{journalFixtureBackend: base, keys: map[string]*pairFixtureSource{d.Reference.ID: base.pairFixtureSource}, heads: map[string]uint64{}, txns: map[string]signerReferencePublication{}, closes: map[string]int{}}
	g.signerPairSource = s
	if e := g.attachSignerReferenceJournal(a, s.namespace, true); e != nil {
		t.Fatal(e)
	}
	return g, p, SharedTLSBindingDraft{Reference: d}, s
}
func tlsModelStage(t *testing.T, g *Gateway, p Principal, d SharedTLSBindingDraft) SignerStageView {
	t.Helper()
	v, e := g.StageSharedTLSBinding(context.Background(), p, d)
	if e != nil {
		t.Fatal("TLS model stage", e)
	}
	return v
}
func tlsModelCommit(t *testing.T, g *Gateway, p Principal, v SignerStageView, key string) SignerReferenceReceipt {
	t.Helper()
	referenceApprove(t, g, p, v)
	r, e := g.CommitSharedTLSBinding(context.Background(), p, v.ID, key)
	if e != nil || r.State != "confirmed" || r.Mode != "synthetic-listener-tls-contract" || r.ActivationAvailable {
		t.Fatal("model commit", r, e)
	}
	return r
}
func addTLSReplacement(t *testing.T, g *Gateway, p Principal, s *fakeSharedTLSBackend, d SharedTLSBindingDraft) SharedTLSBindingDraft {
	t.Helper()
	leaf, root, key, _ := certificateFixture(t, false)
	plan, e := g.PreviewPublicCertificate(p, "cert-replacement", string(append(leaf, root...)), true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "fixture-second-public-cert"); e != nil {
		t.Fatal(e)
	}
	block, _ := pem.Decode(key)
	parsed, e := x509.ParsePKCS8PrivateKey(block.Bytes)
	if e != nil {
		t.Fatal(e)
	}
	source := &pairFixtureSource{signer: parsed.(crypto.Signer), ref: SignerReference{ID: "synthetic-second-ref", Revision: 1, Provider: "synthetic-v1"}, generation: 1, actor: p.Actor, object: plan.After.Name}
	s.keys[source.ref.ID] = source
	state, e := g.Snapshot(p)
	if e != nil {
		t.Fatal(e)
	}
	d.Reference.Certificate = plan.After.Name
	d.Reference.Fingerprint = plan.After.CertificateSHA256
	d.Reference.Reference = source.ref
	d.Reference.Version = state.Version
	return d
}
func TestSharedTLSModelExplicitAllRuleBindingAndAtomicOldReaders(t *testing.T) {
	g, p, d, s := tlsModelFixture(t)
	v := tlsModelStage(t, g, p, d)
	if v.Purpose != sharedTLSModelPurpose || len(v.Affected) != 2 {
		t.Fatal("not all-sibling TLS purpose", v)
	}
	if _, e := g.CommitSharedTLSBinding(context.Background(), p, v.ID, "missing-approval"); e == nil {
		t.Fatal("TLS used proof as approval")
	}
	r := tlsModelCommit(t, g, p, v, "first-model")
	if s.publishes != 1 {
		t.Fatal("wrong publisher")
	}
	old, e := g.acquireSharedTLSModel(context.Background(), d.Reference.Listen, "example.test")
	if e != nil {
		t.Fatal(e)
	}
	defer old.Release()
	first, e := old.Observe(context.Background())
	if e != nil || first.Revision != 1 || first.ActualTLS || first.ActivationAvailable {
		t.Fatal(first, e)
	}
	replacement := addTLSReplacement(t, g, p, s, d)
	replacement.ExpectedRevision = 1
	next := tlsModelStage(t, g, p, replacement)
	tlsModelCommit(t, g, p, next, "second-model")
	current, e := g.acquireSharedTLSModel(context.Background(), d.Reference.Listen, "example.test")
	if e != nil {
		t.Fatal(e)
	}
	defer current.Release()
	second, e := current.Observe(context.Background())
	if e != nil || second.Revision != 2 || second.CertificateSHA256 == first.CertificateSHA256 {
		t.Fatal("not replaced atomically", second, e)
	}
	drained, e := old.Observe(context.Background())
	if e != nil || drained != first {
		t.Fatal("old reader mutated", drained, e)
	}
	if s.closes[v.ID] != 0 {
		t.Fatal("old reader closed early")
	}
	old.Release()
	if s.closes[v.ID] != 1 {
		t.Fatal("retired reader not closed once")
	}
	old.Release()
	repeated, e := g.CommitSharedTLSBinding(context.Background(), p, v.ID, "first-model")
	if e != nil || repeated != r || s.publishes != 2 {
		t.Fatal("approval replay", repeated, e)
	}
	if len(g.forwards) != 0 || len(g.httpListeners) != 0 {
		t.Fatal("model opened an actual frontend listener")
	}
}
func TestSharedTLSModelRejectedCandidatePreservesOld(t *testing.T) {
	for _, mode := range []string{"error", "partial", "panic", "binding"} {
		t.Run(mode, func(t *testing.T) {
			g, p, d, s := tlsModelFixture(t)
			v := tlsModelStage(t, g, p, d)
			tlsModelCommit(t, g, p, v, "old-confirmed")
			d.ExpectedRevision = 1
			next := tlsModelStage(t, g, p, d)
			referenceApprove(t, g, p, next)
			s.prepareMode = mode
			if r, e := g.CommitSharedTLSBinding(context.Background(), p, next.ID, "failed-replacement"); e == nil || r.State == "confirmed" {
				t.Fatal("bad candidate published", r, e)
			}
			h, e := g.acquireSharedTLSModel(context.Background(), d.Reference.Listen, "example.test")
			if e != nil {
				t.Fatal("old model lost", e)
			}
			defer h.Release()
			observed, e := h.Observe(context.Background())
			if e != nil || observed.Revision != 1 {
				t.Fatal(observed, e)
			}
		})
	}
}

func TestSharedTLSModelPurposeHostsSNIAndReadOnlyBoundaries(t *testing.T) {
	g, p, d, s := tlsModelFixture(t)
	ordinary := referenceStage(t, g, p, d.Reference)
	referenceApprove(t, g, p, ordinary)
	if _, e := g.CommitSharedTLSBinding(context.Background(), p, ordinary.ID, "wrong-purpose"); e == nil {
		t.Fatal("reference approval promoted to TLS")
	}
	v := tlsModelStage(t, g, p, d)
	referenceApprove(t, g, p, v)
	if _, e := g.CommitSignerReference(context.Background(), p, v.ID, "wrong-dispatch"); e == nil {
		t.Fatal("generic dispatcher accepted TLS purpose")
	}
	if _, e := g.CommitSharedTLSBinding(context.Background(), p, v.ID, "right-dispatch"); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"unknown.test", "", "example.test:18601", "example.test.", "localhost", "127.0.0.1"} {
		if h, e := g.acquireSharedTLSModel(context.Background(), d.Reference.Listen, name); e == nil {
			h.Release()
			t.Fatal("unknown SNI accepted", name)
		}
	}
	allowed, e := g.acquireSharedTLSModel(context.Background(), d.Reference.Listen, "EXAMPLE.TEST")
	if e != nil {
		t.Fatal(e)
	}
	allowed.Release()
	for _, principal := range []Principal{{Actor: p.Actor, Session: p.Session, Role: "owner", Scoped: true}, {Actor: "foreign", Session: "foreign", Role: "viewer"}} {
		if _, e = g.StageSharedTLSBinding(context.Background(), principal, d); e == nil {
			t.Fatal("scoped/forged TLS authority")
		}
	}
	d.ExpectedRevision = 0
	if _, e = g.StageSharedTLSBinding(context.Background(), p, d); e == nil {
		t.Fatal("stale model revision staged")
	}
	// Entire group hostname coverage is checked, including a disabled sibling.
	g.mu.Lock()
	g.state.Services[2].HTTPHost = "uncovered.test:18601"
	g.state.Version++
	g.mu.Unlock()
	d.Reference.Version = g.state.Version
	d.ExpectedRevision = 1
	if _, e = g.StageSharedTLSBinding(context.Background(), p, d); e == nil {
		t.Fatal("uncovered sibling accepted")
	}
	if _, e = g.acquireSharedTLSModel(context.Background(), d.Reference.Listen, "example.test"); e == nil {
		t.Fatal("mutated group retained old eligibility")
	}
	if s.publishes != 1 || len(g.forwards) != 0 {
		t.Fatal("invalid policy wrote/opened service")
	}
}
func TestSharedTLSModelUnknownAndCoordinatorCallbacksNeverInventRollback(t *testing.T) {
	for _, mode := range []string{"reject", "error-before", "panic-before", "no-swap", "late", "lost", "panic-after", "contradict", "double"} {
		t.Run(mode, func(t *testing.T) {
			g, p, d, s := tlsModelFixture(t)
			first := tlsModelStage(t, g, p, d)
			tlsModelCommit(t, g, p, first, "known-old")
			held, e := g.acquireSharedTLSModel(context.Background(), d.Reference.Listen, "example.test")
			if e != nil {
				t.Fatal(e)
			}
			defer held.Release()
			d.ExpectedRevision = 1
			next := tlsModelStage(t, g, p, d)
			referenceApprove(t, g, p, next)
			s.publishMode = mode
			r, e := g.CommitSharedTLSBinding(context.Background(), p, next.ID, "coordinator-fault")
			if e != nil {
				t.Fatal(r, e)
			}
			knownNoSwap := mode == "reject" || mode == "late"
			if knownNoSwap {
				if r.State != "not_applied" {
					t.Fatal("known refusal invented swap", r)
				}
			} else if r.State != "unknown" {
				t.Fatal("contradiction invented certainty", r)
			}
			if mode == "late" {
				if s.late == nil || s.late() == nil {
					t.Fatal("late callback accepted")
				}
			}
			swapped := mode == "lost" || mode == "panic-after" || mode == "contradict" || mode == "double"
			actual := g.sharedTLSModels[d.Reference.Listen].active.publication.TLSRevision + 1
			want := uint64(1)
			if swapped {
				want = 2
			}
			if actual != want {
				t.Fatal("wrong atomic pointer", mode, actual, want)
			}
			if !knownNoSwap {
				if _, e = g.acquireSharedTLSModel(context.Background(), d.Reference.Listen, "example.test"); e == nil {
					t.Fatal("unknown runtime unfenced")
				}
				if _, e = g.ReadSignerReferenceReceipt(context.Background(), p, next.ID, "coordinator-fault"); e != nil {
					t.Fatal(e)
				}
				if _, e = g.acquireSharedTLSModel(context.Background(), d.Reference.Listen, "example.test"); e == nil {
					t.Fatal("historical receipt reactivated model")
				}
			}
			old, e := held.Observe(context.Background())
			if e != nil || old.Revision != 1 {
				t.Fatal("old borrowed version mutated", old, e)
			}
			repeats := s.publishes
			_, _ = g.CommitSharedTLSBinding(context.Background(), p, next.ID, "coordinator-fault")
			if s.publishes != repeats {
				t.Fatal("fault retried atomic swap")
			}
		})
	}
}
func TestSharedTLSModelRevocationExpiryLastRuleAndClose(t *testing.T) {
	for _, mode := range []string{"lock", "generation", "delete", "expiry", "disable-cert", "last-rule", "close"} {
		t.Run(mode, func(t *testing.T) {
			g, p, d, s := tlsModelFixture(t)
			v := tlsModelStage(t, g, p, d)
			tlsModelCommit(t, g, p, v, "active-model")
			h, e := g.acquireSharedTLSModel(context.Background(), d.Reference.Listen, "example.test")
			if e != nil {
				t.Fatal(e)
			}
			defer h.Release()
			key := s.keys[d.Reference.Reference.ID]
			switch mode {
			case "lock":
				key.locked = true
			case "generation":
				key.generation++
			case "delete":
				key.deleted = true
			case "expiry":
				// The live scheduler reads the clock under g.mu. Publish this
				// immutable fake time under the same lock, without stopping it.
				g.mu.Lock()
				later := g.now().Add(2 * time.Minute)
				g.now = func() time.Time { return later }
				g.mu.Unlock()
			case "disable-cert":
				g.state.Services[0].Enabled = false
			case "last-rule":
				g.state.Services = g.state.Services[:1]
			case "close":
				g.Close()
			}
			if _, e = h.Observe(context.Background()); e == nil {
				t.Fatal("revoked reader remains usable", mode)
			}
			if borrowed, e := g.acquireSharedTLSModel(context.Background(), d.Reference.Listen, "example.test"); e == nil {
				borrowed.Release()
				t.Fatal("revoked model acquired", mode)
			}
		})
	}
}
func TestSharedTLSModelRollbackNeedsFreshCurrentRevisionAndValidOldSource(t *testing.T) {
	g, p, d, s := tlsModelFixture(t)
	first := tlsModelStage(t, g, p, d)
	tlsModelCommit(t, g, p, first, "initial")
	nextDraft := addTLSReplacement(t, g, p, s, d)
	nextDraft.ExpectedRevision = 1
	next := tlsModelStage(t, g, p, nextDraft)
	tlsModelCommit(t, g, p, next, "replacement")
	state, e := g.Snapshot(p)
	if e != nil {
		t.Fatal(e)
	}
	d.Reference.Version = state.Version
	d.ExpectedRevision = 2
	rollback := tlsModelStage(t, g, p, d)
	if _, e = g.CommitSharedTLSBinding(context.Background(), p, rollback.ID, "fresh-rollback"); e == nil {
		t.Fatal("rollback bypassed approval")
	}
	tlsModelCommit(t, g, p, rollback, "fresh-rollback")
	h, e := g.acquireSharedTLSModel(context.Background(), d.Reference.Listen, "example.test")
	if e != nil {
		t.Fatal(e)
	}
	defer h.Release()
	observed, e := h.Observe(context.Background())
	if e != nil || observed.Revision != 3 || observed.CertificateSHA256 != d.Reference.Fingerprint {
		t.Fatal("rollback reused revision/incorrect cert", observed, e)
	}
	s.keys[d.Reference.Reference.ID].locked = true
	d.ExpectedRevision = 3
	if _, e = g.StageSharedTLSBinding(context.Background(), p, d); e == nil {
		t.Fatal("revoked original key offered as rollback")
	}
}
func TestSharedTLSModelConcurrentBorrowsAreBoundedAndOpaque(t *testing.T) {
	g, p, d, s := tlsModelFixture(t)
	v := tlsModelStage(t, g, p, d)
	tlsModelCommit(t, g, p, v, "concurrent-base")
	handles := make([]*sharedTLSModelBorrow, 128)
	for i := range handles {
		var e error
		handles[i], e = g.acquireSharedTLSModel(context.Background(), d.Reference.Listen, "example.test")
		if e != nil {
			t.Fatal(e)
		}
	}
	if h, e := g.acquireSharedTLSModel(context.Background(), d.Reference.Listen, "example.test"); e == nil {
		h.Release()
		t.Fatal("unbounded readers")
	}
	for _, value := range []any{handles[0], *handles[0]} {
		raw, _ := json.Marshal(value)
		text := fmt.Sprintf("%+v %#v", value, value) + string(raw)
		for _, secret := range []string{p.Session, d.Reference.Reference.ID} {
			if strings.Contains(text, secret) {
				t.Fatal("lease leaked binding")
			}
		}
	}
	d.ExpectedRevision = 1
	next := tlsModelStage(t, g, p, d)
	tlsModelCommit(t, g, p, next, "concurrent-update")
	var wg sync.WaitGroup
	for _, h := range handles {
		wg.Add(1)
		go func(borrowed *sharedTLSModelBorrow) {
			defer wg.Done()
			observed, e := borrowed.Observe(context.Background())
			if e != nil || observed.Revision != 1 {
				t.Error(observed, e)
			}
			copy := *borrowed
			borrowed.Release()
			copy.Release()
		}(h)
	}
	wg.Wait()
	if g.sharedTLSBorrowCount != 0 || s.closes[v.ID] != 1 {
		t.Fatal("reader/close accounting", g.sharedTLSBorrowCount, s.closes[v.ID])
	}
}
func TestSharedTLSModelCleanupFaultIsListenerScoped(t *testing.T) {
	g, p, d, s := tlsModelFixture(t)
	first := tlsModelStage(t, g, p, d)
	tlsModelCommit(t, g, p, first, "first-listener")
	applyShared(t, g, p, Spec{Name: "other-tls-listener", Kind: "http", Listen: "127.0.0.1:18602", Target: "127.0.0.1:19990", HTTPHost: "example.test:18602"}, "fixture-other-tls")
	d.Reference.Version = g.state.Version
	d.ExpectedRevision = 1
	bad := tlsModelStage(t, g, p, d)
	referenceApprove(t, g, p, bad)
	s.prepareMode = "partial"
	s.closeMode = "error"
	if _, e := g.CommitSharedTLSBinding(context.Background(), p, bad.ID, "cleanup-failed-candidate"); e == nil {
		t.Fatal("partial preparation accepted")
	}
	s.prepareMode = ""
	s.closeMode = ""
	old, e := g.acquireSharedTLSModel(context.Background(), d.Reference.Listen, "example.test")
	if e != nil {
		t.Error("unused candidate cleanup killed known old", e)
	} else {
		old.Release()
	}
	other := d
	other.Reference.Listen = "127.0.0.1:18602"
	other.ExpectedRevision = 0
	next := tlsModelStage(t, g, p, other)
	tlsModelCommit(t, g, p, next, "unrelated-listener")
}

func TestSharedTLSModelJournalUnknownAndRestartNeverRestoreBinding(t *testing.T) {
	g, p, d, s := tlsModelFixture(t)
	first := tlsModelStage(t, g, p, d)
	tlsModelCommit(t, g, p, first, "first-before-journal-failure")
	d.ExpectedRevision = 1
	next := tlsModelStage(t, g, p, d)
	referenceApprove(t, g, p, next)
	a := g.signerReferenceJournal.authority
	saves := 0
	g.signerReferenceJournal.fault = func(phase string) error {
		if phase == "before-temp" {
			saves++
		}
		if saves == 2 && phase == "before-rename" {
			return errors.New("PRIVATE-TERMINAL-JOURNAL")
		}
		return nil
	}
	receipt, e := g.CommitSharedTLSBinding(context.Background(), p, next.ID, "uncertain-terminal")
	if e == nil || receipt.State != "unknown" || g.sharedTLSModels[d.Reference.Listen].active.publication.TLSRevision+1 != 2 {
		t.Fatal("unknown invented rollback/success", receipt, e)
	}
	if _, e = g.acquireSharedTLSModel(context.Background(), d.Reference.Listen, "example.test"); e == nil {
		t.Fatal("journal uncertainty did not fence model")
	}
	path := g.path
	g.Close()
	restored, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer restored.Close()
	if restored.signerPairSource != nil || len(restored.sharedTLSModels) != 0 || len(restored.sharedTLSVersions) != 0 {
		t.Fatal("normal startup restored signer/model")
	}
	restored.signerPairSource = s
	if e = restored.attachSignerReferenceJournal(a, s.namespace, false); e != nil {
		t.Fatal(e)
	}
	current, e := restored.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "model-history-new-session")
	if e != nil {
		t.Fatal(e)
	}
	historical, e := restored.InspectRecoveredSignerReference(context.Background(), current, next.ID, next.Digest)
	if e != nil || historical.State != "confirmed" || historical.ActivationAvailable {
		t.Fatal(historical, e)
	}
	if _, e = restored.StageSharedTLSBinding(context.Background(), current, d); e == nil {
		t.Fatal("historical receipt restored TLS approval")
	}
	if _, e = restored.acquireSharedTLSModel(context.Background(), d.Reference.Listen, "example.test"); e == nil {
		t.Fatal("historical record restored active model")
	}
	if _, e = restored.CommitSharedTLSBinding(context.Background(), current, next.ID, "uncertain-terminal"); e == nil {
		t.Fatal("restarted model transaction replayed")
	}
	if s.publishes != 2 {
		t.Fatal("metadata read replayed publication")
	}
}
func TestSharedTLSModelCancelDuringPreparationPreservesOld(t *testing.T) {
	g, p, d, s := tlsModelFixture(t)
	first := tlsModelStage(t, g, p, d)
	tlsModelCommit(t, g, p, first, "before-cancel")
	d.ExpectedRevision = 1
	next := tlsModelStage(t, g, p, d)
	referenceApprove(t, g, p, next)
	s.prepareEntered = make(chan struct{}, 1)
	s.prepareRelease = make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, e := g.CommitSharedTLSBinding(context.Background(), p, next.ID, "cancel-preparation")
		done <- e
	}()
	awaitPairSignal(t, s.prepareEntered)
	if _, e := g.CancelSignerReference(p, next.ID); e != nil {
		t.Fatal(e)
	}
	close(s.prepareRelease)
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("cancelled candidate published")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancelled prepare stalled")
	}
	if s.publishes != 1 {
		t.Fatal("cancel dispatched new binding")
	}
	h, e := g.acquireSharedTLSModel(context.Background(), d.Reference.Listen, "example.test")
	if e != nil {
		t.Fatal(e)
	}
	defer h.Release()
	observed, e := h.Observe(context.Background())
	if e != nil || observed.Revision != 1 {
		t.Fatal(observed, e)
	}
}
func TestSharedTLSModelConcurrentReplaceDoesNotMixVersions(t *testing.T) {
	g, p, d, s := tlsModelFixture(t)
	first := tlsModelStage(t, g, p, d)
	tlsModelCommit(t, g, p, first, "reader-base")
	replacement := addTLSReplacement(t, g, p, s, d)
	replacement.ExpectedRevision = 1
	a := tlsModelStage(t, g, p, replacement)
	b := tlsModelStage(t, g, p, replacement)
	referenceApprove(t, g, p, a)
	referenceApprove(t, g, p, b)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < 4; j++ {
				h, e := g.acquireSharedTLSModel(context.Background(), d.Reference.Listen, "example.test")
				if e != nil {
					t.Error(e)
					return
				}
				value, e := h.Observe(context.Background())
				h.Release()
				if e != nil {
					t.Error(e)
					return
				}
				if value.Revision == 1 && value.CertificateSHA256 != d.Reference.Fingerprint || value.Revision == 2 && value.CertificateSHA256 != replacement.Reference.Fingerprint || value.Revision < 1 || value.Revision > 2 {
					t.Error("mixed version/certificate", value)
				}
			}
		}()
	}
	results := make(chan SignerReferenceReceipt, 2)
	for i, v := range []SignerStageView{a, b} {
		wg.Add(1)
		go func(view SignerStageView, index int) {
			defer wg.Done()
			<-start
			r, _ := g.CommitSharedTLSBinding(context.Background(), p, view.ID, fmt.Sprintf("racing-update-%d", index))
			results <- r
		}(v, i)
	}
	close(start)
	wg.Wait()
	close(results)
	confirmed := 0
	for r := range results {
		if r.State == "confirmed" {
			confirmed++
		}
	}
	if confirmed != 1 || s.publishes != 2 {
		t.Fatal("same old revision swapped twice", confirmed, s.publishes)
	}
}
