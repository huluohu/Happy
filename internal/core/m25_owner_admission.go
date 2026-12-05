package core

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	fb "happy.local/happy/internal/filebrowser"
)

type initialFolderOwnerAcknowledgement struct {
	AcceptNewEmptyOnly            bool
	AcceptIncompatibleOlderReader bool
	AcceptColdPairBackup          bool
}

func (a initialFolderOwnerAcknowledgement) complete() bool {
	return a.AcceptNewEmptyOnly && a.AcceptIncompatibleOlderReader && a.AcceptColdPairBackup
}

type initialFolderOwnerReview struct {
	source  *Gateway
	holder  Principal
	plan    initialFolderGuardPlan
	ack     initialFolderOwnerAcknowledgement
	subject [32]byte
}

// This value proves only in-process revalidation. No plan, receipt, marker or
// idempotency entry has been persisted, and it must not initiate media writes.
type initialFolderConsentBoundPlan struct {
	initialFolderGuardPlan
	Acknowledgement initialFolderOwnerAcknowledgement
	ReviewDigest    string
	Subject         [32]byte
}
type initialFolderConsentBoundJob struct {
	initialFolderGuardJob
	ReviewDigest string
}
type initialFolderOwnerFlight struct {
	expires time.Time
	review  *initialFolderOwnerReview
	started bool
	result  initialFolderOwnerAdmission
}
type initialFolderOwnerAdmission struct {
	Plan         initialFolderConsentBoundPlan
	Job          initialFolderConsentBoundJob
	ReviewDigest string
	flight       *initialFolderOwnerFlight
}

func hashInitialFolderOwnerReview(p initialFolderGuardPlan, a initialFolderOwnerAcknowledgement, subject [32]byte) string {
	raw, e := json.Marshal(struct {
		Plan            initialFolderGuardPlan            `json:"plan"`
		Acknowledgement initialFolderOwnerAcknowledgement `json:"acknowledgement"`
		Subject         [32]byte                          `json:"subject"`
	}{p, a, subject})
	if e != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (g *Gateway) freshFolderReadyForReviewLocked(p Principal, version uint64) error {
	if e := g.fileInitializationAuthorityLocked(p); e != nil {
		return e
	}
	if g.state.PrivateFiles != nil || g.state.WriteBlocked || version > fb.MaxSafeInteger || version != g.state.Version {
		return fail("files_conflict")
	}
	for _, j := range g.state.Jobs {
		if j.Operation == fileInitializeOperation || j.Operation == initialFolderPurpose {
			return fail("files_conflict")
		}
	}
	return g.fileRootAbsentLocked()
}

// Capture the exact enrolled management bytes and native held lock, not
// identity claims supplied by a caller. No writes or new locks occur here.
func (g *Gateway) freshFolderSubjectLocked(p Principal) ([32]byte, error) {
	refuse := func() ([32]byte, error) { return [32]byte{}, fail("files_storage_unavailable") }
	if g.lock == nil {
		return refuse()
	}
	root, e := openLocalPrivateInputRoot(filepath.Dir(g.path))
	if e != nil {
		return refuse()
	}
	defer root.Close()
	held, e := g.lock.Stat()
	named, ne := root.Lstat("state.json.lock")
	if e != nil || ne != nil || !os.SameFile(held, named) || !localPrivateFile(g.lock, held) {
		return refuse()
	}
	marker, e := localRead(root, "state.json.identity-required", 128)
	if e != nil || string(marker) != identityMarker {
		return refuse()
	}
	if _, e = root.Lstat(localJournalName); !os.IsNotExist(e) {
		return refuse()
	}
	raw, e := localRead(root, "state.json", stateMaxBytes)
	defer clear(raw)
	if e != nil || len(raw) == 0 {
		return refuse()
	}
	state, e := localDecodeState(raw)
	if e != nil || state.Identity == nil || state.WriteBlocked || state.PrivateFiles != nil ||
		state.Version != g.state.Version || state.Schema != g.state.Schema ||
		state.Identity.Version() != g.state.Identity.Version() || state.Identity.Epoch() != p.IdentityEpoch {
		return refuse()
	}
	acct, e := state.Identity.Resolve(p.Actor, p.AuthVersion)
	if e != nil || acct.Role != "owner" || acct.Scoped {
		return refuse()
	}
	return sha256.Sum256(raw), nil
}

func (g *Gateway) pruneFreshFolderReviewsLocked(now time.Time) {
	for review := range g.freshFolderReviews {
		if !now.Before(review.plan.ExpiresAt) {
			delete(g.freshFolderReviews, review)
		}
	}
	// These candidates cannot reach a writer. If a native handoff is later
	// added, it must atomically detach/fence before any write and must never
	// use this unstarted expiry to recycle an uncertain reservation.
	if g.freshFolderFlight != nil && !g.freshFolderFlight.started && !now.Before(g.freshFolderFlight.expires) {
		g.freshFolderFlight = nil
	}
}

// Candidate-only and deliberately uncalled. The default initialization uses
// its existing purpose, decoder and writer unchanged.
func (g *Gateway) previewFreshFolderAdmission(p Principal, version uint64, a initialFolderOwnerAcknowledgement) (*initialFolderOwnerReview, string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !a.complete() {
		return nil, "", fail("files_invalid")
	}
	if e := g.freshFolderReadyForReviewLocked(p, version); e != nil {
		return nil, "", e
	}
	now := g.now().UTC()
	g.pruneFreshFolderReviewsLocked(now)
	if g.freshFolderFlight != nil || len(g.freshFolderReviews) >= 4 {
		return nil, "", fail("files_busy")
	}
	subject, e := g.freshFolderSubjectLocked(p)
	if e != nil {
		return nil, "", e
	}
	expiry := now.Add(2 * time.Minute)
	if p.authority.expires.Before(expiry) {
		expiry = p.authority.expires.UTC()
	}
	if !now.Before(expiry) {
		return nil, "", fail("files_conflict")
	}
	b := initialFolderGuardBinding{p.Actor, p.IdentityEpoch, "fs-" + NewID()[:32], "mi-" + NewID()[:32]}
	exact, e := fb.InitialFolderMediaFingerprint(b.OwnerID, b.Epoch, b.StoreID, b.Incarnation)
	if e != nil {
		return nil, "", fail("files_invalid")
	}
	plan := initialFolderGuardPlan{initialFolderPurpose, initialFolderGuardFormat, b, NewID(), NewID(), version, g.state.Identity.Version(), p.AuthVersion, now, expiry, hex.EncodeToString(exact[:])}
	digest := hashInitialFolderOwnerReview(plan, a, subject)
	if digest == "" {
		return nil, "", fail("files_invalid")
	}
	review := &initialFolderOwnerReview{g, p, plan, a, subject}
	if g.freshFolderReviews == nil {
		g.freshFolderReviews = make(map[*initialFolderOwnerReview]string)
	}
	g.freshFolderReviews[review] = digest
	return review, digest, nil
}

func (g *Gateway) admitFreshFolderInMemory(p Principal, a *initialFolderOwnerReview, confirmation string) (initialFolderOwnerAdmission, error) {
	return g.admitFreshFolderSubject(p, a, confirmation, g.freshFolderSubjectLocked)
}

func (g *Gateway) admitFreshFolderSubject(p Principal, a *initialFolderOwnerReview, confirmation string, read func(Principal) ([32]byte, error)) (initialFolderOwnerAdmission, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	refuse := func() (initialFolderOwnerAdmission, error) {
		return initialFolderOwnerAdmission{}, fail("files_conflict")
	}
	now := g.now().UTC()
	g.pruneFreshFolderReviewsLocked(now)
	issued, registered := g.freshFolderReviews[a]
	if g.freshFolderFlight != nil || a == nil || !registered || a.source != g || !a.ack.complete() ||
		!sameAccountPrincipal(a.holder, p) || !validWOLHex(confirmation, 64) || issued != confirmation ||
		hashInitialFolderOwnerReview(a.plan, a.ack, a.subject) != confirmation {
		return refuse()
	}
	plan := a.plan
	if e := g.freshFolderReadyForReviewLocked(p, plan.StateVersion); e != nil {
		return initialFolderOwnerAdmission{}, e
	}
	subject, e := read(p)
	if e != nil || subject != a.subject {
		return refuse()
	}
	b := plan.Binding
	exact, e := fb.InitialFolderMediaFingerprint(b.OwnerID, b.Epoch, b.StoreID, b.Incarnation)
	if e != nil || hex.EncodeToString(exact[:]) != plan.ExpectedMedia || b.OwnerID != p.Actor ||
		b.Epoch != p.IdentityEpoch || plan.AuthVersion != p.AuthVersion {
		return refuse()
	}
	for _, prior := range g.state.Jobs {
		if prior.ID == plan.JobID || prior.PlanID == plan.PlanID {
			return refuse()
		}
	}
	raw, e := json.Marshal(plan)
	if e != nil {
		return refuse()
	}
	now = g.now().UTC()
	if !now.Before(plan.ExpiresAt) || !sameAccountPrincipal(a.holder, p) || g.fileInitializationAuthorityLocked(p) != nil {
		return refuse()
	}
	sum := sha256.Sum256(raw)
	job := initialFolderGuardJob{plan.JobID, plan.PlanID, plan.Purpose, p.Actor, plan.StateVersion, hex.EncodeToString(sum[:]), "running", now}
	guard, e := deriveInitialFolderGuard(*g.state.Identity, g.state.Version, plan, []initialFolderGuardJob{job}, now)
	if e != nil || guard.Phase != "initializing" {
		return refuse()
	}
	flight := &initialFolderOwnerFlight{expires: plan.ExpiresAt, review: a}
	g.freshFolderFlight = flight
	clear(g.freshFolderReviews)
	flight.result = initialFolderOwnerAdmission{initialFolderConsentBoundPlan{plan, a.ack, confirmation, subject}, initialFolderConsentBoundJob{job, confirmation}, confirmation, flight}
	return flight.result, nil
}
