package filebrowser

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"
)

type principal struct {
	owner, epoch, session string
	version               uint64
}
type preview struct {
	plan            Plan
	who             principal
	blob            BlobID
	cancelled, used bool
	receiptID       string
}
type authorityWatcher struct{ cancel context.CancelFunc }

type Store struct {
	authorityWatchers         map[*authorityWatcher]struct{}
	mu                        sync.Mutex // memory only; never held over Access, encoding, hashing, I/O or joins
	storage                   Storage
	format                    privateIndexFormat    // fixed at open; no format negotiation
	extension                 privateIndexExtension // immutable after publication
	d                         *diskImage            // immutable after publication; readers may retain the pointer
	identity                  ImageIdentity
	nonce                     string
	blocked, closed, mutation bool
	previews                  map[string]*preview
	pending                   map[string]diskReceipt
	transfers                 map[string]*transfer
	downloads                 map[*Download]bool
	payloads                  int
	tx                        chan struct{} // exclusive metadata transaction admission, not a mutex held by a callback
	ctx                       context.Context
	cancel                    context.CancelFunc
	wg                        sync.WaitGroup
	closeOnce                 sync.Once
	closeDone                 chan struct{}
	closeErr                  error
}

func newID(prefix string) (string, error) {
	var raw [16]byte
	if _, e := rand.Read(raw[:]); e != nil {
		return "", failure("files_storage_unavailable")
	}
	return prefix + hex.EncodeToString(raw[:]), nil
}
func digestText(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
func (s *Store) principal(a Access) (principal, error) {
	if a == nil || a.Check() != nil {
		return principal{}, failure("files_forbidden")
	}
	p := principal{a.OwnerID(), a.IdentityEpoch(), a.SessionBinding(), a.IdentityVersion()}
	if !validIdentityReference(p.owner) || !validIdentityReference(p.epoch) || p.session == "" || p.version > MaxSafeInteger {
		return principal{}, failure("files_forbidden")
	}
	p.session = digestText(s.nonce + "\x00" + p.session)
	return p, nil
}
func sameOwner(owner, epoch string, p principal) bool { return owner == p.owner && epoch == p.epoch }
func (s *Store) begin() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return failure("files_storage_unavailable")
	}
	s.wg.Add(1)
	return nil
}
func (s *Store) end() { s.wg.Done() }
func (s *Store) acquire(ctx context.Context, wait bool) error {
	if !wait {
		select {
		case s.tx <- struct{}{}:
			return nil
		default:
			return failure("files_busy")
		}
	}
	select {
	case s.tx <- struct{}{}:
		return nil
	case <-ctx.Done():
		return failure("files_expired")
	case <-s.ctx.Done():
		return failure("files_storage_unavailable")
	}
}
func (s *Store) release() { <-s.tx }

// readBlockedLocked classifies external reads. An already admitted writer
// still uses the persistent fence alone to finish its expected terminal CAS.
func (s *Store) readBlockedLocked() bool {
	return s.blocked || s.extension.unresolved
}

func (s *Store) current() (*diskImage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, failure("files_storage_unavailable")
	}
	if s.readBlockedLocked() {
		return nil, failure("files_storage_uncertain")
	}
	return s.d, nil
}

// AuthorityState is a memory-only projection, not an authorization grant.
func (s *Store) AuthorityState() (blocked, closed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readBlockedLocked(), s.closed
}

// WatchAuthority atomically observes state and registers a context cancellation
// for the current authority generation. The first fence ends existing grants;
// fresh grants may still read last-verified snapshots and original receipts.
// Repeated fences do not invalidate that recovery generation. Only pass a
// context.CancelFunc: cancellation never performs I/O or reenters the gateway.
func (s *Store) WatchAuthority(cancel context.CancelFunc) (blocked, closed bool, unwatch func()) {
	watcher := &authorityWatcher{cancel: cancel}
	s.mu.Lock()
	blocked, closed = s.readBlockedLocked(), s.closed
	if !closed && cancel != nil {
		if s.authorityWatchers == nil {
			s.authorityWatchers = map[*authorityWatcher]struct{}{}
		}
		s.authorityWatchers[watcher] = struct{}{}
	}
	s.mu.Unlock()
	if closed && cancel != nil {
		cancel()
	}
	return blocked, closed, func() {
		s.mu.Lock()
		delete(s.authorityWatchers, watcher)
		s.mu.Unlock()
	}
}
func (s *Store) takeAuthorityWatchersLocked() []context.CancelFunc {
	out := make([]context.CancelFunc, 0, len(s.authorityWatchers))
	for watcher := range s.authorityWatchers {
		out = append(out, watcher.cancel)
	}
	clear(s.authorityWatchers)
	return out
}
func (s *Store) fence() {
	s.mu.Lock()
	var cancelled []context.CancelFunc
	if !s.blocked {
		cancelled = s.takeAuthorityWatchersLocked()
	}
	s.blocked = true
	ts := make([]*transfer, 0, len(s.transfers))
	for _, t := range s.transfers {
		ts = append(ts, t)
	}
	ds := make([]*Download, 0, len(s.downloads))
	for d := range s.downloads {
		ds = append(ds, d)
	}
	s.mu.Unlock()
	for _, cancel := range cancelled {
		cancel()
	}
	for _, t := range ts {
		t.cancel()
	}
	for _, d := range ds {
		d.transfer.cancel()
	}
}

// commit owns the transaction token. Serialization and checksum computation are
// outside the memory mutex. Only a durable result publishes a new snapshot.
func (s *Store) commit(d diskImage) error {
	s.mu.Lock()
	x := s.extension
	s.mu.Unlock()
	return s.commitPrivateMedia(d, x)
}

func (s *Store) commitPrivateMedia(d diskImage, x privateIndexExtension) error {
	s.mu.Lock()
	previous := s.identity
	current := s.d
	generation := current.Generation
	blocked := s.blocked
	s.mu.Unlock()
	if blocked {
		return failure("files_storage_uncertain")
	}
	if generation == MaxSafeInteger {
		return s.completionCapacityFailure()
	}
	d.Generation = generation + 1
	s.mu.Lock()
	funded := s.generationCapacityLocked(d)
	s.mu.Unlock()
	if !funded {
		return s.completionCapacityFailure()
	}
	if checkRuntimeInventory(s.storage, previous, current) != nil {
		s.fence()
		return failure("files_storage_uncertain")
	}
	raw, e := s.format.publish(d, x)
	if e != nil || len(raw) == 0 || len(raw) > MaxIndexBytes {
		return s.completionCapacityFailure()
	}
	im := imageFor(raw)
	s.mu.Lock()
	blocked = s.blocked
	s.mu.Unlock()
	if blocked {
		return failure("files_storage_uncertain")
	}
	result, e := s.storage.Commit(previous, raw)
	if e != nil || !result.Durable || !result.MayHavePublished {
		s.fence()
		return failure("files_storage_uncertain")
	}
	s.mu.Lock()
	// A concurrent filesystem fence cannot recall entered I/O. Even if this
	// commit finished durably, retain the old snapshot and original uncertainty
	// until exclusive reopen verifies the resulting image.
	if s.blocked {
		s.mu.Unlock()
		return failure("files_storage_uncertain")
	}
	s.d = &d
	s.identity = im.Identity
	s.extension = x.copy()
	s.mu.Unlock()
	return nil
}
func limits() Limits {
	return Limits{MaxFileBytes, MaxFilesPerOwner, MaxPayloadBytes, MaxReceiptsPerOwner}
}
func (s *Store) List(a Access) (Snapshot, error) {
	p, e := s.principal(a)
	if e != nil {
		return Snapshot{}, e
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return Snapshot{}, failure("files_storage_unavailable")
	}
	d := s.d
	blocked := s.readBlockedLocked()
	pending := make([]diskReceipt, 0, len(s.pending))
	for _, r := range s.pending {
		pending = append(pending, r)
	}
	s.mu.Unlock()
	out := Snapshot{Schema: 2, StoreID: d.StoreID, Version: d.CatalogVersion, Blocked: blocked, Observation: "current", Items: []Item{}, Stages: []Stage{}, Receipts: []Receipt{}, Limits: limits()}
	if blocked {
		out.Observation = "last_verified"
	}
	seen := map[string]bool{}
	for _, r := range d.Records {
		if sameOwner(r.Owner, r.Epoch, p) {
			out.Items = append(out.Items, r.Item)
		}
	}
	for _, st := range d.Stages {
		if sameOwner(st.Owner, st.Epoch, p) && st.SessionHash == p.session {
			out.Stages = append(out.Stages, copyStage(st.Stage))
		}
	}
	for _, r := range d.Receipts {
		if sameOwner(r.Owner, r.Epoch, p) {
			out.Receipts = append(out.Receipts, copyReceipt(r.Receipt))
			seen[r.Receipt.PlanID] = true
		}
	}
	for _, in := range d.Intents {
		pending = append(pending, in.Evidence)
	}
	for _, r := range pending {
		if sameOwner(r.Owner, r.Epoch, p) && !seen[r.Receipt.PlanID] {
			out.Receipts = append(out.Receipts, copyReceipt(r.Receipt))
			seen[r.Receipt.PlanID] = true
		}
	}
	if a.Check() != nil {
		return Snapshot{}, failure("files_forbidden")
	}
	return out, nil
}
func copyStage(st Stage) Stage {
	if st.SHA256 != nil {
		h := *st.SHA256
		st.SHA256 = &h
	}
	return st
}
func copyReceipt(r Receipt) Receipt {
	if r.Before != nil {
		v := *r.Before
		r.Before = &v
	}
	if r.StageID != nil {
		v := *r.StageID
		r.StageID = &v
	}
	if r.ResultVersion != nil {
		v := *r.ResultVersion
		r.ResultVersion = &v
	}
	return r
}
func copyPlan(p Plan) Plan {
	if p.Before != nil {
		v := *p.Before
		p.Before = &v
	}
	if p.StageID != nil {
		v := *p.StageID
		p.StageID = &v
	}
	return p
}

// Each unused preview reserves its possible intent and terminal writes. Every
// stage reserves the longest remaining upload/cleanup path, not just the next
// transition: reserved 4, uploading 3, ready 2, discarding 1. An accepted intent
// separately retains its final-image write. Generation never wraps or borrows
// these completion reservations for an unrelated metadata writer.
func generationsFit(d diskImage, previews int, immediate uint64) bool {
	if d.Generation > MaxSafeInteger || immediate > MaxSafeInteger-d.Generation {
		return false
	}
	remaining := MaxSafeInteger - d.Generation - immediate
	needed := uint64(previews)*2 + uint64(len(d.Intents))
	for _, stage := range d.Stages {
		switch stage.Stage.Status {
		case "reserved":
			needed += 4
		case "uploading":
			needed += 3
		case "ready":
			needed += 2
		case "discarding":
			needed++
		default:
			return false
		}
	}
	return needed <= remaining
}

// generationCapacityLocked is memory-only and safe inside live admission.
func (s *Store) generationCapacityLocked(d diskImage) bool {
	previews := 0
	for _, p := range s.previews {
		if !p.used {
			previews++
		}
	}
	return generationsFit(d, previews, 0)
}

func (s *Store) completionCapacityFailure() error {
	s.mu.Lock()
	accepted := s.mutation || len(s.d.Intents) != 0
	s.mu.Unlock()
	if accepted {
		// Defensive fallback: an admitted operation must never leave an
		// unresolved intent in a healthy writable store if a reserve invariant
		// is broken. Normal capacity refusals happen before live admission.
		s.fence()
		return failure("files_storage_uncertain")
	}
	return failure("files_capacity")
}

func (s *Store) hasCapacity(d diskImage, extra *preview, immediate uint64) bool {
	s.mu.Lock()
	x := s.extension
	ps := make([]preview, 0, len(s.previews)+1)
	for _, p := range s.previews {
		if !p.used {
			ps = append(ps, *p)
		}
	}
	s.mu.Unlock()
	if extra != nil {
		ps = append(ps, *extra)
	}
	owners := map[string]int{}
	for _, r := range d.Receipts {
		owners[scope(r.Owner, r.Epoch)]++
	}
	for _, in := range d.Intents {
		owners[scope(in.Evidence.Owner, in.Evidence.Epoch)]++
	}
	// Reserve actual serialized terminal evidence for every live preview. Two
	// records per preview conservatively cover intent/final-image growth, escaping
	// and generation-width changes, even when unrelated stage writes intervene.
	if len(d.Receipts)+len(d.Intents)+len(ps) > MaxReceiptsTotal {
		return false
	}
	reserve := cloneDisk(d)
	for _, p := range ps {
		sc := scope(p.who.owner, p.who.epoch)
		owners[sc]++
		if owners[sc] > MaxReceiptsPerOwner {
			return false
		}
		r := receiptFor(p, digestText(p.plan.ID), "not_applied")
		reserve.Receipts = append(reserve.Receipts, r, r)
	}
	raw, e := s.format.measure(reserve, x)
	return e == nil && len(raw) > 0 && len(raw)+256 <= MaxIndexBytes && generationsFit(d, len(ps), immediate)
}
func (s *Store) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		cancelled := s.takeAuthorityWatchersLocked()
		s.cancel()
		downloads := make([]*Download, 0, len(s.downloads))
		for d := range s.downloads {
			downloads = append(downloads, d)
		}
		s.mu.Unlock()
		for _, cancel := range cancelled {
			cancel()
		}
		for _, d := range downloads {
			_ = d.Close()
		}
		s.wg.Wait()
		s.closeErr = s.storage.Close()
		close(s.closeDone)
	})
	<-s.closeDone
	return s.closeErr
}
func (s *Store) expiryLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(LivenessInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case now := <-ticker.C:
			s.mu.Lock()
			d, blocked := s.d, s.blocked
			s.mu.Unlock()
			if blocked {
				continue
			}
			for _, st := range d.Stages {
				if !now.Before(st.Stage.ExpiresAt) {
					_ = s.discard(st.Stage.ID, nil)
				}
			}
		}
	}
}
