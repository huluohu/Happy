package filebrowser

import (
	"context"
	"time"
)

func (s *Store) Preview(a Access, m Mutation) (Plan, error) {
	p, e := s.principal(a)
	if e != nil {
		return Plan{}, e
	}
	if !validRecord(m) {
		return Plan{}, failure("files_invalid")
	}
	if e = s.begin(); e != nil {
		return Plan{}, e
	}
	defer s.end()
	if e = s.acquire(a.Context(), false); e != nil {
		return Plan{}, e
	}
	defer s.release()
	old, e := s.current()
	if e != nil {
		return Plan{}, e
	}
	if m.Version != old.CatalogVersion {
		return Plan{}, failure("files_conflict")
	}
	if old.CatalogVersion == MaxSafeInteger {
		return Plan{}, failure("files_capacity")
	}
	s.mu.Lock()
	for id, pr := range s.previews {
		if !pr.used && !time.Now().Before(pr.plan.ExpiresAt) {
			delete(s.previews, id)
		}
	}
	count := len(s.previews)
	s.mu.Unlock()
	if count >= MaxPreviews {
		return Plan{}, failure("files_busy")
	}
	plan := Plan{Operation: m.Operation, StoreID: old.StoreID, IdentityVersion: p.version, Version: old.CatalogVersion, ExpiresAt: time.Now().UTC().Add(PreviewLifetime)}
	var blob BlobID
	if m.Operation == "publish" {
		_, st := findStage(old, m.StageID)
		if st == nil || !sameOwner(st.Owner, st.Epoch, p) || st.SessionHash != p.session {
			return Plan{}, failure("files_not_found")
		}
		if st.Stage.Status != "ready" {
			return Plan{}, failure("files_conflict")
		}
		if !time.Now().Before(st.Stage.ExpiresAt) {
			return Plan{}, failure("files_expired")
		}
		plan.StageID = &m.StageID
		plan.After = Item{Name: st.Stage.Name, Bytes: st.Stage.Bytes, SHA256: *st.Stage.SHA256, Revision: 1}
		plan.After.ID, e = newID("f-")
		if e != nil {
			return Plan{}, e
		}
		blob = st.Blob
		if st.Stage.ExpiresAt.Before(plan.ExpiresAt) {
			plan.ExpiresAt = st.Stage.ExpiresAt
		}
	} else {
		found := false
		for _, r := range old.Records {
			if r.Item.ID == m.FileID && sameOwner(r.Owner, r.Epoch, p) {
				found = true
				if r.Item.Revision != m.Revision {
					return Plan{}, failure("files_conflict")
				}
				switch m.Operation {
				case "trash":
					if r.Item.Trashed {
						return Plan{}, failure("files_conflict")
					}
				case "restore":
					if !r.Item.Trashed {
						return Plan{}, failure("files_conflict")
					}
				case "rename":
					if r.Item.Trashed || r.Item.Name == m.Name {
						return Plan{}, failure("files_conflict")
					}
					if !nameAvailable(old, p.owner, p.epoch, r.Item.ID, m.Name) {
						return Plan{}, failure("files_name_conflict")
					}
				}
				if r.Item.Revision == MaxSafeInteger {
					return Plan{}, failure("files_capacity")
				}
				before := r.Item
				plan.Before = &before
				plan.After = before
				plan.After.Revision++
				if m.Operation == "rename" {
					plan.After.Name = m.Name
				} else {
					plan.After.Trashed = m.Operation == "trash"
				}
				blob = r.Blob
			}
		}
		if !found {
			return Plan{}, failure("files_not_found")
		}
	}
	plan.ID, e = newID("p-")
	if e != nil {
		return Plan{}, e
	}
	plan.Digest, e = PlanDigest(plan)
	if e != nil {
		return Plan{}, failure("files_invalid")
	}
	rid, e := newID("r-")
	if e != nil {
		return Plan{}, e
	}
	pr := preview{plan: plan, who: p, blob: blob, receiptID: rid}
	if !s.hasCapacity(*old, &pr, 0) {
		return Plan{}, failure("files_capacity")
	}
	e = a.AdmitMutation(func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.closed || s.blocked {
			return failure("files_storage_uncertain")
		}
		if s.d != old || len(s.previews) >= MaxPreviews {
			return failure("files_busy")
		}
		s.previews[plan.ID] = &pr
		return nil
	})
	if e != nil {
		return Plan{}, authorityError(e)
	}
	return copyPlan(plan), nil
}
func authorityError(e error) error {
	if e == nil {
		return nil
	}
	if _, ok := e.(*Error); ok {
		return e
	}
	return failure("files_forbidden")
}
func (s *Store) Cancel(a Access, id string) error {
	p, e := s.principal(a)
	if e != nil {
		return e
	}
	if !validID(id, "p-") {
		return failure("files_invalid")
	}
	var stage *string
	e = a.AdmitMutation(func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.closed || s.blocked {
			return failure("files_storage_uncertain")
		}
		pr := s.previews[id]
		if pr == nil || pr.who != p {
			return failure("files_not_found")
		}
		if pr.used {
			return failure("files_conflict")
		}
		pr.cancelled = true
		stage = pr.plan.StageID
		return nil
	})
	if e != nil {
		return authorityError(e)
	}
	if stage != nil {
		return s.discard(*stage, &p)
	}
	return nil
}
func receiptFor(p preview, keyHash, status string) diskReceipt {
	r := Receipt{ID: p.receiptID, PlanID: p.plan.ID, Operation: p.plan.Operation, StoreID: p.plan.StoreID, IdentityVersion: p.plan.IdentityVersion, StageID: p.plan.StageID, PlanDigest: p.plan.Digest, FileID: p.plan.After.ID, BaseVersion: p.plan.Version, Before: p.plan.Before, After: p.plan.After, Status: status, RecordedAt: time.Now().UTC()}
	if status != "unknown" {
		v := p.plan.Version
		if status == "committed" {
			v++
		}
		r.ResultVersion = &v
	}
	return diskReceipt{p.who.owner, p.who.epoch, keyHash, r}
}
func (s *Store) retained(p principal, id string) (diskReceipt, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.d.Receipts {
		if r.Receipt.PlanID == id && sameOwner(r.Owner, r.Epoch, p) {
			return r, true
		}
	}
	for _, in := range s.d.Intents {
		r := in.Evidence
		if r.Receipt.PlanID == id && sameOwner(r.Owner, r.Epoch, p) {
			return r, true
		}
	}
	r, ok := s.pending[id]
	return r, ok && sameOwner(r.Owner, r.Epoch, p)
}
func (s *Store) Receipt(a Access, id string) (Receipt, error) {
	p, e := s.principal(a)
	if e != nil {
		return Receipt{}, e
	}
	if !validID(id, "p-") {
		return Receipt{}, failure("files_invalid")
	}
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return Receipt{}, failure("files_storage_unavailable")
	}
	r, ok := s.retained(p, id)
	if !ok {
		return Receipt{}, failure("files_not_found")
	}
	return copyReceipt(r.Receipt), nil
}
func (s *Store) Execute(a Access, id, key string) (Receipt, error) {
	return s.executeAtMedia(a, id, key, nil)
}

// exactPublicationMedia is an optional internal guard for a caller whose
// approval covers the exact physical preimage, not just catalog revision.
type exactPublicationMedia struct {
	identity            ImageIdentity
	generation, catalog uint64
	placement           func(Plan, BlobID, diskReceipt, diskReceipt) (privateIndexExtension, privateIndexExtension, error)
}

func (s *Store) executeAtMedia(a Access, id, key string, media *exactPublicationMedia) (Receipt, error) {
	p, e := s.principal(a)
	if e != nil {
		return Receipt{}, e
	}
	if !validID(id, "p-") || !validID(key, "k-") {
		return Receipt{}, failure("files_invalid")
	}
	if e = s.begin(); e != nil {
		return Receipt{}, e
	}
	defer s.end()
	kh := digestText(key)
	if r, ok := s.retained(p, id); ok && media == nil {
		if r.KeyHash != kh {
			return Receipt{}, failure("files_conflict")
		}
		return copyReceipt(r.Receipt), nil
	}
	// Contention is not publication uncertainty. Bound waiting by both the
	// caller grant and the eight-second control deadline, without consuming a
	// plan/key or creating a background terminalizer.
	control, cancel := context.WithTimeout(a.Context(), ControlTimeout)
	defer cancel()
	if e = s.acquire(control, true); e != nil {
		return Receipt{}, failure("files_busy")
	}
	defer s.release()
	if control.Err() != nil {
		return Receipt{}, failure("files_busy")
	}
	if a.Check() != nil {
		return Receipt{}, failure("files_forbidden")
	}
	old, e := s.current()
	if e != nil {
		return Receipt{}, e
	}
	// Recheck retained evidence after transaction admission: another execute may
	// have finished between the first lookup and this acquisition.
	if r, ok := s.retained(p, id); ok && media == nil {
		if r.KeyHash != kh {
			return Receipt{}, failure("files_conflict")
		}
		return copyReceipt(r.Receipt), nil
	}
	for _, r := range old.Receipts {
		if sameOwner(r.Owner, r.Epoch, p) && r.KeyHash == kh {
			return Receipt{}, failure("files_conflict")
		}
	}
	s.mu.Lock()
	pr := s.previews[id]
	if pr == nil || pr.who != p {
		s.mu.Unlock()
		return Receipt{}, failure("files_not_found")
	}
	original := *pr
	s.mu.Unlock()
	applied := !original.cancelled && time.Now().Before(original.plan.ExpiresAt) && original.plan.Version == old.CatalogVersion
	if applied && original.plan.Operation == "publish" {
		_, st := findStage(old, *original.plan.StageID)
		applied = st != nil && st.Stage.Status == "ready" && time.Now().Before(st.Stage.ExpiresAt) && st.Blob == original.blob && st.SessionHash == p.session
	}
	if applied && original.plan.Operation != "publish" {
		applied = false
		for _, r := range old.Records {
			if r.Item == *original.plan.Before && sameOwner(r.Owner, r.Epoch, p) && r.Blob == original.blob {
				applied = true
			}
		}
	}
	// Stage reservations can change without advancing the catalog. Recheck the
	// approved target under the writer token, using only the retained preview.
	if applied && original.plan.Operation == "rename" {
		applied = nameAvailable(old, p.owner, p.epoch, original.plan.After.ID, original.plan.After.Name)
	}
	unknown := receiptFor(original, kh, "unknown")
	var guarded *placedPublicationDraft
	if media != nil && media.placement != nil && applied && old.Generation <= MaxSafeInteger-2 {
		draft, err := s.reservePlacementPhases(*old, original, unknown, media.placement)
		if err != nil {
			return Receipt{}, err
		}
		guarded = &draft
	}

	e = a.AdmitMutation(func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if control.Err() != nil {
			return failure("files_busy")
		}
		if s.closed || s.blocked {
			return failure("files_storage_uncertain")
		}
		if s.mutation || pr.used {
			return failure("files_busy")
		}
		if s.d != old || (media != nil && (original.plan.Operation != "publish" || !media.identity.Present ||
			s.identity != media.identity || old.Generation != media.generation || old.CatalogVersion != media.catalog)) {
			return failure("files_conflict")
		}
		if !s.generationCapacityLocked(*old) {
			return failure("files_capacity")
		}
		if pr.cancelled || !time.Now().Before(pr.plan.ExpiresAt) {
			applied = false
		}
		if media != nil && media.placement != nil && (!applied || guarded == nil) {
			return failure("files_conflict")
		}
		pr.used = true
		s.mutation = true
		s.pending[id] = unknown
		return nil
	})
	if e != nil {
		return Receipt{}, authorityError(e)
	}
	defer func() { s.mu.Lock(); s.mutation = false; s.mu.Unlock() }()
	if !applied {
		terminal := unknown
		terminal.Receipt.Status = "not_applied"
		v := original.plan.Version
		terminal.Receipt.ResultVersion = &v
		d := cloneDisk(*old)
		if original.plan.Operation == "rename" {
			d.Schema = 2
		}
		d.Receipts = append(d.Receipts, terminal)
		if e = s.commit(d); e != nil {
			return Receipt{}, e
		}
		s.mu.Lock()
		delete(s.pending, id)
		delete(s.previews, id)
		s.mu.Unlock()
		return copyReceipt(terminal.Receipt), nil
	}
	// Admission consumes authority. Revocation after this point cannot turn an
	// accepted local operation into a second execute or a cleanup permission.
	r, e := s.storage.OpenBlob(original.blob)
	if e != nil {
		s.fence()
		return Receipt{}, failure("files_storage_uncertain")
	}
	e = verifyPayload(context.Background(), r, original.plan.After, nil, nil)
	ce := r.Close()
	if e != nil || ce != nil {
		s.fence()
		return Receipt{}, failure("files_storage_uncertain")
	}
	if guarded != nil {
		if e = s.commitPrivateMedia(guarded.intent, guarded.pending); e != nil {
			return Receipt{}, e
		}
		if e = s.commitPrivateMedia(guarded.final, guarded.terminal); e != nil {
			return Receipt{}, e
		}
		s.mu.Lock()
		delete(s.pending, id)
		delete(s.previews, id)
		s.mu.Unlock()
		return copyReceipt(guarded.receipt.Receipt), nil
	}
	intent := cloneDisk(*old)
	if original.plan.Operation == "rename" {
		intent.Schema = 2
	}
	intent.Intents = append(intent.Intents, diskIntent{unknown, original.blob, old.CatalogVersion + 1})
	if e = s.commit(intent); e != nil {
		return Receipt{}, e
	}
	final := cloneDisk(intent)
	final.Intents = []diskIntent{}
	final.CatalogVersion++
	terminal := unknown
	terminal.Receipt.Status = "committed"
	v := final.CatalogVersion
	terminal.Receipt.ResultVersion = &v
	final.Receipts = append(final.Receipts, terminal)
	if original.plan.Operation == "publish" {
		i, _ := findStage(&final, *original.plan.StageID)
		final.Stages = append(final.Stages[:i], final.Stages[i+1:]...)
		final.Records = append(final.Records, diskRecord{p.owner, p.epoch, original.blob, original.plan.After})
	} else {
		for i := range final.Records {
			if final.Records[i].Item.ID == original.plan.After.ID {
				final.Records[i].Item = original.plan.After
			}
		}
	}
	if e = s.commit(final); e != nil {
		return Receipt{}, e
	}
	s.mu.Lock()
	delete(s.pending, id)
	delete(s.previews, id)
	s.mu.Unlock()
	return copyReceipt(terminal.Receipt), nil
}
