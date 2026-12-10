package filebrowser

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"time"
)

func (s *Store) Reserve(a Access, name string, size int64) (Stage, error) {
	p, e := s.principal(a)
	if e != nil {
		return Stage{}, e
	}
	if ValidateName(name) != nil {
		return Stage{}, failure("files_invalid")
	}
	if !validSize(size) {
		return Stage{}, failure("files_size")
	}
	if e = s.begin(); e != nil {
		return Stage{}, e
	}
	defer s.end()
	if e = s.acquire(a.Context(), false); e != nil {
		return Stage{}, e
	}
	defer s.release()
	old, e := s.current()
	if e != nil {
		return Stage{}, e
	}
	if len(old.Stages) >= MaxStages {
		return Stage{}, failure("files_busy")
	}
	count := 0
	var payload int64
	nameKey := NameKey(name)
	for _, r := range old.Records {
		payload += r.Item.Bytes
		if sameOwner(r.Owner, r.Epoch, p) {
			count++
			if NameKey(r.Item.Name) == nameKey {
				return Stage{}, failure("files_name_conflict")
			}
		}
	}
	for _, st := range old.Stages {
		payload += st.Stage.Bytes
		if st.SessionHash == p.session {
			return Stage{}, failure("files_busy")
		}
		if sameOwner(st.Owner, st.Epoch, p) {
			count++
			if NameKey(st.Stage.Name) == nameKey {
				return Stage{}, failure("files_name_conflict")
			}
		}
	}
	if count >= MaxFilesPerOwner || len(old.Records)+len(old.Stages) >= MaxFilesTotal || size > MaxPayloadBytes-payload {
		return Stage{}, failure("files_capacity")
	}
	id, e := newID("s-")
	if e != nil {
		return Stage{}, e
	}
	blob, e := newID("b-")
	if e != nil {
		return Stage{}, e
	}
	st := Stage{ID: id, Name: name, Bytes: size, Status: "reserved", ExpiresAt: time.Now().UTC().Add(StageLifetime)}
	d := cloneDisk(*old)
	d.Stages = append(d.Stages, diskStage{p.owner, p.epoch, BlobID(blob), p.session, st})
	if !s.hasCapacity(d, nil, 1) {
		return Stage{}, failure("files_capacity")
	}
	e = a.AdmitMutation(func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.closed {
			return failure("files_storage_unavailable")
		}
		if s.blocked {
			return failure("files_storage_uncertain")
		}
		if s.d != old {
			return failure("files_conflict")
		}
		return nil
	})
	if e != nil {
		return Stage{}, authorityError(e)
	}
	if e = s.commit(d); e != nil {
		return Stage{}, e
	}
	return copyStage(st), nil
}
func findStage(d *diskImage, id string) (int, *diskStage) {
	for i := range d.Stages {
		if d.Stages[i].Stage.ID == id {
			return i, &d.Stages[i]
		}
	}
	return -1, nil
}
func (s *Store) ReadStage(a Access, id string) (Stage, error) {
	p, e := s.principal(a)
	if e != nil {
		return Stage{}, e
	}
	if !validID(id, "s-") {
		return Stage{}, failure("files_invalid")
	}
	d, e := s.current()
	if e != nil {
		return Stage{}, e
	}
	_, st := findStage(d, id)
	if st == nil || !sameOwner(st.Owner, st.Epoch, p) || st.SessionHash != p.session {
		return Stage{}, failure("files_not_found")
	}
	if !time.Now().Before(st.Stage.ExpiresAt) {
		return Stage{}, failure("files_expired")
	}
	return copyStage(st.Stage), nil
}
func (s *Store) Upload(ctx context.Context, a Access, id string, body io.Reader) (Stage, error) {
	p, e := s.principal(a)
	if e != nil {
		return Stage{}, e
	}
	if body == nil || !validID(id, "s-") {
		return Stage{}, failure("files_invalid")
	}
	if e = s.begin(); e != nil {
		return Stage{}, e
	}
	defer s.end()
	if e = s.acquire(ctx, false); e != nil {
		return Stage{}, e
	}
	old, e := s.current()
	if e != nil {
		s.release()
		return Stage{}, e
	}
	i, st := findStage(old, id)
	if st == nil || !sameOwner(st.Owner, st.Epoch, p) || st.SessionHash != p.session {
		s.release()
		return Stage{}, failure("files_not_found")
	}
	if st.Stage.Status != "reserved" {
		s.release()
		return Stage{}, failure("files_conflict")
	}
	if !time.Now().Before(st.Stage.ExpiresAt) {
		s.release()
		return Stage{}, failure("files_expired")
	}
	t, e := s.startTransfer(ctx, a, st.Stage.ExpiresAt, body)
	if e != nil {
		s.release()
		return Stage{}, e
	}
	s.mu.Lock()
	s.transfers[id] = t
	s.mu.Unlock()
	finish := func() {
		t.close()
		s.mu.Lock()
		delete(s.transfers, id)
		s.payloads--
		s.mu.Unlock()
		close(t.done)
	}
	d := cloneDisk(*old)
	d.Stages[i].Stage.Status = "uploading"
	e = a.AdmitMutation(func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.closed || s.blocked {
			return failure("files_storage_uncertain")
		}
		return nil
	})
	if e != nil {
		e = authorityError(e)
	} else {
		e = s.commit(d)
	}
	s.release()
	if e != nil {
		finish()
		return Stage{}, e
	}
	writer, e := s.storage.CreateBlob(st.Blob)
	if e != nil {
		s.fence()
		finish()
		return Stage{}, failure("files_storage_uncertain")
	}
	h := sha256.New()
	buf := make([]byte, CopyBufferBytes)
	var total int64
	for e == nil {
		if e = t.check(); e != nil {
			break
		}
		limit := int64(len(buf))
		if remaining := st.Stage.Bytes - total; remaining < limit {
			limit = remaining + 1
		}
		n, readErr := body.Read(buf[:limit])
		if n < 0 || n > int(limit) {
			e = failure("files_size")
			break
		}
		if int64(n) > st.Stage.Bytes-total {
			e = failure("files_size")
			break
		}
		if n > 0 {
			if e = t.check(); e != nil {
				break
			}
			written, writeErr := writer.Write(buf[:n])
			if writeErr != nil || written != n {
				s.fence()
				e = failure("files_storage_uncertain")
				break
			}
			total += int64(n)
			_, _ = h.Write(buf[:n])
			t.progress()
		}
		if readErr == io.EOF {
			if total != st.Stage.Bytes {
				e = failure("files_size")
			}
			break
		}
		if readErr != nil {
			e = failure("files_conflict")
			break
		}
		if n == 0 {
			e = failure("files_conflict")
			break
		}
	}
	if e == nil {
		e = t.check()
	}
	if e == nil {
		if err := writer.Verify(); err != nil {
			s.fence()
			e = failure("files_storage_uncertain")
		}
	}
	if e == nil {
		if err := writer.Sync(); err != nil {
			s.fence()
			e = failure("files_storage_uncertain")
		}
	}
	closeErr := writer.Close()
	if closeErr != nil {
		s.fence()
		e = failure("files_storage_uncertain")
	}
	if e == nil {
		e = t.check()
	}
	if e == nil {
		e = s.acquire(t.ctx, true)
		if e == nil {
			now, err := s.current()
			if err == nil {
				j, current := findStage(now, id)
				if current == nil || current.Stage.Status != "uploading" {
					err = failure("files_conflict")
				} else {
					next := cloneDisk(*now)
					hash := hex.EncodeToString(h.Sum(nil))
					next.Stages[j].Stage.Status = "ready"
					next.Stages[j].Stage.SHA256 = &hash
					if err = t.check(); err == nil {
						err = s.commit(next)
					}
					if err == nil {
						st = &next.Stages[j]
					}
				}
			}
			s.release()
			e = err
		}
	}
	finish()
	if e != nil {
		if ErrorCode(e) != "files_storage_uncertain" {
			if cleanupErr := s.discard(id, nil); cleanupErr != nil {
				// Failed cleanup persistence outranks the earlier transport/body
				// error: retained uncertainty must never look like a size refusal.
				if code := ErrorCode(cleanupErr); code == "files_storage_uncertain" || code == "files_storage_unavailable" {
					return Stage{}, cleanupErr
				}
			}
		}
		return Stage{}, e
	}
	return copyStage(st.Stage), nil
}
func (s *Store) CancelStage(a Access, id string) error {
	p, e := s.principal(a)
	if e != nil {
		return e
	}
	if !validID(id, "s-") {
		return failure("files_invalid")
	}
	return s.discardWithAccess(id, &p, a)
}

// discard keeps the durable reservation charged until mark, stopped-worker join,
// checked unlink/root-sync and final index/root-sync have all completed.
func (s *Store) discard(id string, p *principal) error { return s.discardWithAccess(id, p, nil) }
func (s *Store) discardWithAccess(id string, p *principal, a Access) error {
	if e := s.begin(); e != nil {
		return e
	}
	defer s.end()
	if e := s.acquire(s.ctx, false); e != nil {
		return e
	}
	old, e := s.current()
	if e != nil {
		s.release()
		return e
	}
	i, st := findStage(old, id)
	if st == nil {
		s.release()
		return failure("files_not_found")
	}
	if p != nil && (!sameOwner(st.Owner, st.Epoch, *p) || st.SessionHash != p.session) {
		s.release()
		return failure("files_not_found")
	}
	for _, in := range old.Intents {
		if in.Blob == st.Blob {
			s.release()
			return failure("files_conflict")
		}
	}
	if a != nil {
		e = a.AdmitMutation(func() error {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.closed {
				return failure("files_storage_unavailable")
			}
			if s.blocked {
				return failure("files_storage_uncertain")
			}
			return nil
		})
		if e != nil {
			s.release()
			return authorityError(e)
		}
	}
	s.mu.Lock()
	for _, plan := range s.previews {
		if plan.plan.StageID != nil && *plan.plan.StageID == id && plan.used {
			s.mu.Unlock()
			s.release()
			return failure("files_conflict")
		}
	}
	t := s.transfers[id]
	for _, plan := range s.previews {
		if plan.plan.StageID != nil && *plan.plan.StageID == id {
			plan.cancelled = true
		}
	}
	s.mu.Unlock()
	if st.Stage.Status != "discarding" {
		d := cloneDisk(*old)
		d.Stages[i].Stage.Status = "discarding"
		if e = s.commit(d); e != nil {
			s.release()
			return e
		}
	}
	if t != nil {
		t.cancel()
	}
	s.release()
	if t != nil {
		<-t.done
	}
	if e = s.acquire(s.ctx, true); e != nil {
		return e
	}
	defer s.release()
	old, e = s.current()
	if e != nil {
		return e
	}
	i, st = findStage(old, id)
	if st == nil {
		return nil
	}
	if st.Stage.Status != "discarding" {
		s.fence()
		return failure("files_storage_uncertain")
	}
	inv, e := s.storage.Scan()
	if e != nil {
		s.fence()
		return failure("files_storage_uncertain")
	}
	exists := false
	for _, entry := range inv.Entries {
		if entry.Name == string(st.Blob) {
			exists = true
		}
	}
	if exists {
		r, err := s.storage.OpenBlob(st.Blob)
		if err != nil {
			s.fence()
			return failure("files_storage_uncertain")
		}
		err = r.Verify()
		ce := r.Close()
		if err != nil || ce != nil {
			s.fence()
			return failure("files_storage_uncertain")
		}
		if e = s.storage.RemoveBlob(st.Blob); e != nil {
			s.fence()
			return failure("files_storage_uncertain")
		}
	}
	d := cloneDisk(*old)
	d.Stages = append(d.Stages[:i], d.Stages[i+1:]...)
	if retire := s.format.retireStage; retire != nil {
		s.mu.Lock()
		x := s.extension
		s.mu.Unlock()
		x, err := retire(id, x)
		if err != nil {
			s.fence()
			return failure("files_storage_uncertain")
		}
		return s.commitPrivateMedia(d, x)
	}
	return s.commit(d)
}
