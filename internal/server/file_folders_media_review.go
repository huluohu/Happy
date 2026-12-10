package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"sync"
	"time"

	fb "happy.local/happy/internal/filebrowser"
)

const mountedMediaReviewLifetime = 75 * time.Second

type mountedMediaReviewOwner struct {
	actor, epoch, session        string
	authVersion, identityVersion uint64
}

type mountedMediaReviewScope struct {
	store, origin            string
	mountID, inode           uint64
	deviceMajor, deviceMinor uint32
}

type mountedMediaProposal = fb.MountedMediaProposal

type mountedMediaReview struct {
	ID       string               `json:"id"`
	Expires  time.Time            `json:"expires"`
	Proposal mountedMediaProposal `json:"proposal"`
}

type mountedMediaReviewEntry struct {
	owner  mountedMediaReviewOwner
	scope  mountedMediaReviewScope
	review mountedMediaReview
	issued time.Time
}

type mountedMediaReviewStage struct {
	mu     sync.Mutex
	active *mountedMediaReviewEntry
}

// issue receives only owner/placement evidence established by the trusted
// mounted-folder callback. It does not authorize a write or acquire payload.
func (s *mountedMediaReviewStage) issue(owner mountedMediaReviewOwner, scope mountedMediaReviewScope, proposal mountedMediaProposal, now time.Time) (mountedMediaReview, error) {
	var empty mountedMediaReview
	if owner.actor == "" || owner.epoch == "" || owner.session == "" || (owner.authVersion == 0 || owner.identityVersion == 0) {
		return empty, &fb.Error{Code: "files_forbidden"}
	}
	if scope.store == "" || scope.mountID == 0 || scope.inode == 0 || scope.origin == "" || now.IsZero() {
		return empty, &fb.Error{Code: "files_storage_unavailable"}
	}
	if err := fb.ValidateMountedMediaProposal(proposal.Upload, proposal.Bytes, proposal.SHA256); err != nil {
		return empty, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.active; e != nil {
		if now.Before(e.issued) || !now.Before(e.review.Expires) {
			s.active = nil
		} else {
			return empty, &fb.Error{Code: "files_busy"}
		}
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return empty, &fb.Error{Code: "files_storage_unavailable"}
	}
	review := mountedMediaReview{ID: hex.EncodeToString(random[:]), Expires: now.Add(mountedMediaReviewLifetime), Proposal: proposal}
	s.active = &mountedMediaReviewEntry{owner: owner, scope: scope, review: review, issued: now}
	return review, nil
}

// consume claims the exact token once before handing the immutable plan to the
// writer. The caller must compare scope in the same
// live native callback as the write. Body digest verification remains native.
func (s *mountedMediaReviewStage) consume(owner mountedMediaReviewOwner, scope mountedMediaReviewScope, id string, size int64, now time.Time) (mountedMediaProposal, error) {
	return s.take(owner, scope, id, size, true, now)
}

func (s *mountedMediaReviewStage) cancel(owner mountedMediaReviewOwner, scope mountedMediaReviewScope, id string, now time.Time) error {
	_, err := s.take(owner, scope, id, 0, false, now)
	return err
}

func (s *mountedMediaReviewStage) take(owner mountedMediaReviewOwner, scope mountedMediaReviewScope, id string, size int64, write bool, now time.Time) (mountedMediaProposal, error) {
	var empty mountedMediaProposal
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.active
	if e == nil {
		return empty, &fb.Error{Code: "files_expired"}
	}
	if now.Before(e.issued) || !now.Before(e.review.Expires) {
		s.active = nil
		return empty, &fb.Error{Code: "files_expired"}
	}
	if e.owner != owner {
		return empty, &fb.Error{Code: "files_forbidden"}
	}
	if subtle.ConstantTimeCompare([]byte(id), []byte(e.review.ID)) != 1 {
		return empty, &fb.Error{Code: "files_expired"}
	}
	s.active = nil
	if e.scope != scope {
		return empty, &fb.Error{Code: "files_conflict"}
	}
	if write && e.review.Proposal.Bytes != size {
		return empty, &fb.Error{Code: "files_size"}
	}
	return e.review.Proposal, nil
}
