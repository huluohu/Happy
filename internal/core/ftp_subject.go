package core

import (
	"context"
	"time"
)

// FTPAccountTarget identifies one saved subject, not a username across services.
// A new activation always advances the FTP record revision. The run ID further
// separates process-local reviews from restored copies of the same record.
type FTPAccountTarget struct {
	Name         string `json:"name"`
	Revision     uint64 `json:"revision"`
	ResourceID   string `json:"resourceId"`
	RecordDigest string `json:"recordDigest"`
	Username     string `json:"username"`
	SubjectID    string `json:"subjectId"`
}

type FTPAccountCommand struct {
	FTPAccountTarget
	RunID    string `json:"runId"`
	ReviewID string `json:"reviewId"`
	Confirm  bool   `json:"confirm"`
}

type FTPAccountResult struct {
	FTPAccountTarget
	RunID    string `json:"runId"`
	State    string `json:"state"`
	ReviewID string `json:"reviewId,omitempty"`
	Expires  int64  `json:"expires,omitempty"`
}

type ftpSubjectReview struct {
	identity      Plan
	configVersion uint64
	id            string
	expires       time.Time
}

// One bounded slot per already provisioned subject. Only this run owns it.
// Authentication, the final VFS commit and suspension linearize under g.mu.
type ftpSubjectLease struct {
	ctx         context.Context
	cancel      context.CancelFunc
	open        int
	pending     *ftpSubjectReview
	suspendedBy string
}

func (r *ftpRun) initSubjects(runID string) {
	r.runID = runID
	r.subjects = make(map[string]*ftpSubjectLease, len(r.record.Subjects))
	for _, entry := range r.record.Subjects {
		ctx, cancel := context.WithCancel(r.ctx)
		r.subjects[entry.SubjectID] = &ftpSubjectLease{ctx: ctx, cancel: cancel}
	}
}

func (g *Gateway) FTPAccountControl(p Principal, action string, cmd FTPAccountCommand) (FTPAccountResult, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	var empty FTPAccountResult
	if err := g.ftpOwnerLocked(p, action != "account-state"); err != nil {
		return empty, err
	}
	if p.authority == nil || p.authority.source != authoritySourceLocalPassword || !g.activeIssuedAuthorityLocked(p.authority) {
		return empty, fail("forbidden")
	}
	r := g.ftp.active[cmd.Name]
	if r == nil || !r.ready || g.ftp.runtime[cmd.Name] != "listening" || !g.ftpGrantLiveLocked(r) || r.record.OwnerID != p.Actor || r.record.IdentityEpoch != p.IdentityEpoch ||
		cmd.Revision != r.record.Revision || cmd.RecordDigest != r.record.Digest || cmd.ResourceID != r.record.ResourceID {
		return empty, fail("ftp_conflict")
	}
	lease := r.subjects[cmd.SubjectID]
	bound := false
	for _, u := range r.record.Subjects {
		if u.SubjectID == cmd.SubjectID && u.Username == cmd.Username {
			bound = true
			break
		}
	}
	if !bound || lease == nil || r.runID == "" || (cmd.RunID != "" && cmd.RunID != r.runID) {
		return empty, fail("approval_binding")
	}
	now := g.now().UTC()
	out := FTPAccountResult{FTPAccountTarget: cmd.FTPAccountTarget, RunID: r.runID, State: "available"}
	review := lease.pending
	if review != nil && !now.Before(review.expires) {
		review = nil
	}
	if lease.suspendedBy != "" {
		out.ReviewID = lease.suspendedBy
		out.State = "suspended"
		// Context cancellation is synchronous; ClientDisconnected releases
		// each admitted access only after closing its sockets and listeners.
		if lease.open != 0 {
			out.State = "draining"
		}
	} else if review != nil {
		out.State = "pending"
	}
	switch action {
	case "account-state":
		if cmd.Confirm || cmd.ReviewID != "" {
			return empty, fail("ftp_invalid")
		}
		return out, nil
	case "account-preview":
		if cmd.Confirm || cmd.ReviewID != "" || cmd.RunID != r.runID || out.State != "available" {
			return empty, fail("ftp_conflict")
		}
		review = &ftpSubjectReview{
			identity:      Plan{Actor: p.Actor, Session: p.Session, authority: p.authority, IdentityEpoch: p.IdentityEpoch, AuthVersion: p.AuthVersion, IdentityVersion: g.state.Identity.Version()},
			configVersion: g.state.Version, id: NewID(), expires: now.Add(2 * time.Minute),
		}
		lease.pending = review
		out.State = "review"
		out.ReviewID = review.id
		out.Expires = review.expires.UnixMilli()
		return out, nil
	case "account-cancel", "account-suspend":
		if cmd.RunID != r.runID || cmd.Confirm != (action == "account-suspend") || review == nil || review.id != cmd.ReviewID || lease.suspendedBy != "" || !g.planIdentityMatchesLocked(p, review.identity) || review.configVersion != g.state.Version {
			return empty, fail("approval_binding")
		}
		lease.pending = nil
		if action == "account-cancel" {
			out.State = "available"
			return out, nil
		}
		lease.suspendedBy = review.id
		lease.cancel()
		out.ReviewID = review.id
		out.State = "suspended"
		if lease.open != 0 {
			out.State = "draining"
		}
		return out, nil
	default:
		return empty, fail("ftp_invalid")
	}
}
