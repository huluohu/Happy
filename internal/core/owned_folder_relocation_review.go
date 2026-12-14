package core

import "time"

// DSMRelocationTarget is an independent native preflight's approved destination.
// Installation and Directory are SHA-256 pins of the target installation's
// identity and absolute staging path. No path or authority comes from a backup.
type DSMRelocationTarget struct {
	Installation, Directory [32]byte
	Device, Inode, MountID  uint64
}

// DSMRelocationReview is safe to compare, not transferable authorization.
// ID is accepted only as the synchronous reply to this exact prompt.
type DSMRelocationReview struct {
	ID                           string
	Expires                      time.Time
	Store                        string
	Receipt, Registration, Index [32]byte
	Target                       DSMRelocationTarget
	Files                        int
	Bytes                        int64
}

type relocationSnapshot struct {
	rootInode, stageMount  uint64
	review                 DSMRelocationReview
	authority              string
	identity, mount, inode uint64
	major, minor           uint32
}

// No map of pending approvals, resumable token or credentials: a single
// invocation owns the challenge. The observer must reopen the verified pair,
// staged target and original owner's live, read-only store on both passes.
func reviewRelocation(now func() time.Time, observe func() (relocationSnapshot, bool), prompt func(DSMRelocationReview) string, nonce string) bool {
	if nonce == "" || prompt == nil || observe == nil {
		return false
	}
	start := now()
	deadline := start.Add(90 * time.Second)
	current := func() bool { t := now(); return !t.Before(start) && t.Before(deadline) }
	before, ok := observe()
	if !ok || !current() {
		return false
	}
	review := before.review
	review.ID, review.Expires = nonce, deadline
	if prompt(review) != nonce || !current() {
		return false
	}
	after, ok := observe()
	return ok && before == after && current()
}
