package cloudstorage

import (
	"cmp"
	"context"
	"slices"
	"time"
)

// OfficialAlipanScheduledRead uses the same exact ephemeral official grant as
// a reviewed one-file save. It grants no remote mutations or renewed credentials.
type OfficialAlipanScheduledRead struct{ original *ReviewedAlipanImport }

func (c *BrowserConnection) BindOfficialAlipanScheduledRead(owner, folder, revision string) (*OfficialAlipanScheduledRead, error) {
	pinned, err := c.BindAlipanImport(owner, AlipanImportReview{Folder: folder, Revision: revision})
	if err != nil {
		return nil, err
	}
	return &OfficialAlipanScheduledRead{original: pinned}, nil
}
func (r *OfficialAlipanScheduledRead) Name() string             { return r.original.review.Folder }
func (r *OfficialAlipanScheduledRead) Active() bool             { return r.original.Active() }
func (r *OfficialAlipanScheduledRead) Context() context.Context { return r.original.lease.ctx }
func (r *OfficialAlipanScheduledRead) Deadline() time.Time      { return r.original.lease.expires }

func (r *OfficialAlipanScheduledRead) Guard(ctx context.Context, currentOwner func() bool) context.Context {
	return context.WithValue(ctx, officialAlipanReadGuardKey{}, func() bool { return currentOwner != nil && currentOwner() })
}
func (r *OfficialAlipanScheduledRead) List(ctx context.Context) ([]Entry, error) {
	catalog, err := r.original.List(ctx)
	if err != nil {
		return nil, err
	}
	if catalog.Coverage != AuthorizedSubset {
		return nil, ErrIncomplete
	}
	slices.SortFunc(catalog.Entries, func(a, b Entry) int { return cmp.Compare(a.ID, b.ID) })
	return catalog.Entries, nil
}
func (r *OfficialAlipanScheduledRead) Read(ctx context.Context, entry Entry) (Download, error) {
	return r.original.Download(ctx, entry)
}

// Only terminal local publication and disconnect contend under the lease lock.
// The caller reads, stages and verifies outside it, under its original job.
func (r *OfficialAlipanScheduledRead) Publish(ctx context.Context, commit func() error) error {
	if commit == nil || !officialAlipanReadAllowed(ctx) {
		return ErrAlipanReviewChanged
	}
	c := r.original.c
	c.mu.Lock()
	defer c.mu.Unlock()
	if ctx.Err() != nil || !r.original.currentLocked() {
		return ErrAlipanReviewChanged
	}
	return commit()
}
