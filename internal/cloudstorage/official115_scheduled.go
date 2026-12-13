package cloudstorage

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"time"
)

// Official115ScheduledRead owns no credentials beyond the exact ephemeral
// browser lease. Jobs only copy to the local library and cannot be restored.
type Official115ScheduledRead struct {
	c        *BrowserConnection
	l        *browserLease
	r        *official115Catalog
	deadline time.Time
}
type official115ReadGuardKey struct{}

func official115ReadAllowed(ctx context.Context) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	guard, _ := ctx.Value(official115ReadGuardKey{}).(func() bool)
	return guard == nil || guard()
}
func newOfficial115ReadRevision() string {
	var raw [32]byte
	rand.Read(raw[:])
	return hex.EncodeToString(raw[:])
}

func (c *BrowserConnection) BindOfficial115ScheduledRead(owner, folder, revision string) (*Official115ScheduledRead, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prune(c.clock())
	l := c.lease
	if c.provider != Official115Provider || c.folder != folder || !l.owned(owner) ||
		len(revision) != 64 || subtle.ConstantTimeCompare([]byte(l.official115ReadRevision), []byte(revision)) != 1 {
		return nil, ErrScope
	}
	r, ok := l.reader.(*official115Catalog)
	if !ok || r.folder != folder || r.content == nil {
		return nil, ErrScope
	}
	return &Official115ScheduledRead{c: c, l: l, r: r, deadline: l.expires}, nil
}
func (s *Official115ScheduledRead) Name() string             { return s.r.folder }
func (s *Official115ScheduledRead) Context() context.Context { return s.l.ctx }
func (s *Official115ScheduledRead) Deadline() time.Time      { return s.deadline }
func (s *Official115ScheduledRead) Active() bool {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	s.c.prune(s.c.clock())
	return s.c.lease == s.l && s.l.ctx.Err() == nil
}
func (s *Official115ScheduledRead) Guard(ctx context.Context, owner func() bool) context.Context {
	return context.WithValue(ctx, official115ReadGuardKey{}, func() bool { return s.Active() && owner != nil && owner() })
}
func (s *Official115ScheduledRead) List(ctx context.Context) ([]Entry, error) {
	if !s.Active() || !official115ReadAllowed(ctx) {
		return nil, ErrScope
	}
	call, done := browserOperation(ctx, s.l.ctx)
	defer done()
	got, err := s.r.List(call)
	if err != nil {
		return nil, err
	}
	if !official115ReadAllowed(call) || !s.Active() || got.Coverage != AuthorizedSubset {
		return nil, ErrScope
	}
	return got.Entries, nil
}
func (s *Official115ScheduledRead) Read(ctx context.Context, want Entry) (Download, error) {
	if !s.Active() || !official115ReadAllowed(ctx) || want.Kind != KindBinary || want.Version == "" || want.Bytes < 0 || want.Bytes > maxBinary {
		return Download{}, ErrScope
	}
	call, done := browserOperation(ctx, s.l.ctx)
	defer done()
	got, err := s.r.download(call, want.ID, &want)
	if err != nil {
		return Download{}, err
	}
	if !official115ReadAllowed(call) || !s.Active() || got.Entry != want {
		clear(got.Data)
		return Download{}, ErrIncomplete
	}
	return got, nil
}
