package cloudstorage

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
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

// Reject only the lease that actually supplied the failed credentials.
func (c *BrowserConnection) official115ReadError(ctx context.Context, lease *browserLease, err error) error {
	if !errors.Is(err, ErrOfficial115Grant) {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lease != lease || ctx.Err() != nil || lease.ctx.Err() != nil {
		return ErrScope
	}
	c.clear()
	return err
}

func (s *Official115ScheduledRead) List(ctx context.Context) ([]Entry, error) {
	if !s.Active() || !official115ReadAllowed(ctx) {
		return nil, ErrScope
	}
	call, done := browserOperation(ctx, s.l.ctx)
	defer done()
	got, err := s.r.List(call)
	if err != nil {
		return nil, s.c.official115ReadError(call, s.l, err)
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
		return Download{}, s.c.official115ReadError(call, s.l, err)
	}
	if !official115ReadAllowed(call) || !s.Active() || got.Entry != want {
		clear(got.Data)
		return Download{}, ErrIncomplete
	}
	return got, nil
}

// ReadImport uses the same exact ephemeral reader as a scheduled read. Only
// the final, local publication competes with disconnect; never hold the lease
// lock across a provider request, staging write or owner lookup.
func (s *Official115ScheduledRead) ReadImport(ctx context.Context, selected Entry, use func(Download, func(func() error) error) error) error {
	if s == nil || s.c == nil || use == nil {
		return ErrInvalid
	}
	call, cancel := context.WithTimeout(ctx, s.deadline.Sub(s.c.clock()))
	defer cancel()
	file, err := s.Read(call, selected)
	defer clear(file.Data)
	if err != nil {
		return err
	}
	if !official115ReadAllowed(call) || !s.Active() {
		return ErrScope
	}
	available := true
	defer func() { s.c.mu.Lock(); available = false; s.c.mu.Unlock() }()
	return use(file, func(commit func() error) error {
		if commit == nil || !official115ReadAllowed(call) {
			return ErrScope
		}
		s.c.mu.Lock()
		defer s.c.mu.Unlock()
		if !available || call.Err() != nil || s.c.lease != s.l || s.l.ctx.Err() != nil || !s.c.clock().Before(s.deadline) {
			return ErrScope
		}
		available = false
		return commit()
	})
}
