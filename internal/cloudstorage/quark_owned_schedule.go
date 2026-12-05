package cloudstorage

import (
	"context"
	"errors"
	"time"
)

var ErrQuarkScheduleRoster = errors.New("quark owned roster or file could not be verified")

type quarkScheduleGuardKey struct{}

func quarkScheduleAllowed(ctx context.Context) bool {
	guard, _ := ctx.Value(quarkScheduleGuardKey{}).(func() bool)
	return ctx.Err() == nil && (guard == nil || guard())
}

// QuarkOwnedSchedule is confined to the exact in-memory owned folder grant.
// It does not use or retarget the temporary handles used for manual browsing.
type QuarkOwnedSchedule struct {
	c      *QuarkOwnedBrowser
	q      *quarkCDNReference
	lease  *quarkCDNLease
	roster map[Entry]bool // owned by one scheduled worker, never by the browser
}

func (c *QuarkOwnedBrowser) BindQuarkOwnedSchedule(owner, folder string) (*QuarkOwnedSchedule, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reference == nil || owner == "" || c.owner != owner || folder != c.label {
		return nil, ErrScope
	}
	q := c.reference
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.lease == nil || q.lease.ctx.Err() != nil || q.lease.folder != c.folder {
		return nil, ErrScope
	}
	return &QuarkOwnedSchedule{c: c, q: q, lease: q.lease}, nil
}

func (s *QuarkOwnedSchedule) Context() context.Context { return s.lease.ctx }
func (s *QuarkOwnedSchedule) Name() string             { return s.c.label }
func (s *QuarkOwnedSchedule) Deadline() time.Time      { d, _ := s.lease.ctx.Deadline(); return d }
func (s *QuarkOwnedSchedule) Active() bool {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	return s.c.reference == s.q && s.lease.ctx.Err() == nil
}
func (s *QuarkOwnedSchedule) Guard(ctx context.Context, local func() bool) context.Context {
	return context.WithValue(ctx, quarkScheduleGuardKey{}, func() bool { return s.Active() && local() })
}
func (s *QuarkOwnedSchedule) lock(ctx context.Context) bool {
	if !quarkScheduleAllowed(ctx) || !s.Active() {
		return false
	}
	timer := time.NewTicker(20 * time.Millisecond)
	defer timer.Stop()
	for !s.c.op.TryLock() {
		select {
		case <-ctx.Done():
			return false
		case <-s.lease.ctx.Done():
			return false
		case <-timer.C:
		}
	}
	if !quarkScheduleAllowed(ctx) || !s.Active() {
		s.c.op.Unlock()
		return false
	}
	return true
}
func (s *QuarkOwnedSchedule) List(ctx context.Context) ([]Entry, error) {
	s.roster = nil
	if !s.lock(ctx) {
		return nil, ErrScope
	}
	defer s.c.op.Unlock()
	result, e := s.q.browse(ctx)
	if !quarkScheduleAllowed(ctx) || !s.Active() {
		return nil, ErrScope
	}
	if e != nil || result.Coverage != AuthorizedSubset {
		return nil, ErrQuarkScheduleRoster
	}
	s.roster = make(map[Entry]bool, len(result.Entries))
	names := make(map[string]int, len(result.Entries))
	for _, row := range result.Entries {
		names[baiduCompareKey(row.Name)]++
	}
	filtered := make([]Entry, 0, len(result.Entries))
	for _, row := range result.Entries {
		if d, ok := s.c.digests[row.ID]; !ok || !quarkCDNFileEntry(row, d) || names[baiduCompareKey(row.Name)] != 1 {
			continue
		}
		s.roster[row] = true
		filtered = append(filtered, row)
	}
	return filtered, nil
}
func (s *QuarkOwnedSchedule) Read(ctx context.Context, want Entry) (Download, error) {
	if !s.roster[want] || !s.lock(ctx) {
		return Download{}, ErrScope
	}
	defer s.c.op.Unlock()
	result, e := s.q.download(ctx, want, s.c.digests[want.ID])
	if !quarkScheduleAllowed(ctx) || !s.Active() {
		clear(result.Data)
		return Download{}, ErrScope
	}
	if e != nil {
		return Download{}, ErrQuarkScheduleRoster
	}
	return result, nil
}
