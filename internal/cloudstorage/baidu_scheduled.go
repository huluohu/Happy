package cloudstorage

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"
)

var ErrBaiduGrant = errors.New("baidu directory authorization rejected")

type baiduScheduledGuardKey struct{}

func baiduScheduledAllowed(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	guard, _ := ctx.Value(baiduScheduledGuardKey{}).(func() bool)
	return guard == nil || guard()
}

// Only the explicit directory-grant mode can arm an unattended import.
// The mode used for broad, remote browser consent is deliberately ineligible.
type BaiduScheduledSource struct {
	c                *BrowserConnection
	lease            *browserLease
	folder           string
	expires          time.Time
	writeAccount     string // pinned only for a relayed, explicitly started write schedule
	grantFingerprint [32]byte
}

func (c *BrowserConnection) BindBaiduScheduledSource(session, folder string) (*BaiduScheduledSource, error) {
	return c.bindBaiduScheduledSource(session, folder, false)
}

func (c *BrowserConnection) bindBaiduScheduledSource(session, folder string, write bool) (*BaiduScheduledSource, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if write && !c.baiduBatchWritable() {
		return nil, ErrScope
	}
	c.prune(c.clock())
	l := c.lease
	if c.provider != "baidu" || c.openDirectory == nil || folder == "" || folder != c.folder || !l.owned(session) || l.reader == nil {
		return nil, ErrScope
	}
	var fingerprint [32]byte
	if len(l.baiduDirectoryGrant) == 43 {
		fingerprint = sha256.Sum256([]byte(l.baiduDirectoryGrant))
	}
	return &BaiduScheduledSource{c: c, lease: l, folder: folder, expires: l.expires, grantFingerprint: fingerprint}, nil
}

func (s *BaiduScheduledSource) Context() context.Context { return s.lease.ctx }
func (s *BaiduScheduledSource) Deadline() time.Time      { return s.expires }
func (s *BaiduScheduledSource) Name() string             { return s.folder }

// DirectoryGrantFingerprint ties a local status result to this exact lease
// without retaining credentials or a live provider source after the job.
func (s *BaiduScheduledSource) DirectoryGrantFingerprint() [32]byte {
	return s.grantFingerprint
}

func (s *BaiduScheduledSource) Active() bool {
	if s.writeAccount != "" && !s.c.baiduBatchWritable() {
		return false
	}
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	s.c.prune(s.c.clock())
	return s.c.lease == s.lease && s.lease.ctx.Err() == nil
}
func (s *BaiduScheduledSource) Guard(ctx context.Context, local func() bool) context.Context {
	return context.WithValue(ctx, baiduScheduledGuardKey{}, func() bool { return s.Active() && local() })
}
func (s *BaiduScheduledSource) Revoke() {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	if s.c.lease == s.lease {
		s.c.clear()
	}
}
func (s *BaiduScheduledSource) reader(ctx context.Context) (BinaryReader, error) {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	s.c.prune(s.c.clock())
	if ctx.Err() != nil || s.c.lease != s.lease || s.lease.reader == nil {
		return nil, ErrScope
	}
	return s.lease.reader, nil
}
func (s *BaiduScheduledSource) List(ctx context.Context) ([]Entry, error) {
	reader, e := s.reader(ctx)
	if e != nil {
		return nil, e
	}
	call, stop := browserOperation(ctx, s.lease.ctx)
	defer stop()
	cat, e := reader.List(call)
	if e != nil {
		return nil, e
	}
	if cat.Coverage != AuthorizedSubset || !s.Active() {
		return nil, ErrIncomplete
	}
	return cat.Entries, nil
}
func (s *BaiduScheduledSource) Read(ctx context.Context, want Entry) (Download, error) {
	if want.Kind != KindBinary || !validBaiduCatalogVersion(want.Version) || want.Bytes < 0 || want.Bytes > maxBinary {
		return Download{}, ErrInvalid
	}
	reader, e := s.reader(ctx)
	if e != nil {
		return Download{}, e
	}
	call, stop := browserOperation(ctx, s.lease.ctx)
	defer stop()
	out, e := downloadCatalogSelection(call, reader, want)
	if e != nil {
		return Download{}, e
	}
	if call.Err() != nil || !s.Active() || out.Entry != want {
		clear(out.Data)
		return Download{}, ErrIncomplete
	}
	return out, nil
}
