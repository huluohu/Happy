package onedrive

import (
	"context"
	"errors"
	"time"

	"happy.local/happy/internal/cloudstorage"
)

var ErrProviderGrant = errors.New("onedrive provider rejected authorization")

type Throttled struct{ Delay time.Duration }

func (*Throttled) Error() string { return "onedrive temporarily limited requests" }
func (*Throttled) Unwrap() error { return ErrProvider }

type scheduleGuardKey struct{}

func eligibleScheduleFolder(i item) bool {
	return i.Folder != nil && i.Parent.ID != "" && i.ID != i.Parent.ID && i.ID != "root"
}

func scheduledRequestStrict(ctx context.Context) bool {
	return ctx.Value(scheduleGuardKey{}) != nil
}

func scheduledRequestAllowed(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	guard, _ := ctx.Value(scheduleGuardKey{}).(func() bool)
	return guard == nil || guard()
}

func (s *ScheduledSource) Guard(ctx context.Context, local func() bool) context.Context {
	return context.WithValue(ctx, scheduleGuardKey{}, func() bool { return s.Active() && local() })
}

// ScheduledSource binds work to the precise live grant. It never renews a
// credential, follows a replacement grant, or expands the configured folder.
type ScheduledSource struct {
	connection *Connection
	grant      *currentGrant
}

func (c *Connection) BindScheduledSource(owner, session, folder string) (*ScheduledSource, error) {
	g, e := c.current(owner)
	if e != nil || session == "" || session != g.session || !g.scheduleAllowed ||
		folder != g.client.folder {
		return nil, ErrDisconnected
	}
	return &ScheduledSource{c, g}, nil
}

func (s *ScheduledSource) Context() context.Context { return s.grant.ctx }
func (s *ScheduledSource) Name() string             { return s.grant.folderName }
func (s *ScheduledSource) Active() bool             { return s.connection.stillConnected(s.grant) }
func (s *ScheduledSource) List(ctx context.Context) ([]cloudstorage.Entry, error) {
	if ctx.Err() != nil || !s.Active() {
		return nil, ErrDisconnected
	}
	call, done := linkedContext(ctx, s.grant.ctx)
	defer done()
	rows, e := s.grant.client.List(call, s.grant.client.folder)
	if !s.Active() || ctx.Err() != nil {
		return nil, ErrDisconnected
	}
	if e != nil {
		return nil, e
	}
	out := make([]cloudstorage.Entry, 0, len(rows))
	for _, f := range rows {
		kind := cloudstorage.KindBinary
		if f.Folder {
			kind = cloudstorage.KindFolder
		} else if !ValidImportEntry(f) {
			kind = cloudstorage.KindShortcut
		}
		out = append(out, cloudstorage.Entry{ID: f.ID, Name: f.Name, Kind: kind, Version: f.Revision, Bytes: f.Size})
	}
	return out, nil
}

func (s *ScheduledSource) Read(ctx context.Context, f cloudstorage.Entry) (cloudstorage.Download, error) {
	if ctx.Err() != nil || !s.Active() {
		return cloudstorage.Download{}, ErrDisconnected
	}
	if f.Kind != cloudstorage.KindBinary || !ValidImportEntry(Entry{ID: f.ID, Name: f.Name, Size: f.Bytes, Revision: f.Version}) {
		return cloudstorage.Download{}, ErrChanged
	}
	want := f
	r := folderExportReader{s.grant.client, s.grant.client.folder, map[string]cloudstorage.Entry{f.ID: want}}
	call, done := linkedContext(ctx, s.grant.ctx)
	defer done()
	obj, e := r.Download(call, f.ID)
	if !s.Active() || ctx.Err() != nil || call.Err() != nil {
		clear(obj.Data)
		return cloudstorage.Download{}, ErrDisconnected
	}
	return obj, e
}
