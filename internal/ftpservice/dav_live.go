package ftpservice

import (
	"bytes"
	"context"
	"io"
	"os"
	"strings"

	"golang.org/x/net/webdav"
	"happy.local/happy/internal/davsource"
	"happy.local/happy/internal/webdavservice"
)

type davLiveList func(context.Context, []string) ([]davsource.SizedEntry, error)
type davLiveFetch func(context.Context, []string, davsource.SizedEntry, io.Writer) error

// DAVLiveResources delegates each protected read to a startup-admitted
// provider scope. The caller must recheck provider authority in its callbacks.
type DAVLiveResources struct {
	service, subject string
	list             davLiveList
	fetch            davLiveFetch
}

func NewDAVLiveResources(service, subject string, l davLiveList, f davLiveFetch) (*DAVLiveResources, error) {
	if service == "" || subject == "" || l == nil || f == nil {
		return nil, ErrPolicy
	}
	return &DAVLiveResources{service, subject, l, f}, nil
}
func (r *DAVLiveResources) ServiceID() string { return r.service }
func (*DAVLiveResources) Limits() webdavservice.Limits {
	return webdavservice.Limits{MaxFileBytes: 8 << 20, MaxTotalBytes: 32 << 20, MaxEntries: 512}
}
func (r *DAVLiveResources) Begin(ctx context.Context, subject string, write bool) (webdavservice.Transaction, error) {
	if write || subject != r.subject {
		return nil, os.ErrPermission
	}
	if ctx == nil || ctx.Err() != nil {
		return nil, os.ErrClosed
	}
	return davLiveTx{&davLiveFS{r, map[string][]davsource.SizedEntry{}}}, nil
}

type davLiveTx struct{ fs *davLiveFS }

func (t davLiveTx) FileSystem() webdav.FileSystem { return t.fs }
func (davLiveTx) Prepare() error                  { return os.ErrPermission }
func (davLiveTx) Commit() error                   { return os.ErrPermission }
func (davLiveTx) Rollback() error                 { return nil }

type davLiveFS struct {
	resource *DAVLiveResources
	// Only the current short FTPS filesystem transaction sees these entries.
	rows map[string][]davsource.SizedEntry
}

func (*davLiveFS) Mkdir(context.Context, string, os.FileMode) error { return os.ErrPermission }
func (*davLiveFS) RemoveAll(context.Context, string) error          { return os.ErrPermission }
func (*davLiveFS) Rename(context.Context, string, string) error     { return os.ErrPermission }
func davLivePath(n string) ([]string, error) {
	if !validPath(n) {
		return nil, os.ErrNotExist
	}
	if n == "/" {
		return []string{}, nil
	}
	segments := strings.Split(n[1:], "/")
	if len(segments) > 8 {
		return nil, os.ErrNotExist
	}
	for _, v := range segments {
		if !davsource.SafeNativeSegment(v) {
			return nil, os.ErrNotExist
		}
	}
	return segments, nil
}
func liveInfo(e davsource.SizedEntry) davSnapshotInfo {
	return davSnapshotInfo{name: e.Name, dir: e.Directory, size: e.Size}
}
func (f *davLiveFS) list(ctx context.Context, folder []string) ([]davsource.SizedEntry, error) {
	if ctx.Err() != nil {
		return nil, os.ErrClosed
	}
	key := strings.Join(folder, "/")
	if rows, ok := f.rows[key]; ok {
		return rows, nil
	}
	rows, err := f.resource.list(ctx, folder)
	if err != nil || len(rows) > 512 {
		return nil, ErrUnavailable
	}
	seen := make(map[string]bool, len(rows))
	for _, r := range rows {
		if strings.Contains(r.Name, "/") || !davsource.SafeNativeSegment(r.Name) || r.Name == "" || seen[r.Name] || r.Size < 0 ||
			(!r.Directory && !davsource.StrongETag(r.ETag)) {
			return nil, ErrUnavailable
		}
		seen[r.Name] = true
	}
	f.rows[key] = rows
	return rows, nil
}
func (f *davLiveFS) entry(ctx context.Context, segments []string) (davsource.SizedEntry, error) {
	if ctx.Err() != nil {
		return davsource.SizedEntry{}, os.ErrClosed
	}
	if len(segments) == 0 {
		return davsource.SizedEntry{Entry: davsource.Entry{Name: "/", Directory: true}}, nil
	}
	rows, err := f.list(ctx, segments[:len(segments)-1])
	if err != nil {
		return davsource.SizedEntry{}, err
	}
	for _, r := range rows {
		if r.Name == segments[len(segments)-1] {
			return r, nil
		}
	}
	return davsource.SizedEntry{}, os.ErrNotExist
}
func (f *davLiveFS) Stat(ctx context.Context, n string) (os.FileInfo, error) {
	p, err := davLivePath(n)
	if err != nil {
		return nil, err
	}
	item, err := f.entry(ctx, p)
	if err != nil {
		return nil, err
	}
	return liveInfo(item), nil
}

type exactDAVStage struct {
	data []byte
	size int
}

func (s *exactDAVStage) Write(b []byte) (int, error) {
	if len(b) > len(s.data)-s.size {
		return 0, davsource.ErrSize
	}
	n := copy(s.data[s.size:], b)
	s.size += n
	return n, nil
}

func (f *davLiveFS) OpenFile(ctx context.Context, n string, flag int, _ os.FileMode) (webdav.File, error) {
	if flag != os.O_RDONLY {
		return nil, os.ErrPermission
	}
	segments, err := davLivePath(n)
	if err != nil {
		return nil, err
	}
	e, err := f.entry(ctx, segments)
	if err != nil {
		return nil, err
	}
	info := liveInfo(e)
	if e.Directory {
		rows, err := f.list(ctx, segments)
		if err != nil {
			return nil, err
		}
		infos := make([]os.FileInfo, 0, len(rows))
		for _, row := range rows {
			infos = append(infos, liveInfo(row))
		}
		return &davSnapshotHandle{info: info, Reader: bytes.NewReader(nil), list: infos}, nil
	}
	if e.Size > 8<<20 {
		return nil, davsource.ErrSize
	}
	stage := &exactDAVStage{data: make([]byte, int(e.Size))}
	err = f.resource.fetch(ctx, segments[:len(segments)-1], e, stage)
	if err != nil || int64(stage.size) != e.Size || ctx.Err() != nil {
		clear(stage.data)
		return nil, ErrUnavailable
	}
	return &davLiveHandle{davSnapshotHandle: davSnapshotHandle{info: info, Reader: bytes.NewReader(stage.data)}, data: stage.data}, nil
}

type davLiveHandle struct {
	davSnapshotHandle
	data []byte
}

func (f *davLiveHandle) Close() error {
	clear(f.data)
	f.data = nil
	f.Reader.Reset(nil)
	return nil
}
