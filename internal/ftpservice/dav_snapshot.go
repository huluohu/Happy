package ftpservice

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/webdav"
	"happy.local/happy/internal/davsource"
	"happy.local/happy/internal/webdavservice"
)

// DAVSnapshotResources serves one in-memory archive produced by the native
// WebDAV snapshot engine. The caller transfers ownership of archive, which
// must not be changed until all service sessions have closed.
type DAVSnapshotResources struct {
	service, subject string
	files            map[string]davSnapshotEntry
	listing          []os.FileInfo
}
type davSnapshotEntry struct {
	info  davSnapshotInfo
	bytes []byte
}
type davSnapshotInfo struct {
	name string
	size int64
	dir  bool
}

func (i davSnapshotInfo) Name() string       { return i.name }
func (i davSnapshotInfo) Size() int64        { return i.size }
func (i davSnapshotInfo) IsDir() bool        { return i.dir }
func (i davSnapshotInfo) ModTime() time.Time { return time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC) }
func (i davSnapshotInfo) Sys() any           { return nil }
func (i davSnapshotInfo) Mode() os.FileMode {
	if i.dir {
		return os.ModeDir | 0500
	}
	return 0400
}

func NewDAVSnapshotResources(service, subject string, archive []byte) (*DAVSnapshotResources, error) {
	if service == "" || subject == "" || int64(len(archive)) > davsource.SnapshotArchiveLimit {
		return nil, ErrPolicy
	}
	z, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil || len(z.File) == 0 || len(z.File) > 33 {
		return nil, ErrPolicy
	}
	r := &DAVSnapshotResources{service: service, subject: subject, files: map[string]davSnapshotEntry{}}
	manifest := false
	var total int64
	for _, file := range z.File {
		if file.Name == "manifest.json" && !manifest {
			manifest = true
			continue
		}
		name, ok := strings.CutPrefix(file.Name, "files/")
		if !ok || name == "" || strings.Contains(name, "/") || !validPath("/"+name) || !file.Mode().IsRegular() || file.Method != zip.Store ||
			file.CompressedSize64 != file.UncompressedSize64 || file.UncompressedSize64 > 8<<20 {
			return nil, ErrPolicy
		}
		if _, dup := r.files[name]; dup {
			return nil, ErrPolicy
		}
		start, err := file.DataOffset()
		if err != nil || start < 0 || start > int64(len(archive)) || file.CompressedSize64 > uint64(len(archive))-uint64(start) {
			return nil, ErrPolicy
		}
		size := int64(file.UncompressedSize64)
		total += size
		if total > 32<<20 {
			return nil, ErrPolicy
		}
		info := davSnapshotInfo{name: name, size: size}
		r.files[name] = davSnapshotEntry{info, archive[start : start+size]}
		r.listing = append(r.listing, info)
	}
	if !manifest {
		return nil, ErrPolicy
	}
	slices.SortFunc(r.listing, func(a, b os.FileInfo) int { return strings.Compare(a.Name(), b.Name()) })
	return r, nil
}

func (r *DAVSnapshotResources) ServiceID() string { return r.service }
func (*DAVSnapshotResources) Limits() webdavservice.Limits {
	return webdavservice.Limits{MaxFileBytes: 8 << 20, MaxTotalBytes: 32 << 20, MaxEntries: 32}
}
func (r *DAVSnapshotResources) Begin(ctx context.Context, subject string, write bool) (webdavservice.Transaction, error) {
	if write || subject != r.subject {
		return nil, os.ErrPermission
	}
	if ctx == nil || ctx.Err() != nil {
		return nil, os.ErrClosed
	}
	return davSnapshotTx{r}, nil
}

type davSnapshotTx struct{ r *DAVSnapshotResources }

func (t davSnapshotTx) FileSystem() webdav.FileSystem { return t.r }
func (davSnapshotTx) Prepare() error                  { return os.ErrPermission }
func (davSnapshotTx) Commit() error                   { return os.ErrPermission }
func (davSnapshotTx) Rollback() error                 { return nil }

func (*DAVSnapshotResources) Mkdir(context.Context, string, os.FileMode) error {
	return os.ErrPermission
}
func (*DAVSnapshotResources) RemoveAll(context.Context, string) error      { return os.ErrPermission }
func (*DAVSnapshotResources) Rename(context.Context, string, string) error { return os.ErrPermission }
func (r *DAVSnapshotResources) entry(ctx context.Context, n string) (davSnapshotEntry, error) {
	if ctx.Err() != nil {
		return davSnapshotEntry{}, os.ErrClosed
	}
	if n == "/" {
		return davSnapshotEntry{info: davSnapshotInfo{name: "/", dir: true}}, nil
	}
	if !validPath(n) || strings.Count(n, "/") != 1 {
		return davSnapshotEntry{}, os.ErrNotExist
	}
	entry, ok := r.files[n[1:]]
	if !ok {
		return entry, os.ErrNotExist
	}
	return entry, nil
}
func (r *DAVSnapshotResources) Stat(ctx context.Context, n string) (os.FileInfo, error) {
	f, err := r.entry(ctx, n)
	if err != nil {
		return nil, err
	}
	return f.info, nil
}
func (r *DAVSnapshotResources) OpenFile(ctx context.Context, n string, flag int, _ os.FileMode) (webdav.File, error) {
	if flag != os.O_RDONLY {
		return nil, os.ErrPermission
	}
	entry, err := r.entry(ctx, n)
	if err != nil {
		return nil, err
	}
	f := &davSnapshotHandle{info: entry.info, Reader: bytes.NewReader(entry.bytes)}
	if entry.info.dir {
		f.list = r.listing
	}
	return f, nil
}

type davSnapshotHandle struct {
	*bytes.Reader
	info davSnapshotInfo
	list []os.FileInfo
	pos  int
}

func (*davSnapshotHandle) Close() error                 { return nil }
func (*davSnapshotHandle) Write([]byte) (int, error)    { return 0, os.ErrPermission }
func (f *davSnapshotHandle) Stat() (os.FileInfo, error) { return f.info, nil }
func (f *davSnapshotHandle) Readdir(n int) ([]os.FileInfo, error) {
	if !f.info.dir {
		return nil, os.ErrInvalid
	}
	if n > 0 && f.pos == len(f.list) {
		return nil, io.EOF
	}
	end := len(f.list)
	if n > 0 && n < end-f.pos {
		end = f.pos + n
	}
	rows := slices.Clone(f.list[f.pos:end])
	f.pos = end
	return rows, nil
}
