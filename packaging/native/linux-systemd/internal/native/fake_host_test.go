package native

import (
	"context"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

type fakeFS struct {
	writeFailurePath string
	writeRemaining   int

	root      string
	owner     Owner
	fail      string
	failPath  string
	corrupt   string
	mutate    func(string)
	events    []string
	locks     map[uint64]bool
	available uint64
	uid       map[string]uint32
	anchors   map[string]ObjectIdentity
}

func newFakeFS(t *testing.T) *fakeFS {
	t.Helper()
	f := &fakeFS{root: t.TempDir(), owner: goodOwner(), locks: map[uint64]bool{}, available: 1 << 40, uid: map[string]uint32{}, anchors: map[string]ObjectIdentity{}}
	for _, d := range []string{"opt/happy/releases", "var/lib/happy", "var/lib/happy-native/backups", "var/lib/happy-native/transactions", "etc/systemd/system"} {
		if e := os.MkdirAll(filepath.Join(f.root, d), 0700); e != nil {
			t.Fatal(e)
		}
	}
	return f
}
func (f *fakeFS) resolve(n string) (string, error) {
	if !strings.HasPrefix(n, "/") || path.Clean(n) != n {
		return "", errors.New("unsafe test path")
	}
	cur := f.root
	for _, v := range strings.Split(strings.TrimPrefix(n, "/"), "/") {
		cur = filepath.Join(cur, v)
		st, e := os.Lstat(cur)
		if e != nil {
			if errors.Is(e, os.ErrNotExist) {
				continue
			}
			return "", e
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("symlink rejected")
		}
	}
	return cur, nil
}
func (f *fakeFS) fault(op, n string) error {
	f.events = append(f.events, op+":"+n)
	if f.mutate != nil {
		f.mutate(op + ":" + n)
	}
	if f.fail == op && (f.failPath == "" || strings.Contains(n, f.failPath)) {
		return errors.New("injected_" + op)
	}
	return nil
}
func (f *fakeFS) Stat(n string) (ObjectIdentity, error) {
	p, e := f.resolve(n)
	if e != nil {
		return ObjectIdentity{}, e
	}
	s, e := os.Lstat(p)
	if e != nil {
		return ObjectIdentity{}, e
	}
	x := s.Sys().(*syscall.Stat_t)
	kind := "special"
	if s.IsDir() {
		kind = "directory"
	} else if s.Mode().IsRegular() {
		kind = "file"
	}
	uid, gid := uint32(0), uint32(0)
	if n == "/var/lib/happy" || strings.HasPrefix(n, "/var/lib/happy/") {
		uid = f.owner.UID
		gid = f.owner.GID
	}
	if v, ok := f.uid[n]; ok {
		uid = v
	}
	return ObjectIdentity{Device: uint64(x.Dev), Inode: x.Ino, UID: uid, GID: gid, Mode: uint32(s.Mode().Perm()), Kind: kind, Links: uint64(x.Nlink), Size: s.Size(), ModifiedNS: s.ModTime().UnixNano(), ChangedNS: s.ModTime().UnixNano()}, nil
}
func (f *fakeFS) Open(n string) (*os.File, ObjectIdentity, error) {
	if e := f.fault("open", n); e != nil {
		return nil, ObjectIdentity{}, e
	}
	s, e := f.Stat(n)
	if e != nil {
		return nil, s, e
	}
	p, e := f.resolve(n)
	if e != nil {
		return nil, s, e
	}
	if f.corrupt != "" && strings.Contains(n, f.corrupt) {
		b, _ := os.ReadFile(p)
		if len(b) > 0 {
			b[0] ^= 1
			_ = os.WriteFile(p, b, 0600)
		}
		f.corrupt = ""
	}
	fd, e := os.Open(p)
	return fd, s, e
}
func (f *fakeFS) Create(n string, mode uint32) (*os.File, error) {
	if e := f.fault("create", n); e != nil {
		return nil, e
	}
	p, e := f.resolve(n)
	if e != nil {
		return nil, e
	}
	fd, e := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_RDWR, os.FileMode(mode))
	if e != nil {
		return nil, e
	}
	// Match linuxFS.Create: umask must not hide the final mode.
	if e = fd.Chmod(os.FileMode(mode)); e != nil {
		return nil, changesApplied(errors.Join(e, fd.Close()))
	}
	if e = f.fault("create-metadata", n); e != nil {
		return nil, changesApplied(errors.Join(e, fd.Close()))
	}
	return fd, nil
}
func (f *fakeFS) Mkdir(n string, mode uint32, o Owner) error {
	if e := f.fault("mkdir", n); e != nil {
		return e
	}
	p, e := f.resolve(n)
	if e != nil {
		return e
	}
	if e = os.Mkdir(p, os.FileMode(mode)); e != nil {
		return e
	}
	// Match linuxFS.Mkdir: the requested final mode is independent of umask.
	if e = os.Chmod(p, os.FileMode(mode)); e != nil {
		return changesApplied(e)
	}
	return changesApplied(f.fault("mkdir-metadata", n))
}
func (f *fakeFS) Names(n string) ([]string, error) {
	p, e := f.resolve(n)
	if e != nil {
		return nil, e
	}
	ds, e := os.ReadDir(p)
	if e != nil {
		return nil, e
	}
	out := []string{}
	for _, d := range ds {
		out = append(out, d.Name())
	}
	return out, nil
}
func (f *fakeFS) Rename(a, b string, replace bool) error {
	if e := f.fault("rename", b); e != nil {
		return e
	}
	ap, e := f.resolve(a)
	if e != nil {
		return e
	}
	bp, e := f.resolve(b)
	if e != nil {
		return e
	}
	if !replace {
		if _, e = os.Lstat(bp); !errors.Is(e, os.ErrNotExist) {
			return errors.New("target exists")
		}
	}
	return os.Rename(ap, bp)
}
func (f *fakeFS) Remove(n string, dir bool) error {
	if e := f.fault("remove", n); e != nil {
		return e
	}
	p, e := f.resolve(n)
	if e != nil {
		return e
	}
	return os.Remove(p)
}
func (f *fakeFS) SyncFile(fd *os.File) error {
	if e := f.fault("filesync", fd.Name()); e != nil {
		return uncertainOutcome(e)
	}
	return uncertainOutcome(fd.Sync())
}
func (f *fakeFS) SyncDir(n string) error {
	if e := f.fault("dirsync", n); e != nil {
		return uncertainOutcome(e)
	}
	p, e := f.resolve(n)
	if e != nil {
		return uncertainOutcome(e)
	}
	d, e := os.Open(p)
	if e != nil {
		return uncertainOutcome(e)
	}
	defer d.Close()
	return uncertainOutcome(d.Sync())
}
func (f *fakeFS) Available(n string) (uint64, error) {
	if e := f.fault("space", n); e != nil {
		return 0, e
	}
	return f.available, nil
}

type closerFunc func() error

func (f closerFunc) Close() error { return f() }
func (f *fakeFS) Lock(fd *os.File) (io.Closer, error) {
	s, e := fd.Stat()
	if e != nil {
		return nil, e
	}
	ino := s.Sys().(*syscall.Stat_t).Ino
	if f.locks[ino] {
		return nil, errors.New("lock_busy")
	}
	f.locks[ino] = true
	return closerFunc(func() error { delete(f.locks, ino); return nil }), nil
}
func (f *fakeFS) Anchor(n string, s ObjectIdentity) { f.anchors[n] = s }
func (f *fakeFS) Check() error {
	if e := f.fault("check", ""); e != nil {
		return e
	}
	for n, w := range f.anchors {
		s, e := f.Stat(n)
		if e != nil || !sameObject(s, w) {
			return errors.New("owned_resource_replaced")
		}
	}
	return nil
}
func testCustody(t *testing.T) (*ownedCustody, *fakeFS) {
	t.Helper()
	f := newFakeFS(t)
	c := &ownedCustody{fs: f, paths: ProductionPaths(), owner: goodOwner(), operation: closerFunc(func() error { return nil }), ownership: OwnershipRecord{Format: "happy-ownership-v1", InstallID: "installation-1", Owner: goodOwner(), Paths: ProductionPaths(), Resources: []ResourceClaim{}}, observe: func() (HostSnapshot, error) { return stoppedSnapshot(), nil }}
	t.Cleanup(func() { c.Close() })
	return c, f
}
func putTest(t *testing.T, f *fakeFS, n string, b []byte, mode uint32) {
	t.Helper()
	fd, e := f.Create(n, mode)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = fd.Write(b); e != nil {
		t.Fatal(e)
	}
	if e = fd.Close(); e != nil {
		t.Fatal(e)
	}
}

// FakeHost is confined to test builds; production constructors have no injection
// switches. This minimal custody-test transport deliberately has no inspector.
type FakeHost struct {
	inspector serviceCredentials
	snapshot  HostSnapshot
	custody   *ownedCustody
}

func (f *FakeHost) Observe(context.Context) (HostSnapshot, error) { return f.snapshot, nil }
func (f *FakeHost) OpenOwned(context.Context, Paths, Owner, Purpose) (Custody, error) {
	return f.custody, nil
}
func (f *FakeHost) Manager(context.Context, ManagerAction) (UnitSnapshot, error) {
	return UnitSnapshot{}, ErrUnavailable
}
func (f *FakeHost) InspectAsService(_ context.Context, _ Release, owner Owner) (Inspection, error) {
	credentials, e := inspectionCredentials(owner)
	if e != nil {
		return Inspection{}, e
	}
	f.inspector = credentials
	return Inspection{}, ErrUnavailable
}

func (f *FakeHost) HealthAndOwnership(context.Context, Release, Owner) (ProcessHealth, error) {
	return ProcessHealth{}, ErrUnavailable
}

var _ ControllerHost = (*FakeHost)(nil)

func (h *FakeHost) ReadOwned(context.Context, Paths, Owner) (OwnedReader, error) {
	return nil, ErrUnavailable
}
func (h *FakeHost) BeginInstall(context.Context, Paths, Owner, Transaction) (Custody, error) {
	return nil, ErrUnavailable
}
func (h *FakeHost) OpenInstallSettlement(context.Context, Paths, Owner, string) (Custody, error) {
	return nil, ErrUnavailable
}

func (f *fakeFS) Write(file *os.File, p []byte) (int, error) {
	if f.writeFailurePath != "" && strings.Contains(file.Name(), f.writeFailurePath) {
		n := len(p)
		if n > f.writeRemaining {
			n = f.writeRemaining
		}
		written, e := file.Write(p[:n])
		f.writeRemaining -= written
		if e != nil {
			return written, e
		}
		return written, syscall.ENOSPC
	}
	return file.Write(p)
}

func (*FakeHost) InspectUpgradeUserMediaAsService(context.Context, Release, Owner) (string, error) {
	return "", nil
}
