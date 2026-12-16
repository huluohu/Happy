//go:build linux

package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const nativeSMBSetupFile = "smb-setup-selection.json"

type nativeSMBSetupSelection struct {
	Schema    int    `json:"schema"`
	Selection string `json:"selection"`
}

type nativeSMBSetupPending struct {
	review                                      NativeSMBSetupReview
	actor, session, identityEpoch               string
	authVersion, identityVersion, configVersion uint64
}

// NativeSMBSetup never starts a service. A saved selection is not startup authorization.
type NativeSMBSetup struct {
	mu        sync.Mutex
	g         *Gateway
	custody   *nativeSMBSetupCustody
	app       *os.Root
	appPath   string
	appMount  uint64
	selection []byte
	port      int
	pending   *nativeSMBSetupPending
}

func OpenNativeSMBSetup(g *Gateway, path, pin, data, managementPort string) (*NativeSMBSetup, error) {
	bad := fail("smb_setup_custody_unavailable")
	if g == nil || os.Getuid() == 0 || os.Geteuid() != os.Getuid() || os.Getegid() != os.Getgid() {
		return nil, bad
	}
	c, err := openNativeSMBSetupCustody(path, pin, data, managementPort)
	if err != nil {
		return nil, err
	}
	m := &NativeSMBSetup{g: g, custody: c, port: c.profile.Port}
	reject := func() (*NativeSMBSetup, error) { m.Close(); return nil, bad }
	m.appPath, err = filepath.EvalSymlinks(data)
	if err != nil {
		return reject()
	}
	m.app, err = openLocalPrivateInputRoot(m.appPath)
	if err != nil {
		return reject()
	}
	dir, err := siteOpen(m.app, ".")
	if err != nil {
		return reject()
	}
	defer dir.Close()
	m.appMount, err = dlnaMountID(dir)
	if err != nil || m.appMount == 0 || !m.current() {
		return reject()
	}
	// The durable selector is an opaque fingerprint of fixed host references,
	// not credentials, paths, runtime state or an approval to start.
	digest := sha256.New()
	fmt.Fprintf(digest, "happy-smb-selection-v1\x00%s\x00", pin)
	for _, f := range []*os.File{c.media, c.credential.file} {
		var st unix.Stat_t
		if unix.Fstat(int(f.Fd()), &st) != nil {
			return reject()
		}
		fmt.Fprintf(digest, "%d:%d\x00", st.Dev, st.Ino)
	}
	m.selection, err = json.Marshal(nativeSMBSetupSelection{1, hex.EncodeToString(digest.Sum(nil))})
	if err != nil {
		return reject()
	}
	return m, nil
}

func (m *NativeSMBSetup) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.app != nil {
		m.app.Close()
		m.app = nil
	}
	if m.custody != nil {
		m.custody.Close()
		m.custody = nil
	}
	m.pending = nil
}
func (m *NativeSMBSetup) current() bool {
	if m.app == nil || m.custody == nil || !m.custody.Current() {
		return false
	}
	r, err := openLocalPrivateInputRoot(m.appPath)
	if err != nil {
		return false
	}
	defer r.Close()
	old, e := m.app.Stat(".")
	next, ne := r.Stat(".")
	dir, de := siteOpen(r, ".")
	if e != nil || ne != nil || de != nil || !os.SameFile(old, next) {
		if dir != nil {
			dir.Close()
		}
		return false
	}
	defer dir.Close()
	got, ge := dlnaMountID(dir)
	return ge == nil && got == m.appMount
}

func (m *NativeSMBSetup) owner(p Principal, write bool) error {
	if e := m.g.authorizeLocked(p, write); e != nil {
		return e
	}
	if m.g.state.Identity == nil || p.authority == nil || !p.authority.issued || p.Role != "owner" || p.Scoped {
		return fail("forbidden")
	}
	return nil
}
func (m *NativeSMBSetup) view() NativeSMBSetupView {
	out := NativeSMBSetupView{State: "blocked", Port: m.port}
	if !m.current() {
		return out
	}
	b, err := localRead(m.app, nativeSMBSetupFile, 512)
	if err != nil || !m.current() {
		return out
	}
	if b == nil {
		out.State = "ready"
	} else if bytes.Equal(b, m.selection) {
		out.State, out.Revision = "saved", 1
	}
	return out
}
func (m *NativeSMBSetup) SMBSetupView(p Principal) (NativeSMBSetupView, error) {
	m.g.mu.Lock()
	defer m.g.mu.Unlock()
	if err := m.owner(p, false); err != nil {
		return NativeSMBSetupView{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.view(), nil
}
func (m *NativeSMBSetup) SMBSetupReview(p Principal, rev int) (NativeSMBSetupReview, error) {
	m.g.mu.Lock()
	defer m.g.mu.Unlock()
	if err := m.owner(p, true); err != nil {
		return NativeSMBSetupReview{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if rev != 0 || m.view().State != "ready" {
		return NativeSMBSetupReview{}, fail("smb_setup_conflict")
	}
	review := NativeSMBSetupReview{ReviewID: NewID(), Port: m.port, Expires: m.g.now().UTC().Add(time.Minute)}
	m.pending = &nativeSMBSetupPending{review, p.Actor, p.Session, p.IdentityEpoch, p.AuthVersion, m.g.state.Identity.Version(), m.g.state.Version}
	return review, nil
}
func (m *NativeSMBSetup) SMBSetupConfirm(ctx context.Context, p Principal, rev int, id string) (NativeSMBSetupView, error) {
	m.g.mu.Lock()
	defer m.g.mu.Unlock()
	if err := m.owner(p, true); err != nil {
		return NativeSMBSetupView{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	bad := func() (NativeSMBSetupView, error) { return NativeSMBSetupView{}, fail("smb_setup_conflict") }
	r := m.pending
	if r == nil || rev != 0 || r.review.ReviewID != id || r.actor != p.Actor || r.session != p.Session ||
		r.identityEpoch != p.IdentityEpoch || r.authVersion != p.AuthVersion || r.identityVersion != m.g.state.Identity.Version() ||
		r.configVersion != m.g.state.Version || !m.g.now().Before(r.review.Expires) {
		return bad()
	}
	m.pending = nil
	if m.view().State != "ready" {
		return bad()
	}
	if e := m.publish(ctx, r.review.Expires, m.g.now, func() bool { return m.owner(p, true) == nil }); e != nil {
		return NativeSMBSetupView{}, e
	}
	out := m.view()
	if out.State != "saved" {
		return NativeSMBSetupView{}, fail("smb_setup_unknown")
	}
	return out, nil
}
func (m *NativeSMBSetup) publish(ctx context.Context, expires time.Time, now func() time.Time, authorized func() bool) error {
	bad := fail("smb_setup_conflict")
	dir, e := siteOpen(m.app, ".")
	if e != nil {
		return bad
	}
	defer dir.Close()
	parent := int(dir.Fd())
	fd, e := unix.Openat(parent, ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if e != nil {
		return bad
	}
	f := os.NewFile(uintptr(fd), "smb-setup-selection")
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || !localDescriptorACL(f) {
		return bad
	}
	n, e := f.Write(m.selection)
	if e != nil || n != len(m.selection) || f.Sync() != nil {
		return bad
	}
	proc, e := os.Open("/proc/self/fd")
	if e != nil {
		return bad
	}
	defer proc.Close()
	pfd := int(proc.Fd())
	var fs unix.Statfs_t
	var target, staged unix.Stat_t
	fnum := strconv.Itoa(fd)
	if unix.Fstatfs(pfd, &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC ||
		unix.Fstat(fd, &staged) != nil || staged.Uid != uint32(os.Geteuid()) || staged.Nlink != 0 ||
		unix.Fstatat(pfd, fnum, &target, 0) != nil || target.Dev != staged.Dev || target.Ino != staged.Ino ||
		!m.current() || ctx.Err() != nil {
		return bad
	}
	// Sync and custody inspection can take the rest of the review window.
	// Check time and live owner again immediately before the first write.
	if !authorized() || !now().Before(expires) || ctx.Err() != nil {
		return bad
	}
	if e = unix.Linkat(pfd, fnum, parent, nativeSMBSetupFile, unix.AT_SYMLINK_FOLLOW); e != nil {
		if errors.Is(e, unix.EEXIST) {
			return bad
		}
		return fail("smb_setup_unknown")
	}
	if dir.Sync() != nil {
		return fail("smb_setup_unknown")
	}
	named, e := m.app.Lstat(nativeSMBSetupFile)
	if e != nil || !os.SameFile(st, named) {
		return fail("smb_setup_unknown")
	}
	return nil
}
