//go:build linux

package core

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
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
	authority                                   *principalAuthority
	actor, session, identityEpoch               string
	authVersion, identityVersion, configVersion uint64
}

// NativeSMBSetup never starts a service. A saved selection is not startup authorization.
type NativeSMBSetup struct {
	mu       sync.Mutex
	g        *Gateway
	custody  *nativeSMBSetupCustody
	app      *os.Root
	appPath  string
	appMount uint64
	port     int
	pending  *nativeSMBSetupPending
}

func OpenNativeSMBSetup(g *Gateway, path, pin, mediaPin, data, managementPort string) (*NativeSMBSetup, error) {
	bad := fail("smb_setup_custody_unavailable")
	if g == nil || os.Getuid() == 0 || os.Geteuid() != os.Getuid() || os.Getegid() != os.Getgid() {
		return nil, bad
	}
	return openNativeSMBSetupRegistry(g, path, pin, mediaPin, data, managementPort)
}

func openNativeSMBSetupRegistry(g *Gateway, path, pin, mediaPin, data, managementPort string) (*NativeSMBSetup, error) {
	bad := fail("smb_setup_custody_unavailable")
	c, err := openNativeSMBSetupCustody(path, pin, mediaPin, data, managementPort)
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
func (m *NativeSMBSetup) view(callers ...Principal) NativeSMBSetupView {
	out := NativeSMBSetupView{State: "blocked", Port: m.port}
	if !m.current() {
		return out
	}
	dir, err := siteOpen(m.app, ".")
	if err != nil {
		return out
	}
	defer dir.Close()
	disk, ok := m.readSelection(dir)
	defer clear(disk.key)
	if !ok {
		return out
	}
	workspace, err := m.custody.workspaceReview()
	if err != nil {
		return out
	}
	archived := false
	if workspace != nil {
		archive, valid := m.readWorkspaceArchive(dir)
		if !valid || archive != nil && disk.selection != nil {
			return out
		}
		if archive != nil {
			disk.selection, archived = archive, true
		}
	}
	schema := m.savedSMBSelectionSchema(disk)
	consistent, interrupted := m.legacyMigrationState(dir, disk, schema, true)
	if !consistent {
		return out
	}
	if disk.empty() {
		out.State, out.Workspace = "ready", workspace
	} else if schema != 0 {
		if schema == smbSavedWritableSchema {
			owner := smbSelectionOwner(disk.selection)
			if len(callers) != 1 || !owner.owns(callers[0]) || !m.g.savedSMBWritableOwnerLocked(owner) {
				return out
			}
			if archived {
				// Reconcile an uncertain rename without reissuing it. A
				// successful sync on the same root makes readback durable.
				if dir.Sync() == nil && m.current() {
					out.State, out.Revision, out.Workspace = "revoked", 2, workspace
				}
				return out
			}
		}
		out.State, out.Revision, out.Workspace = "saved", 1, workspace
		if schema == smbSavedLegacySchema {
			out.State = "legacy"
			out.MigrationInterrupted = interrupted
		}
	}
	return out
}

func (m *NativeSMBSetup) savedSMBSelectionSchema(disk smbSetupDiskState) int {
	if string(disk.enrollment) != smbSetupEnrollment || len(disk.key) != smbSetupAuthoritySize || disk.selection == nil {
		return 0
	}
	var saved nativeSMBSetupSelection
	if json.Unmarshal(disk.selection, &saved) != nil || (saved.Schema != smbSavedLegacySchema && saved.Schema != smbSavedDedicatedSchema && saved.Schema != smbSavedWritableSchema) {
		return 0
	}
	owner := smbSelectionOwner(disk.selection)
	if saved.Schema == smbSavedWritableSchema {
		scope, ok := m.workspaceAppScope()
		if !ok || owner.AppScope != scope {
			return 0
		}
	}
	selection, err := m.custody.selectionSeal(disk.key, saved.Schema, owner)
	if err != nil || !hmac.Equal(disk.selection, selection) || !m.current() {
		return 0
	}
	return saved.Schema
}
func (m *NativeSMBSetup) SMBSetupView(p Principal) (NativeSMBSetupView, error) {
	m.g.mu.Lock()
	defer m.g.mu.Unlock()
	if err := m.owner(p, false); err != nil {
		return NativeSMBSetupView{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.view(p), nil
}
func (m *NativeSMBSetup) SMBSetupReview(p Principal, rev int) (NativeSMBSetupReview, error) {
	m.g.mu.Lock()
	defer m.g.mu.Unlock()
	if err := m.owner(p, true); err != nil {
		return NativeSMBSetupReview{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	view := m.view(p)
	if !(rev == 0 && view.State == "ready" || rev == 1 && (view.State == "legacy" || view.State == "saved" && view.Workspace != nil)) {
		return NativeSMBSetupReview{}, fail("smb_setup_conflict")
	}
	review := NativeSMBSetupReview{Revision: rev, ReviewID: NewID(), Port: m.port, Expires: m.g.now().UTC().Add(time.Minute), Workspace: view.Workspace, DedicatedMigration: view.State == "legacy"}
	m.pending = &nativeSMBSetupPending{
		review: review, authority: p.authority, actor: p.Actor, session: p.Session,
		identityEpoch: p.IdentityEpoch, authVersion: p.AuthVersion, identityVersion: m.g.state.Identity.Version(),
		configVersion: m.g.state.Version,
	}
	return review, nil
}
func (m *NativeSMBSetup) SMBSetupConfirm(ctx context.Context, p Principal, rev int, id string) (NativeSMBSetupView, error) {
	return m.SMBSetupConfirmWorkspace(ctx, p, rev, id, "")
}
func (m *NativeSMBSetup) SMBSetupConfirmWorkspace(ctx context.Context, p Principal, rev int, id, directoryID string) (NativeSMBSetupView, error) {
	m.g.mu.Lock()
	defer m.g.mu.Unlock()
	if err := m.owner(p, true); err != nil {
		return NativeSMBSetupView{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	bad := func() (NativeSMBSetupView, error) { return NativeSMBSetupView{}, fail("smb_setup_conflict") }
	r := m.pending
	if rev != 0 || !m.reviewMatches(p, r, rev, id) {
		return bad()
	}
	expected := ""
	if r.review.Workspace != nil {
		expected = r.review.Workspace.DirectoryID
	}
	if directoryID != expected {
		return bad()
	}
	m.pending = nil
	if m.view(p).State != "ready" {
		return bad()
	}
	var owners []smbSavedOwner
	if expected != "" {
		scope, ok := m.workspaceAppScope()
		if !ok {
			return bad()
		}
		owners = append(owners, smbSavedOwner{Actor: p.Actor, Epoch: p.IdentityEpoch, AuthVersion: p.AuthVersion, AppScope: scope})
	}
	if e := m.publish(ctx, r.review.Expires, m.g.now, func() bool { return m.owner(p, true) == nil }, owners...); e != nil {
		return NativeSMBSetupView{}, e
	}
	out := m.view(p)
	if out.State != "saved" {
		return NativeSMBSetupView{}, fail("smb_setup_unknown")
	}
	return out, nil
}
func (m *NativeSMBSetup) reviewMatches(p Principal, r *nativeSMBSetupPending, rev int, id string) bool {
	return r != nil && r.review.Revision == rev && r.review.ReviewID == id && r.authority == p.authority && r.actor == p.Actor &&
		r.session == p.Session && r.identityEpoch == p.IdentityEpoch && r.authVersion == p.AuthVersion &&
		r.identityVersion == m.g.state.Identity.Version() && r.configVersion == m.g.state.Version && m.g.now().Before(r.review.Expires)
}

func (m *NativeSMBSetup) publish(ctx context.Context, expires time.Time, now func() time.Time, authorized func() bool, owners ...smbSavedOwner) error {
	bad := fail("smb_setup_conflict")
	unknown := fail("smb_setup_unknown")
	if ctx.Err() != nil || !m.current() {
		return bad
	}
	dir, err := siteOpen(m.app, ".")
	if err != nil {
		return bad
	}
	defer dir.Close()
	id, err := dlnaMountID(dir)
	if err != nil || id != m.appMount {
		return bad
	}
	state, ok := m.readSelection(dir)
	clear(state.key)
	if !ok || !state.empty() {
		return bad
	}
	key := newSMBSetupAuthorityKey()
	defer clear(key)
	schema := smbSavedDedicatedSchema
	if m.custody.workspace != nil {
		scope, ok := m.workspaceAppScope()
		if !ok || len(owners) != 1 || owners[0].AppScope != scope {
			return bad
		}
		if archive, ok := m.readWorkspaceArchive(dir); !ok || archive != nil {
			return bad
		}
		schema = smbSavedWritableSchema
	}
	selection, err := m.custody.selectionSeal(key, schema, owners...)
	if err != nil {
		return bad
	}
	mark := []byte(smbSetupEnrollment)
	parent := int(dir.Fd())
	proc, err := os.Open("/proc/self/fd")
	if err != nil {
		return bad
	}
	defer proc.Close()
	pfd := int(proc.Fd())
	var fs unix.Statfs_t
	if unix.Fstatfs(pfd, &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return bad
	}
	type publication struct {
		name         string
		before, data []byte
		file         *os.File
		info         os.FileInfo
		procName     string
	}
	stages := [...]publication{
		{name: smbSetupEnrollmentFile, data: mark},
		{name: smbSetupAuthorityFile, data: key},
		{name: nativeSMBSetupFile, before: key, data: selection},
	}
	// Stage every payload before the first named write. An I/O failure
	// after the enrollment link still leaves a permanent fail-closed mark.
	for i := range stages {
		s := &stages[i]
		fd, err := unix.Openat(parent, ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0600)
		if err != nil {
			return bad
		}
		s.file = os.NewFile(uintptr(fd), "smb-setup-staged")
		defer s.file.Close()
		n, err := s.file.Write(s.data)
		if err != nil || n != len(s.data) || s.file.Sync() != nil {
			return bad
		}
		s.info, err = s.file.Stat()
		mount, mountErr := dlnaMountID(s.file)
		if err != nil || mountErr != nil || mount != m.appMount {
			return bad
		}
		uid, owned := localOwner(s.info)
		if !owned || uid != uint64(os.Geteuid()) ||
			!s.info.Mode().IsRegular() || s.info.Mode().Perm() != 0600 || !localDescriptorACL(s.file) {
			return bad
		}
		s.procName = strconv.Itoa(fd)
	}
	for i, s := range stages {
		noWrite := bad
		var expectedMarker []byte
		if i != 0 {
			noWrite = unknown
			expectedMarker = mark
		}
		state, ok := m.readSelection(dir)
		match := state.matches(expectedMarker, s.before, nil)
		clear(state.key)
		var named, staged unix.Stat_t
		if !ok || !match || unix.Fstat(int(s.file.Fd()), &staged) != nil || staged.Nlink != 0 ||
			unix.Fstatat(pfd, s.procName, &named, 0) != nil || named.Dev != staged.Dev || named.Ino != staged.Ino {
			return noWrite
		}
		// Recheck live admission after custody and disk I/O, at each
		// visibility boundary, including the final selection link.
		if !m.current() || !authorized() || !now().Before(expires) || ctx.Err() != nil {
			return noWrite
		}
		if err = unix.Linkat(pfd, s.procName, parent, s.name, unix.AT_SYMLINK_FOLLOW); err != nil {
			if errors.Is(err, unix.EEXIST) {
				return noWrite
			}
			return unknown
		}
		if dir.Sync() != nil {
			return unknown
		}
		namedFile, err := m.app.Lstat(s.name)
		if err != nil || !os.SameFile(s.info, namedFile) {
			return unknown
		}
	}
	return nil
}
