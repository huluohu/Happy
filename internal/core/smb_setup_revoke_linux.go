//go:build linux

package core

import (
	"context"
	"crypto/hmac"
	"errors"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// The original sealed selection is moved, never rewritten. Old binaries
// implementing V4 will also refuse startup because the active name is gone.
const smbWorkspaceRevokedFile = "smb-setup-workspace-revoked.v4"

func (m *NativeSMBSetup) readWorkspaceArchive(dir *os.File) ([]byte, bool) {
	info, err := m.app.Lstat(smbWorkspaceRevokedFile)
	if os.IsNotExist(err) {
		return nil, true
	}
	if err != nil {
		return nil, false
	}
	d := heldSMBDirectory{context.Background(), dir, m.appMount}
	raw, err := d.read(smbWorkspaceRevokedFile, 512, info)
	return raw, err == nil && len(raw) > 0
}

// The setup-only management server is not registered when its SMB listener
// is running. Its separate decision has no write, transport or start callback.
func (m *NativeSMBSetup) SMBSetupRevokeWorkspace(ctx context.Context, p Principal, rev int, id, directoryID string) (NativeSMBSetupView, error) {
	m.g.mu.Lock()
	defer m.g.mu.Unlock()
	if err := m.owner(p, true); err != nil {
		return NativeSMBSetupView{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	bad := func() (NativeSMBSetupView, error) { return NativeSMBSetupView{}, fail("smb_setup_conflict") }
	r := m.pending
	if rev != 1 || !m.reviewMatches(p, r, rev, id) || r.review.Workspace == nil ||
		directoryID != r.review.Workspace.DirectoryID {
		return bad()
	}
	m.pending = nil
	view := m.view(p)
	if view.State != "saved" || view.Revision != 1 || view.Workspace == nil || view.Workspace.DirectoryID != directoryID {
		return bad()
	}
	if err := m.publishWorkspaceRevocation(ctx, p, r.review.Expires); err != nil {
		return NativeSMBSetupView{}, err
	}
	out := m.view(p)
	if out.State != "revoked" {
		return NativeSMBSetupView{}, fail("smb_setup_unknown")
	}
	return out, nil
}

// Caller owns both management locks and the one-shot approval. The active
// V4 selection disappears in the same no-replace rename that publishes the
// exact revoked bytes. The host's separate profile/credentials are untouched.
func (m *NativeSMBSetup) publishWorkspaceRevocation(ctx context.Context, p Principal, expires time.Time) error {
	bad := fail("smb_setup_conflict")
	unknown := fail("smb_setup_unknown")
	if ctx == nil || ctx.Err() != nil || !m.current() {
		return bad
	}
	dir, err := siteOpen(m.app, ".")
	if err != nil {
		return bad
	}
	defer dir.Close()
	mount, err := dlnaMountID(dir)
	if err != nil || mount != m.appMount {
		return bad
	}
	info, err := m.app.Lstat(nativeSMBSetupFile)
	if err != nil {
		return bad
	}
	disk, ok := m.readSelection(dir)
	defer clear(disk.key)
	if !ok || m.savedSMBSelectionSchema(disk) != smbSavedWritableSchema ||
		!smbSelectionOwner(disk.selection).owns(p) {
		return bad
	}
	before, err := m.app.Lstat(nativeSMBSetupFile)
	if archive, valid := m.readWorkspaceArchive(dir); !valid || archive != nil || err != nil ||
		!os.SameFile(info, before) || !m.current() || m.owner(p, true) != nil ||
		!m.g.now().Before(expires) || ctx.Err() != nil {
		return bad
	}
	if err := m.moveWorkspaceSelection(dir, info, disk.selection, func() bool {
		return m.current() && m.owner(p, true) == nil && m.g.now().Before(expires) && ctx.Err() == nil
	}); err != nil {
		return err
	}
	next, ok := m.readSelection(dir)
	defer clear(next.key)
	if !ok || !next.matches(disk.enrollment, disk.key, nil) || !m.current() {
		return unknown
	}
	return nil
}

// Do not move a stale source or overwrite an existing archive, even one
// with identical content. The destination must be the exact moved inode.
func (m *NativeSMBSetup) moveWorkspaceSelection(dir *os.File, original os.FileInfo, reviewed []byte, authorized func() bool) error {
	bad, unknown := fail("smb_setup_conflict"), fail("smb_setup_unknown")
	mount, err := dlnaMountID(dir)
	info, ie := m.app.Lstat(nativeSMBSetupFile)
	if err != nil || mount != m.appMount || ie != nil || !os.SameFile(original, info) {
		return bad
	}
	root, re := m.app.Stat(".")
	fdInfo, fe := dir.Stat()
	if re != nil || fe != nil || !os.SameFile(root, fdInfo) {
		return bad
	}
	d := heldSMBDirectory{context.Background(), dir, m.appMount}
	raw, err := d.read(nativeSMBSetupFile, 512, info)
	defer clear(raw)
	before, be := m.app.Lstat(nativeSMBSetupFile)
	if err != nil || be != nil || !os.SameFile(info, before) || !hmac.Equal(raw, reviewed) ||
		authorized == nil || !authorized() {
		return bad
	}
	parent := int(dir.Fd())
	if err = unix.Renameat2(parent, nativeSMBSetupFile, parent, smbWorkspaceRevokedFile, unix.RENAME_NOREPLACE); err != nil {
		if errors.Is(err, unix.EEXIST) || errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL) {
			return bad
		}
		return unknown
	}
	if dir.Sync() != nil {
		return unknown
	}
	after, err := m.app.Lstat(smbWorkspaceRevokedFile)
	archive, valid := m.readWorkspaceArchive(dir)
	defer clear(archive)
	_, sourceErr := m.app.Lstat(nativeSMBSetupFile)
	if err != nil || !os.SameFile(original, after) || !valid || !hmac.Equal(archive, reviewed) || !os.IsNotExist(sourceErr) {
		return unknown
	}
	return nil
}
