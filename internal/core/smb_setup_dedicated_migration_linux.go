//go:build linux

package core

import (
	"context"
	"crypto/hmac"
	"errors"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// The inactive legacy approval is preserved in the same directory. Before
// the exchange this name may instead hold the durable candidate, so its mere
// presence is never proof of a completed move.
const smbLegacyMigrationFile = "smb-setup-before-dedicated.v2"

func (m *NativeSMBSetup) readLegacyMigration(dir *os.File) ([]byte, bool) {
	info, err := m.app.Lstat(smbLegacyMigrationFile)
	if os.IsNotExist(err) {
		return nil, true
	}
	if err != nil {
		return nil, false
	}
	d := heldSMBDirectory{context.Background(), dir, m.appMount}
	raw, err := d.read(smbLegacyMigrationFile, 512, info)
	return raw, err == nil && len(raw) > 0
}

// An exact staged V3 alongside the original authenticated V2 is not active.
// In this phase a restart may use the same old V2 promise; only a fresh
// owner review may exchange the two names. Unknown pairs stay fail-closed.
func (m *NativeSMBSetup) legacyMigrationState(dir *os.File, disk smbSetupDiskState, schema int, durable bool) (ok, interrupted bool) {
	archive, ok := m.readLegacyMigration(dir)
	defer clear(archive)
	if !ok {
		return false, false
	}
	if archive == nil {
		return true, false
	}
	switch schema {
	case smbSavedLegacySchema:
		candidate, err := m.custody.selectionSeal(disk.key, smbSavedDedicatedSchema)
		pending := err == nil && hmac.Equal(archive, candidate)
		return pending, pending
	case smbSavedDedicatedSchema:
		previous, err := m.custody.selectionSeal(disk.key, smbSavedLegacySchema)
		return err == nil && hmac.Equal(archive, previous) && (!durable || dir.Sync() == nil), false
	default:
		return false, false
	}
}

func (m *NativeSMBSetup) SMBSetupMigrateDedicated(ctx context.Context, p Principal, rev int, id string) (NativeSMBSetupView, error) {
	m.g.mu.Lock()
	defer m.g.mu.Unlock()
	if err := m.owner(p, true); err != nil {
		return NativeSMBSetupView{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	bad, unknown := fail("smb_setup_conflict"), fail("smb_setup_unknown")
	r := m.pending
	if rev != 1 || !m.reviewMatches(p, r, rev, id) || !r.review.DedicatedMigration {
		return NativeSMBSetupView{}, bad
	}
	m.pending = nil
	if view := m.view(p); view.State != "legacy" || view.Workspace != nil {
		return NativeSMBSetupView{}, bad
	}
	dir, err := siteOpen(m.app, ".")
	if err != nil {
		return NativeSMBSetupView{}, bad
	}
	defer dir.Close()
	before, err := m.app.Lstat(nativeSMBSetupFile)
	disk, ok := m.readSelection(dir)
	defer clear(disk.key)
	if err != nil || !ok || m.savedSMBSelectionSchema(disk) != smbSavedLegacySchema {
		return NativeSMBSetupView{}, bad
	}
	if ok, _ := m.legacyMigrationState(dir, disk, smbSavedLegacySchema, false); !ok {
		return NativeSMBSetupView{}, bad
	}
	candidate, err := m.custody.selectionSeal(disk.key, smbSavedDedicatedSchema)
	if err != nil {
		return NativeSMBSetupView{}, bad
	}
	authorize := func() bool {
		return ctx != nil && ctx.Err() == nil && m.current() && m.owner(p, true) == nil && m.g.now().Before(r.review.Expires)
	}
	if err = m.exchangeLegacySelection(dir, before, disk.selection, candidate, authorize); err != nil {
		return NativeSMBSetupView{}, err
	}
	next, ok := m.readSelection(dir)
	defer clear(next.key)
	if !ok || !next.matches(disk.enrollment, disk.key, candidate) || !m.current() {
		return NativeSMBSetupView{}, unknown
	}
	result := m.view(p)
	if result.State != "saved" || result.Workspace != nil {
		return NativeSMBSetupView{}, unknown
	}
	return result, nil
}

// Exchange one reviewed exact inode for one fsynced candidate. If publication
// may have happened, refuse replay and let owner readback inspect the pair.
func (m *NativeSMBSetup) exchangeLegacySelection(dir *os.File, original os.FileInfo, reviewed, candidate []byte, authorized func() bool) error {
	bad, unknown := fail("smb_setup_conflict"), fail("smb_setup_unknown")
	parent := int(dir.Fd())
	mount, err := dlnaMountID(dir)
	root, re := m.app.Stat(".")
	here, he := dir.Stat()
	if err != nil || mount != m.appMount || re != nil || he != nil || !os.SameFile(root, here) {
		return bad
	}
	d := heldSMBDirectory{context.Background(), dir, mount}
	matches := func(name string, expected os.FileInfo, payload []byte) bool {
		info, e := m.app.Lstat(name)
		if e != nil || !os.SameFile(info, expected) {
			return false
		}
		b, e := d.read(name, 512, info)
		defer clear(b)
		then, f := m.app.Lstat(name)
		return e == nil && f == nil && os.SameFile(then, expected) && hmac.Equal(b, payload)
	}
	if !matches(nativeSMBSetupFile, original, reviewed) || authorized == nil || !authorized() {
		return bad
	}
	exchange := func(info os.FileInfo) error {
		if dir.Sync() != nil || !matches(smbLegacyMigrationFile, info, candidate) ||
			!matches(nativeSMBSetupFile, original, reviewed) || !authorized() {
			return unknown
		}
		if err := unix.Renameat2(parent, nativeSMBSetupFile, parent, smbLegacyMigrationFile, unix.RENAME_EXCHANGE); err != nil {
			return unknown
		}
		if dir.Sync() != nil || !matches(nativeSMBSetupFile, info, candidate) ||
			!matches(smbLegacyMigrationFile, original, reviewed) {
			return unknown
		}
		return nil
	}
	if info, e := m.app.Lstat(smbLegacyMigrationFile); e == nil {
		// Never overwrite the pre-existing name. Only the exact staged
		// counterpart can be reused after this NEW confirmed review.
		if !matches(smbLegacyMigrationFile, info, candidate) {
			return bad
		}
		return exchange(info)
	} else if !os.IsNotExist(e) {
		return bad
	}
	proc, e := os.Open("/proc/self/fd")
	if e != nil {
		return bad
	}
	defer proc.Close()
	var fs unix.Statfs_t
	if unix.Fstatfs(int(proc.Fd()), &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return bad
	}
	fd, e := unix.Openat(parent, ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if e != nil {
		return bad
	}
	stage := os.NewFile(uintptr(fd), "smb-staged-dedicated")
	defer stage.Close()
	n, e := stage.Write(candidate)
	info, se := stage.Stat()
	sm, me := dlnaMountID(stage)
	if e != nil || n != len(candidate) || stage.Sync() != nil || se != nil || me != nil || sm != m.appMount ||
		!info.Mode().IsRegular() || info.Mode().Perm() != 0600 || !localDescriptorACL(stage) {
		return bad
	}
	uid, owned := localOwner(info)
	var held, ref unix.Stat_t
	fdName := strconv.Itoa(fd)
	if !owned || uid != uint64(os.Geteuid()) || unix.Fstat(fd, &held) != nil || held.Nlink != 0 ||
		unix.Fstatat(int(proc.Fd()), fdName, &ref, 0) != nil || ref.Dev != held.Dev || ref.Ino != held.Ino ||
		!matches(nativeSMBSetupFile, original, reviewed) || !authorized() {
		return bad
	}
	e = unix.Linkat(int(proc.Fd()), fdName, parent, smbLegacyMigrationFile, unix.AT_SYMLINK_FOLLOW)
	if e != nil {
		if errors.Is(e, unix.EEXIST) {
			return bad
		}
		return unknown
	}
	return exchange(info)
}
