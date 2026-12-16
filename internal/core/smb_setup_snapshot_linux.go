//go:build linux

package core

import (
	"context"
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

type heldSMBDirectory struct {
	ctx   context.Context
	root  *os.File
	mount uint64
}

func (d heldSMBDirectory) open(name string, flags int) (*os.File, error) {
	bad := fail("smb_setup_custody_unavailable")
	if d.ctx == nil || d.ctx.Err() != nil || d.root == nil || d.mount == 0 ||
		filepath.IsAbs(name) || filepath.Clean(name) != name || name == ".." || strings.HasPrefix(name, "../") {
		return nil, bad
	}
	how := unix.OpenHow{
		Flags:   uint64(flags | unix.O_CLOEXEC | unix.O_NOFOLLOW),
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	}
	fd, err := unix.Openat2(int(d.root.Fd()), name, &how)
	if err != nil {
		return nil, bad
	} // unsupported kernel is not a weaker fallback
	f := os.NewFile(uintptr(fd), "smb-pinned-media-member")
	id, err := dlnaMountID(f)
	if err != nil || id != d.mount || d.ctx.Err() != nil {
		f.Close()
		return nil, bad
	}
	return f, nil
}

func (d heldSMBDirectory) directory(name string) (*os.File, error) {
	return d.open(name, unix.O_RDONLY|unix.O_DIRECTORY)
}
func (d heldSMBDirectory) stat(name string) (os.FileInfo, error) {
	f, err := d.open(name, unix.O_PATH)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.Stat()
}
func (d heldSMBDirectory) read(name string, limit int, expected os.FileInfo) ([]byte, error) {
	bad := fail("smb_setup_custody_unavailable")
	held, err := d.open(name, unix.O_PATH)
	if err != nil {
		return nil, bad
	}
	defer held.Close()
	before, err := held.Stat()
	if err != nil || !privateFileSame(expected, before) || !before.Mode().IsRegular() || before.Size() > int64(limit) {
		return nil, bad
	}
	// Reopen this held regular inode, not the name. Even transient
	// substitution must not open a special file or a different inode.
	f, err := reopenSMBHeldRegular(held, before, d.mount)
	if err != nil {
		return nil, bad
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	after, se := f.Stat()
	named, ne := d.stat(name)
	if err != nil || se != nil || ne != nil || int64(len(raw)) != before.Size() || len(raw) > limit ||
		!privateFileSame(before, after) || !privateFileSame(expected, named) || d.ctx.Err() != nil {
		clear(raw)
		return nil, bad
	}
	return raw, nil
}

func reopenSMBHeldRegular(held *os.File, before os.FileInfo, mount uint64) (*os.File, error) {
	bad := fail("smb_setup_custody_unavailable")
	proc, err := os.Open("/proc/self/fd")
	if err != nil {
		return nil, bad
	}
	defer proc.Close()
	pfd := int(proc.Fd())
	name := strconv.Itoa(int(held.Fd()))
	var fs unix.Statfs_t
	var exact, resolved unix.Stat_t
	if unix.Fstatfs(pfd, &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC ||
		unix.Fstat(int(held.Fd()), &exact) != nil || exact.Mode&unix.S_IFMT != unix.S_IFREG ||
		unix.Fstatat(pfd, name, &resolved, 0) != nil || resolved.Mode&unix.S_IFMT != unix.S_IFREG ||
		exact.Dev != resolved.Dev || exact.Ino != resolved.Ino {
		return nil, bad
	}
	fd, err := unix.Openat(pfd, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, bad
	}
	f := os.NewFile(uintptr(fd), "smb-pinned-regular")
	st, se := f.Stat()
	id, ie := dlnaMountID(f)
	if se != nil || ie != nil || id != mount || !privateFileSame(before, st) || !localPrivateFile(f, st) {
		f.Close()
		return nil, bad
	}
	return f, nil
}

func (c *smbSetupCredential) heldBytes() ([]byte, error) {
	bad := fail("smb_setup_custody_unavailable")
	before, err := c.file.Stat()
	if err != nil || !localPrivateFile(c.file, before) || before.Size() < 1 || before.Size() > 512 {
		return nil, bad
	}
	raw := make([]byte, int(before.Size()))
	n, e := c.file.ReadAt(raw, 0)
	after, se := c.file.Stat()
	if e != nil || se != nil || n != len(raw) || !privateFileSame(before, after) || sha256.Sum256(raw) != c.digest {
		clear(raw)
		return nil, bad
	}
	return raw, nil
}

func (c *smbSetupCredential) heldValue() (string, string, error) {
	raw, err := c.heldBytes()
	if err != nil {
		return "", "", err
	}
	defer clear(raw)
	return decodeSMBLocalCredential(raw)
}

func (c *nativeSMBSetupCustody) heldAccounts() ([]NativeSMBSavedAccount, error) {
	accounts := make([]NativeSMBSavedAccount, 0, len(c.readers)+1)
	seen := make(map[string]bool, len(c.readers)+1)
	bad := fail("smb_setup_custody_unavailable")
	add := func(credential *smbSetupCredential) bool {
		u, p, err := credential.heldValue()
		if err != nil || seen[u] {
			return false
		}
		accounts = append(accounts, NativeSMBSavedAccount{u, p})
		seen[u] = true
		return true
	}
	if !add(c.credential) {
		return nil, bad
	}
	for _, reader := range c.readers {
		if !add(reader) {
			clear(accounts)
			return nil, bad
		}
	}
	return accounts, nil
}

// snapshot uses only held media and credential witnesses. The caller must
// already own explicit, current saved-selection admission before startup.
func (c *nativeSMBSetupCustody) snapshot(ctx context.Context) ([]SMBDirectoryMember, []NativeSMBSavedAccount, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	bad := fail("smb_setup_custody_unavailable")
	if ctx == nil || ctx.Err() != nil || !c.currentLocked() {
		return nil, nil, bad
	}
	id, err := dlnaMountID(c.media)
	if err != nil || id == 0 {
		return nil, nil, bad
	}
	access := heldSMBDirectory{ctx, c.media, id}
	entries, err := readSMBDirectoryEntries(access.directory, access.stat, access.read, smbSetupMediaMarker)
	if err != nil {
		return nil, nil, bad
	}
	accounts, err := c.heldAccounts()
	if err != nil || ctx.Err() != nil || !c.currentLocked() {
		clearSMBDirectoryEntries(entries)
		clear(accounts)
		return nil, nil, bad
	}
	return entries, accounts, nil
}
