//go:build linux

package core

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"happy.local/happy/internal/identity"

	"golang.org/x/sys/unix"
)

const firstPolicyName = "password-policy.json"
const firstPolicyLimit = 4 << 20

// InstallFirstAccountPolicy publishes exactly one reviewed policy into a new
// private Linux application root. It does not create the state lock, enroll
// an account, touch user files or manage startup. The operator must keep the
// installation stopped and exclusively controlled throughout.
func InstallFirstAccountPolicy(source, pin, data, dataID string) error {
	refused := fail("first_password_policy_unavailable")
	unknown := fail("first_password_policy_unconfirmed")
	if os.Getuid() <= 0 || os.Getgid() <= 0 || os.Getuid() != os.Geteuid() || os.Getgid() != os.Getegid() ||
		filepath.Base(source) != firstPolicyName || source == data ||
		strings.HasPrefix(source, data+"/") || strings.HasPrefix(data, filepath.Dir(source)+"/") ||
		data == filepath.Dir(source) {
		return refused
	}
	for _, path := range []string{source, data} {
		canonical, err := filepath.EvalSymlinks(path)
		if err != nil || len(path) > 4096 || path == "/" || !filepath.IsAbs(path) || path != filepath.Clean(path) || path != canonical {
			return refused
		}
	}
	groups, err := os.Getgroups()
	if err != nil {
		return refused
	}
	for _, gid := range groups {
		if gid != os.Getegid() {
			return refused
		}
	}
	raw, err := readLocalPrivateInput(source, firstPolicyLimit)
	if err != nil {
		return refused
	}
	defer clear(raw)
	if fmt.Sprintf("%x", sha256.Sum256(raw)) != pin {
		return refused
	}
	if _, err := identity.ParsePasswordPolicy(raw); err != nil {
		return refused
	}

	root, err := openLocalPrivateInputRoot(data)
	if err != nil {
		return refused
	}
	defer root.Close()
	dir, err := root.Open(".")
	if err != nil {
		return refused
	}
	defer dir.Close()
	dfd := int(dir.Fd())
	if unix.Flock(dfd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return refused
	}
	// Reopen the *named* root with the same private ancestry rules each time,
	// compare both held descriptors to the independent device/inode/mount and
	// UID/GID tuple, and require the exact expected set of names.
	var tlsOriginal [2]unix.Stat_t
	tlsObserved := false
	current := func(published bool) bool {
		r, err := openLocalPrivateInputRoot(data)
		if err != nil {
			return false
		}
		defer r.Close()
		named, err := r.Open(".")
		if err != nil {
			return false
		}
		defer named.Close()
		if firstPolicyDataID(dir) != dataID || firstPolicyDataID(named) != dataID || dataID == "" {
			return false
		}
		// Permit a pre-provisioned private TLS pair without opening any
		// policy/state payload or reading even a byte of the TLS key.
		names, re := named.Readdirnames(4)
		if len(names) > 3 || (re != nil && re != io.EOF) {
			return false
		}
		var tls [2]unix.Stat_t
		policy := false
		for _, name := range names {
			var index int
			switch name {
			case firstPolicyName:
				policy = true
				continue
			case "management-tls.json":
				index = 0
			case "management-ca.pem":
				index = 1
			default:
				return false
			}
			f, err := siteOpen(r, name)
			if err != nil {
				return false
			}
			held, he := f.Stat()
			at, ae := r.Lstat(name)
			ok := he == nil && ae == nil && at.Mode()&os.ModeSymlink == 0 && os.SameFile(held, at) &&
				localPrivateFile(f, held) && unix.Fstat(int(f.Fd()), &tls[index]) == nil &&
				tls[index].Gid == uint32(os.Getegid()) && tls[index].Size > 0
			f.Close()
			if !ok {
				return false
			}
		}
		if policy != published || (tls[0].Ino == 0) != (tls[1].Ino == 0) {
			return false
		}
		if !tlsObserved {
			tlsOriginal, tlsObserved = tls, true
		}
		return tlsOriginal == tls
	}
	if !current(false) {
		return refused
	}
	fd, err := unix.Openat(dfd, ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if err != nil {
		return refused
	}
	staged := os.NewFile(uintptr(fd), "first-private-password-policy")
	defer staged.Close()
	n, err := staged.Write(raw)
	st, se := staged.Stat()
	if err != nil || n != len(raw) || se != nil || staged.Sync() != nil ||
		!st.Mode().IsRegular() || st.Mode().Perm() != 0600 || !localDescriptorACL(staged) {
		return refused
	}
	readback := make([]byte, len(raw))
	defer clear(readback)
	if n, err := staged.ReadAt(readback, 0); err != nil || n != len(raw) || !bytes.Equal(raw, readback) {
		return refused
	}
	// Publish our synced no-name inode once. This never replaces a file or
	// symlink and leaves no temporary name to clean up on failure.
	proc, err := os.Open("/proc/self/fd")
	if err != nil {
		return refused
	}
	defer proc.Close()
	pfd, name := int(proc.Fd()), strconv.Itoa(fd)
	var fs unix.Statfs_t
	var held, linked unix.Stat_t
	if unix.Fstatfs(pfd, &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC ||
		unix.Fstat(fd, &held) != nil || held.Nlink != 0 || held.Uid != uint32(os.Geteuid()) ||
		held.Gid != uint32(os.Getegid()) || held.Mode&07777 != 0600 || held.Size != int64(len(raw)) ||
		unix.Fstatat(pfd, name, &linked, 0) != nil || linked != held || !current(false) ||
		unix.Linkat(pfd, name, dfd, firstPolicyName, unix.AT_SYMLINK_FOLLOW) != nil {
		return refused
	}

	// Past publication, any error is an uncertain outcome. Preserve the file
	// even if fsync, root custody or delivery of the receipt cannot be proven.
	if staged.Sync() != nil || dir.Sync() != nil || !current(true) {
		return unknown
	}
	body, err := localRead(root, firstPolicyName, firstPolicyLimit)
	defer clear(body)
	got, ge := root.Lstat(firstPolicyName)
	if err != nil || ge != nil || !os.SameFile(st, got) || !bytes.Equal(raw, body) || !current(true) {
		return unknown
	}
	return nil
}

func firstPolicyDataID(dir *os.File) string {
	fd := int(dir.Fd())
	var st unix.Stat_t
	var mount unix.Statx_t
	var fs unix.Statfs_t
	if unix.Fstat(fd, &st) != nil || st.Mode&0177777 != unix.S_IFDIR|0700 ||
		st.Ino == 0 || st.Uid != uint32(os.Geteuid()) || st.Gid != uint32(os.Getegid()) ||
		unix.Fstatfs(fd, &fs) != nil || fs.Flags&unix.ST_RDONLY != 0 ||
		unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID, &mount) != nil ||
		mount.Mask&unix.STATX_MNT_ID == 0 || mount.Mnt_id == 0 || !localDescriptorACL(dir) {
		return ""
	}
	return fmt.Sprintf("%d:%d:%d:%d:%d", st.Dev, st.Ino, mount.Mnt_id, st.Uid, st.Gid)
}
