//go:build linux

package native

import (
	"errors"
	"os"
	"path"
	"strings"

	"golang.org/x/sys/unix"
)

type exchangeDirectoryEndpoint struct {
	Parent      *os.File
	Name        string
	ParentID    ObjectIdentity
	DirectoryID ObjectIdentity
}

type recoveryExchangeResult string

const (
	recoveryExchangeApplied        recoveryExchangeResult = "exchanged"
	recoveryExchangeAlreadyApplied recoveryExchangeResult = "already-exchanged"
)

// exchangeRecoveryDirectories is solely the Linux cutover primitive. Its
// eventual caller must hold the stopped service and operation locks, verify
// both application trees, and already have a durable intent pinning both
// endpoints. It never changes ownership, starts a service, or follows paths
// outside the held parent descriptors.
func exchangeRecoveryDirectories(left, right exchangeDirectoryEndpoint) (recoveryExchangeResult, error) {
	bad := errors.New("recovery_exchange_identity_unverified")
	safe := func(e exchangeDirectoryEndpoint) bool {
		return e.Parent != nil && e.ParentID.Kind == "directory" && e.DirectoryID.Kind == "directory" &&
			e.ParentID.Inode != 0 && e.DirectoryID.Inode != 0 && e.Name != "" && e.Name != "." &&
			e.Name != ".." && path.Base(e.Name) == e.Name && !strings.ContainsAny(e.Name, "\x00\\")
	}
	if !safe(left) || !safe(right) || sameObject(left.DirectoryID, right.DirectoryID) ||
		(sameObject(left.ParentID, right.ParentID) && left.Name == right.Name) {
		return "", bad
	}
	lp, rp := int(left.Parent.Fd()), int(right.Parent.Fd())

	observe := func(e exchangeDirectoryEndpoint, parent int) (ObjectIdentity, uint64, error) {
		var zero ObjectIdentity
		identity, err := linuxIdentity(parent)
		if err != nil || !sameObject(identity, e.ParentID) {
			return zero, 0, bad
		}
		mount, err := linuxMount(parent)
		if err != nil {
			return zero, 0, err
		}
		fd, err := unix.Openat(parent, e.Name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return zero, 0, err
		}
		defer unix.Close(fd)
		child, err := linuxIdentity(fd)
		if err != nil || child.Kind != "directory" || child.Device != identity.Device {
			return zero, 0, bad
		}
		childMount, err := linuxMount(fd)
		if err != nil || childMount != mount {
			return zero, 0, errors.New("recovery_exchange_mount_crossing")
		}
		var named unix.Stat_t
		err = unix.Fstatat(parent, e.Name, &named, unix.AT_SYMLINK_NOFOLLOW)
		if err != nil || uint64(named.Dev) != child.Device || named.Ino != child.Inode {
			return zero, 0, bad
		}
		return child, mount, nil
	}
	orientation := func() (bool, error) {
		a, aMount, ae := observe(left, lp)
		b, bMount, be := observe(right, rp)
		if err := errors.Join(ae, be); err != nil {
			return false, err
		}
		if aMount != bMount || a.Device != b.Device {
			return false, errors.New("recovery_exchange_mount_crossing")
		}
		return recoveryDirectoryOrientation(left.DirectoryID, right.DirectoryID, a, b)
	}

	already, err := orientation()
	if err != nil {
		return "", err
	}
	result := recoveryExchangeAlreadyApplied
	if !already {
		if err := unix.Renameat2(lp, left.Name, rp, right.Name, unix.RENAME_EXCHANGE); err != nil {
			swapped, observeErr := orientation()
			if observeErr != nil || swapped {
				return "", uncertainOutcome(errors.Join(err, observeErr))
			}
			return "", err
		}
		result = recoveryExchangeApplied
	}
	if err := errors.Join(unix.Fsync(lp), unix.Fsync(rp)); err != nil {
		return "", uncertainOutcome(err)
	}
	if swapped, err := orientation(); err != nil || !swapped {
		return "", uncertainOutcome(errors.Join(bad, err))
	}
	return result, nil
}
