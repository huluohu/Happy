//go:build linux

package core

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const retainRegistrationStage = true

// Move within the already held state directory. A hard-link followed by
// unlink risks stranding two names after a crash; never fall back to it.
func (c *LocalIdentity) placeFolderRegistration(tmp string, retained *os.File) (bool, error) {
	if !strings.HasPrefix(tmp, ".folders-enrollment-") || filepath.Base(tmp) != tmp || retained == nil {
		return false, fail("local_file_unsafe")
	}
	dir, err := siteOpen(c.root, ".")
	if err != nil {
		return false, err
	}
	defer dir.Close()
	root, de := dir.Stat()
	current, ce := c.root.Lstat(tmp)
	held, he := retained.Stat()
	if de != nil || !os.SameFile(c.directoryInfo, root) || ce != nil || he != nil || !os.SameFile(current, held) || !localPrivateFile(retained, held) || !c.folderRegistrationLeaseHeld() {
		return false, fail("local_custody_changed")
	}
	fd := int(dir.Fd())
	if err = unix.Renameat2(fd, tmp, fd, ownedFolderRegistrationName, unix.RENAME_NOREPLACE); err != nil {
		return false, err
	}
	return true, nil
}
