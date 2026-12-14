//go:build linux

package core

import (
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const retainRegistrationStage = true

// Scan only names on the held state directory. A leftover, even a dangling
// link or an exact copy of an approved binding, is never ours to adopt or
// remove. During publication the caller separately checks the one retained
// stage's inode and content. Bound both memory and work under the state lock.
func (c *LocalIdentity) folderRegistrationStagesClear(allowed string) bool {
	dir, err := siteOpen(c.root, ".")
	if err != nil {
		return false
	}
	defer dir.Close()
	if info, e := dir.Stat(); e != nil || !os.SameFile(c.directoryInfo, info) {
		return false
	}
	return scanFolderEnrollmentNames(dir, func(name string) bool {
		return name == allowed || !strings.HasPrefix(name, folderRegistrationPrefix)
	})
}

func scanFolderEnrollmentNames(dir *os.File, accept func(string) bool) bool {
	remaining := 65536
	for {
		names, e := dir.Readdirnames(64)
		remaining -= len(names)
		if remaining < 0 {
			return false
		}
		for _, name := range names {
			if !accept(name) {
				return false
			}
		}
		if e != nil || len(names) == 0 {
			return e == io.EOF
		}
	}
}

// Move within the already held state directory. A hard-link followed by
// unlink risks stranding two names after a crash; never fall back to it.
func (c *LocalIdentity) placeFolderRegistration(tmp string, retained *os.File) (bool, error) {
	if !strings.HasPrefix(tmp, folderRegistrationPrefix) || filepath.Base(tmp) != tmp || retained == nil {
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
