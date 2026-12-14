//go:build linux

package core

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// InspectFolderEnrollment observes names only, never the stage contents or
// any media. No result establishes custody of a library or authorizes a write.
func InspectFolderEnrollment(directory string) string {
	return inspectFolderEnrollment(directory, nil)
}

func sameEnrollmentEntry(a, b os.FileInfo) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	x, xok := a.Sys().(*syscall.Stat_t)
	y, yok := b.Sys().(*syscall.Stat_t)
	return xok && yok && os.SameFile(a, b) && x.Ctim == y.Ctim && a.Mode() == b.Mode() && a.Size() == b.Size() && x.Nlink == y.Nlink
}

type folderEnrollmentView struct {
	first, final os.FileInfo
	multiple     bool
}

func observeFolderEnrollment(root *os.Root, expected os.FileInfo) (folderEnrollmentView, bool) {
	var view folderEnrollmentView
	dir, e := siteOpen(root, ".")
	if e != nil {
		return view, false
	}
	defer dir.Close()
	if actual, e := dir.Stat(); e != nil || !sameEnrollmentEntry(expected, actual) {
		return view, false
	}
	ok := scanFolderEnrollmentNames(dir, func(name string) bool {
		if name != ownedFolderRegistrationName && !strings.HasPrefix(name, folderRegistrationPrefix) {
			return true
		}
		// Lstat on the single returned basename never follows a stage symlink.
		info, e := root.Lstat(name)
		if e != nil {
			return false
		}
		switch {
		case name == ownedFolderRegistrationName:
			view.final = info
		case view.first == nil:
			view.first = info
		default:
			view.multiple = true
		}
		return true
	})
	return view, ok
}

func inspectFolderEnrollment(directory string, between func()) string {
	const unknown = "unverified"
	const name = "state.json.lock"
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory || directory == "/" {
		return unknown
	}
	root, e := openLocalPrivateInputRoot(directory)
	if e != nil {
		return unknown
	}
	defer root.Close()
	if root.Name() != directory {
		return unknown
	}
	info, e := root.Stat(".")
	if e != nil {
		return unknown
	}
	// Do not call lockState: it creates an absent lock. An active writer or a
	// missing/unsafe lock makes even a negative observation inconclusive.
	lock, e := siteOpen(root, name)
	if e != nil {
		return unknown
	}
	defer lock.Close()
	held, e := lock.Stat()
	if e != nil || !localPrivateFile(lock, held) || unix.Flock(int(lock.Fd()), unix.LOCK_SH|unix.LOCK_NB) != nil {
		return unknown
	}
	first, ok := observeFolderEnrollment(root, info)
	if !ok {
		return unknown
	}
	if between != nil {
		between()
	}
	last, ok := observeFolderEnrollment(root, info)
	if !ok || first.multiple != last.multiple || !sameEnrollmentEntry(first.first, last.first) || !sameEnrollmentEntry(first.final, last.final) {
		return unknown
	}
	named, e := root.Lstat(name)
	if e != nil || !sameEnrollmentEntry(held, named) || !localPrivateFile(lock, named) {
		return unknown
	}
	current, e := os.Lstat(directory)
	if e != nil || !sameEnrollmentEntry(info, current) || localCheckAncestry(directory, false) != nil {
		return unknown
	}
	switch {
	case last.multiple || last.first != nil && last.final != nil:
		return "conflicting_stage"
	case last.first != nil:
		return "pending_stage_present"
	case last.final != nil:
		uid, ok := localOwner(last.final)
		if !ok || uid != uint64(os.Geteuid()) || !last.final.Mode().IsRegular() || last.final.Mode().Perm() != 0600 || !singleLink(last.final) {
			return unknown
		}
		return "registration_present"
	default:
		return "no_registration_observed"
	}
}
