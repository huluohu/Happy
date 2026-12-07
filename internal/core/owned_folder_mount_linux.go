//go:build linux

package core

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Explicit storage must be a separate writable mount, not a directory that
// happens to exist on the application disk after the real mount disappears.
func checkMountedFolderRoot(stateDir, mediaRoot string) (os.FileInfo, error) {
	bad := func() (os.FileInfo, error) { return nil, fail("folders_media_mount_unavailable") }
	if !filepath.IsAbs(mediaRoot) || filepath.Clean(mediaRoot) != mediaRoot || mediaRoot == "/" || strings.ContainsAny(mediaRoot, "\\\x00\n\r\t") {
		return bad()
	}
	canonical, err := filepath.EvalSymlinks(mediaRoot)
	if err != nil || canonical != mediaRoot {
		return bad()
	}
	stateDir, err = filepath.EvalSymlinks(stateDir)
	if err != nil || localPathsOverlap(stateDir, mediaRoot) {
		return bad()
	}
	stateInfo, err := os.Stat(stateDir)
	before, e := os.Lstat(mediaRoot)
	if err != nil || e != nil || !privateFileDirectory(before) || os.SameFile(stateInfo, before) {
		return bad()
	}
	root, err := openLocalPrivateInputRoot(mediaRoot)
	if err != nil {
		return bad()
	}
	defer root.Close()
	dir, err := siteOpen(root, ".")
	if err != nil {
		return bad()
	}
	defer dir.Close()
	actual, err := dir.Stat()
	if err != nil || !os.SameFile(before, actual) || !localDescriptorACL(dir) {
		return bad()
	}
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return bad()
	}
	defer f.Close()
	if !ownedFolderWritableMount(f, mediaRoot) {
		return bad()
	}
	named, err := os.Lstat(mediaRoot)
	if err != nil || !privateFileDirectory(named) || !os.SameFile(actual, named) {
		return bad()
	}
	return named, nil
}

func localPathsOverlap(a, b string) bool {
	contains := func(root, path string) bool {
		rel, err := filepath.Rel(root, path)
		return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
	}
	return contains(a, b) || contains(b, a)
}

func ownedFolderWritableMount(r io.Reader, path string) bool {
	s := bufio.NewScanner(r)
	// Some container mountinfo lines include long overlay metadata.
	s.Buffer(make([]byte, 4096), 256<<10)
	encoded := strings.ReplaceAll(path, " ", `\040`)
	found := false
	for s.Scan() {
		line := strings.Fields(s.Text())
		if len(line) < 10 || line[4] != encoded {
			continue
		}
		if found {
			return false
		}
		hasRW := func(value string) bool {
			writable := false
			for _, opt := range strings.Split(value, ",") {
				if opt == "ro" {
					return false
				}
				writable = writable || opt == "rw"
			}
			return writable
		}
		gap := 6
		for gap < len(line) && line[gap] != "-" {
			gap++
		}
		if gap+3 != len(line)-1 || !hasRW(line[5]) || !hasRW(line[gap+3]) {
			return false
		}
		switch line[gap+1] {
		case "tmpfs", "ramfs", "devtmpfs", "proc", "sysfs":
			return false
		}
		found = true
	}
	return found && s.Err() == nil
}
