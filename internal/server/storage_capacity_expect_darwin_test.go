//go:build darwin && !ios

package server

import (
	"testing"

	"golang.org/x/sys/unix"
)

func capacityFixtureExpectation(t *testing.T, directory string) (string, string) {
	t.Helper()
	var fs unix.Statfs_t
	if err := unix.Statfs(directory, &fs); err != nil {
		t.Fatal(err)
	}
	if string(fs.Fstypename[:5]) == "apfs\x00" && fs.Flags&unix.MNT_LOCAL != 0 {
		return "observed", ""
	}
	return "unsupported", "filesystem_unsupported"
}
