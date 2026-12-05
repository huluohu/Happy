//go:build linux

package server

import (
	"golang.org/x/sys/unix"
	"testing"
)

// Independently classify the actual fixture filesystem. Do not accept a generic
// unavailable result: on these named filesystems the real probe must observe.
func capacityFixtureExpectation(t *testing.T, directory string) (string, string) {
	t.Helper()
	var fs unix.Statfs_t
	if err := unix.Statfs(directory, &fs); err != nil {
		t.Fatal(err)
	}
	switch fs.Type {
	case 0xef53, 0x9123683e, 0x58465342, 0x01021994, 0x794c7630:
		return "observed", ""
	default:
		return "unsupported", "filesystem_unsupported"
	}
}
