//go:build !linux

package core

import "os"

func dsmCompareRoots(*os.File, string, MountedFolderMediaReviewScope, DSMRelocationInput, func() bool) (uint64, uint64, bool) {
	return 0, 0, false
}
