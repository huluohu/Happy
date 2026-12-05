//go:build !linux && !darwin

package core

import "os"

func existingFolderReadLock(*os.Root) (*os.File, error) {
	return nil, fail("files_storage_unavailable")
}
