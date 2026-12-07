//go:build !linux

package core

import "os"

func checkMountedFolderRoot(string, string) (os.FileInfo, error) {
	return nil, fail("folders_media_mount_unavailable")
}
