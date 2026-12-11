//go:build !linux

package core

import "os"

func checkMountedFolderRoot(string, string) (os.FileInfo, error) {
	return nil, fail("folders_media_mount_unavailable")
}

func ownedFolderNativeMediaPin(string, string) (func(*os.File) error, error) {
	return nil, fail("folders_media_mount_unavailable")
}

func (s *privateFileStorage) CheckMountedMediaRoom(int64) error {
	return fileError("files_storage_unavailable")
}

func (s *privateFileStorage) mountedMediaReviewScope() (MountedFolderMediaReviewScope, error) {
	return MountedFolderMediaReviewScope{}, fileError("files_storage_unavailable")
}

func (s *privateFileStorage) upgradeMediaReviewScope(string, string) (MountedFolderMediaReviewScope, error) {
	return MountedFolderMediaReviewScope{}, fileError("files_storage_unavailable")
}
