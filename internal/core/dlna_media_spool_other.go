//go:build !linux

package core

func openDLNAMountedSpool(folder *enrolledFolderAccess) (dlnaMountedSpool, error) {
	if folder.binding.MediaRoot == "" {
		return nil, nil
	}
	return nil, fail("dlna_media_space_unavailable")
}
