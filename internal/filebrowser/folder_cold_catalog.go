package filebrowser

import "sort"

// ColdMountedMediaBlob identifies only bytes to verify in a private backup.
// It is not object authority or a native filesystem path.
type ColdMountedMediaBlob struct {
	ID     BlobID `json:"id"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// ColdEnrolledFolderCatalog checks an existing read-only index against
// its separately enrolled binding. It does not hash or back up user files.
func ColdEnrolledFolderCatalog(raw []byte, b FolderBinding) ([]ColdMountedMediaBlob, error) {
	if !b.valid() {
		return nil, invalid()
	}
	image, err := folderFormat(b).decode(raw, b.Store)
	if err != nil || len(image.image.Stages) != 0 {
		return nil, invalid()
	}
	out := make([]ColdMountedMediaBlob, 0, len(image.image.Records))
	for _, row := range image.image.Records {
		out = append(out, ColdMountedMediaBlob{ID: row.Blob, Bytes: row.Item.Bytes, SHA256: row.Item.SHA256})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// ColdMountedMediaCatalog returns a detached, read-only content receipt for a
// trusted application-enrollment binding. It never opens storage or repairs a
// staged/uncertain product operation.
func ColdMountedMediaCatalog(raw []byte, b FolderBinding) ([]ColdMountedMediaBlob, error) {
	if !b.valid() || b.LargeMediaProfile != MountedFolderMediaProfile {
		return nil, invalid()
	}
	return ColdEnrolledFolderCatalog(raw, b)
}
