package filebrowser

import (
	"context"
	"crypto/sha256"
	"sort"
)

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

// InspectColdMountedMedia verifies an independently approved closed V9 frame
// and every byte it names using a descriptor-bound read-only store. It never
// opens a mutable FolderMedia, recovers a stage or issues a launch grant.
func InspectColdMountedMedia(ctx context.Context, storage ReadStorage, b FolderBinding, expected [32]byte) error {
	if ctx == nil || ctx.Err() != nil || storage == nil || expected == ([32]byte{}) ||
		!b.valid() || b.LargeMediaProfile != MountedFolderMediaProfile {
		return invalid()
	}
	im, err := storage.Load()
	if err != nil || !im.Identity.Present || len(im.Raw) > MaxIndexBytes ||
		im.Identity.SHA256 != expected || sha256.Sum256(im.Raw) != expected {
		return invalid()
	}
	v, err := folderFormat(b).decode(im.Raw, b.Store)
	if err != nil || len(v.image.Records) > 64 || len(v.image.Stages) != 0 ||
		len(v.image.Intents) != 0 || v.extension.unresolved {
		return invalid()
	}
	// Match the existing independently verified Docker V9 cold-pair bounds.
	var total int64
	for _, row := range v.image.Records {
		if row.Item.Bytes < 0 || row.Item.Bytes > 32<<20 || row.Item.Bytes > (124<<20)-total {
			return invalid()
		}
		total += row.Item.Bytes
	}
	_, err = inspectValidatedInventory(ctx, storage, im, v, nil, false)
	return err
}
