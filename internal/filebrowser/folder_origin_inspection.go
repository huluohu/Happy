package filebrowser

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
)

// InspectEnrolledFileOrigin returns just the reviewed folder and one committed
// item. The caller holds the existing registration and native storage lock.
// Unlike a normal reopen, it never starts a worker or retires an upload stage.
func InspectEnrolledFileOrigin(ctx context.Context, storage ReadStorage, b FolderBinding, a Access, folder FolderRecord, name, digest string, size int64) (FolderListing, error) {
	return inspectEnrolledFileOrigin(ctx, storage, b, a, folder, name, digest, "", size, false)
}

func inspectEnrolledFileOrigin(ctx context.Context, storage ReadStorage, b FolderBinding, a Access, folder FolderRecord, name, digest, providerSHA1 string, size int64, allowEmpty bool) (FolderListing, error) {
	fail := func() (FolderListing, error) { return FolderListing{}, failure("files_storage_unavailable") }
	if storage == nil || size < 0 || (size == 0 && providerSHA1 == "" && !allowEmpty) || size > MaxFileBytes || !lowerHex(digest, 64) ||
		!b.valid() || a == nil || ctx.Err() != nil || a.Check() != nil ||
		a.OwnerID() != b.Owner || a.IdentityEpoch() != b.Epoch ||
		a.SessionBinding() == "" || a.IdentityVersion() > MaxSafeInteger {
		return fail()
	}
	// Check the complete canonical index and inventory, but do not open
	// another file's payload or an unfinished upload for a one-file read.
	im, err := storage.Load()
	if err != nil || !im.Identity.Present || len(im.Raw) > MaxIndexBytes || sha256.Sum256(im.Raw) != im.Identity.SHA256 {
		return fail()
	}
	v, err := folderFormat(b).decode(im.Raw, b.Store)
	if err != nil || v.extension.unresolved || len(v.image.Intents) != 0 || checkRuntimeInventory(storage, im.Identity, &v.image) != nil {
		return fail()
	}
	var n folderNamespace
	if json.Unmarshal(v.extension.payload, &n) != nil || n.Binding != b {
		return fail()
	}
	parent := dirNodeID(folder.ID)
	node, ok := n.Nodes[parent]
	if !ok || node.Name != folder.Name || string(node.Parent) != folder.Parent {
		return fail()
	}
	var selected diskRecord
	for _, record := range v.image.Records {
		item := record.Item
		if item.Name != name || item.Trashed || n.Files[item.ID] != parent {
			continue
		}
		if selected.Blob != "" || record.Owner != b.Owner || record.Epoch != b.Epoch ||
			item.Bytes != size || item.SHA256 != digest || item.Revision == 0 {
			return fail()
		}
		selected = record
	}
	if selected.Blob == "" || ctx.Err() != nil || a.Check() != nil {
		return fail()
	}
	r, err := storage.OpenBlob(selected.Blob)
	if err != nil {
		return fail()
	}
	closed := false
	defer func() {
		if !closed {
			_ = r.Close()
		}
	}()
	if r.Verify() != nil {
		return fail()
	}
	h := sha256.New()
	content := io.Writer(h)
	// SHA-1 is the original 115 row's published content checksum, not
	// authority or a substitute for the committed local SHA-256.
	remoteHash := sha1.New()
	if providerSHA1 != "" {
		content = io.MultiWriter(h, remoteHash)
	}
	buf := make([]byte, CopyBufferBytes)
	defer clear(buf)
	var total int64
	for {
		if ctx.Err() != nil {
			return fail()
		}
		count, e := r.Read(buf)
		total += int64(count)
		if total > size {
			return fail()
		}
		_, _ = content.Write(buf[:count])
		if e == io.EOF {
			break
		}
		if e != nil || count == 0 {
			return fail()
		}
	}
	if total != size || hex.EncodeToString(h.Sum(nil)) != digest ||
		(providerSHA1 != "" && hex.EncodeToString(remoteHash.Sum(nil)) != providerSHA1) || r.Verify() != nil ||
		ctx.Err() != nil || a.Check() != nil || checkRuntimeInventory(storage, im.Identity, &v.image) != nil {
		return fail()
	}
	again, err := storage.Load()
	if err != nil || again.Identity != im.Identity || !bytes.Equal(again.Raw, v.raw) || r.Verify() != nil {
		return fail()
	}
	closed = true
	if r.Close() != nil || ctx.Err() != nil || a.Check() != nil {
		return fail()
	}
	return FolderListing{Current: folderRecord(parent, node), Items: []Item{selected.Item}}, nil
}

// InspectEnrolledImportCandidate checks one local candidate without opening a
// mutable store. Review must bind the original target before any payload read.
func InspectEnrolledImportCandidate(ctx context.Context, storage ReadStorage, b FolderBinding, a Access, parent, name, checksum string, size int64, review func(FolderListing) (bool, error)) (FolderListing, error) {
	return inspectEnrolledImportCandidate(ctx, storage, b, a, parent, name, checksum, size, nil, review)
}

// InspectEnrolledExactImportCandidate additionally requires the original
// terminal publication's generated object identity and strong digest. A
// zero item with no checksum only permits evaluating the read-only review,
// never opening a candidate blob.
func InspectEnrolledExactImportCandidate(ctx context.Context, storage ReadStorage, b FolderBinding, a Access, parent, checksum string, expected Item, review func(FolderListing) (bool, error)) (FolderListing, error) {
	return inspectEnrolledImportCandidate(ctx, storage, b, a, parent, expected.Name, checksum, expected.Bytes, &expected, review)
}

func inspectEnrolledImportCandidate(ctx context.Context, storage ReadStorage, b FolderBinding, a Access, parent, name, checksum string, size int64, expected *Item, review func(FolderListing) (bool, error)) (FolderListing, error) {
	fail := func() (FolderListing, error) { return FolderListing{}, failure("files_storage_unavailable") }
	reviewOnly := expected != nil && *expected == (Item{}) && checksum == ""
	if storage == nil || size < 0 || size > MaxFileBytes ||
		(!reviewOnly && !lowerHex(checksum, 40) && (expected == nil || checksum != "" || !lowerHex(expected.SHA256, 64))) || review == nil ||
		!b.valid() || a == nil || ctx.Err() != nil || a.Check() != nil ||
		a.OwnerID() != b.Owner || a.IdentityEpoch() != b.Epoch ||
		a.SessionBinding() == "" || a.IdentityVersion() > MaxSafeInteger {
		return fail()
	}
	im, err := storage.Load()
	if err != nil || !im.Identity.Present || len(im.Raw) > MaxIndexBytes || sha256.Sum256(im.Raw) != im.Identity.SHA256 {
		return fail()
	}
	v, err := folderFormat(b).decode(im.Raw, b.Store)
	if err != nil || v.extension.unresolved || len(v.image.Intents) != 0 || checkRuntimeInventory(storage, im.Identity, &v.image) != nil {
		return fail()
	}
	var n folderNamespace
	if json.Unmarshal(v.extension.payload, &n) != nil || n.Binding != b {
		return fail()
	}
	id := dirNodeID(parent)
	node, ok := n.Nodes[id]
	if !ok {
		return FolderListing{}, failure("files_not_found")
	}
	view := FolderListing{Current: folderRecord(id, node), Version: n.Version, Generation: v.image.Generation}
	verify, err := review(view)
	if err != nil {
		return FolderListing{}, err
	}
	if verify && reviewOnly {
		return fail()
	}
	if verify {
		for _, item := range folderItems(&v.image, n, id, false) {
			if item.Name != name || item.Bytes != size || item.Revision != 1 ||
				expected != nil && item != *expected {
				continue
			}
			exact, err := inspectEnrolledFileOrigin(ctx, storage, b, a, view.Current, name, item.SHA256, checksum, size, expected != nil)
			if err != nil || exact.Current != view.Current || len(exact.Items) != 1 || exact.Items[0] != item {
				return fail()
			}
			view.Items = exact.Items
			break
		}
	}
	current, err := storage.Load()
	if err != nil || current.Identity != im.Identity || !bytes.Equal(current.Raw, im.Raw) || ctx.Err() != nil || a.Check() != nil {
		return fail()
	}
	return view, nil
}
