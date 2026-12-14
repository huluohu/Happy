package filebrowser

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
)

// InspectEnrolledFileOrigin returns just the reviewed folder and one committed
// item. The caller holds the existing registration and native storage lock.
// Unlike a normal reopen, it never starts a worker or retires an upload stage.
func InspectEnrolledFileOrigin(ctx context.Context, storage ReadStorage, b FolderBinding, a Access, folder FolderRecord, name, digest string, size int64) (FolderListing, error) {
	fail := func() (FolderListing, error) { return FolderListing{}, failure("files_storage_unavailable") }
	if storage == nil || size < 1 || size > MaxFileBytes || !lowerHex(digest, 64) ||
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
		_, _ = h.Write(buf[:count])
		if e == io.EOF {
			break
		}
		if e != nil || count == 0 {
			return fail()
		}
	}
	if total != size || hex.EncodeToString(h.Sum(nil)) != digest || r.Verify() != nil ||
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
