package filebrowser

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"reflect"
	"sort"
)

type Inspection struct {
	Unresolved  int
	Fingerprint [32]byte
	Empty       bool
}
type inspected struct {
	result    Inspection
	validated ValidatedImage
	image     Image
	orphan    bool
}

func Inspect(ctx context.Context, storage ReadStorage, storeID string) (Inspection, error) {
	v, e := inspectWithIndexReader(ctx, storage, storeID, false, legacyPrivateIndexReader())
	return v.result, e
}

// privateIndexReader can interpret exact media and identify its format's
// canonical empty image. It has no publication or reservation callbacks.
type privateIndexReader struct {
	decode  func([]byte, string) (ValidatedImage, error)
	initial func(string) ([]byte, error)
}

func legacyPrivateIndexReader() privateIndexReader {
	return privateIndexReader{decode: ValidateImage, initial: InitialImage}
}

func inspectWithFormat(ctx context.Context, storage ReadStorage, storeID string, allowOrphans bool, format privateIndexFormat) (inspected, error) {
	if !format.complete() {
		return inspected{}, invalid()
	}
	return inspectWithIndexReader(ctx, storage, storeID, allowOrphans, privateIndexReader{decode: format.decode, initial: format.initial})
}

func inspectWithIndexReader(ctx context.Context, storage ReadStorage, storeID string, allowOrphans bool, reader privateIndexReader) (inspected, error) {
	fail := func() (inspected, error) { return inspected{}, invalid() }
	if storage == nil || ctx.Err() != nil || reader.decode == nil || reader.initial == nil {
		return fail()
	}
	im, e := storage.Load()
	if e != nil || !im.Identity.Present || len(im.Raw) > MaxIndexBytes || im.Identity.SHA256 != sha256.Sum256(im.Raw) {
		return fail()
	}
	v, e := reader.decode(im.Raw, storeID)
	if e != nil {
		return fail()
	}
	initial, e := reader.initial(storeID)
	if e != nil || len(initial) == 0 || len(initial) > MaxIndexBytes {
		return fail()
	}
	return inspectValidatedInventory(ctx, storage, im, v, initial, allowOrphans)
}

// Inventory, Blob custody and the final recheck use the exact outer image,
// not the codec's internal raw frame or an independently re-encoded image.
func inspectValidatedInventory(ctx context.Context, storage ReadStorage, im Image, v ValidatedImage, rawInitial []byte, allowOrphans bool) (inspected, error) {
	fail := func() (inspected, error) { return inspected{}, invalid() }
	inv, e := storage.Scan()
	if e != nil {
		return fail()
	}
	entries := map[string]Entry{}
	var observed int64
	orphan := false
	for _, entry := range inv.Entries {
		if entry.Kind != "file" || entry.Bytes < 0 {
			return fail()
		}
		if _, ok := entries[entry.Name]; ok {
			return fail()
		}
		entries[entry.Name] = entry
		if entry.Name != "index.json" {
			if entry.Bytes > MaxPayloadBytes-observed {
				return fail()
			}
			observed += entry.Bytes
		}
	}
	index, ok := entries["index.json"]
	if !ok || index.Bytes != int64(len(im.Raw)) || inv.PayloadBytes != observed {
		return fail()
	}
	delete(entries, "index.json")
	var charge int64
	readers := []BlobReader{}
	defer func() {
		for _, r := range readers {
			_ = r.Close()
		}
	}()
	verify := func(blob BlobID, size int64, digest *string, optional bool) error {
		entry, exists := entries[string(blob)]
		if !exists {
			if optional {
				charge += size
				return nil
			}
			return invalid()
		}
		delete(entries, string(blob))
		n := entry.Bytes
		if n < size {
			n = size
		}
		charge += n
		if charge > MaxPayloadBytes {
			return invalid()
		}
		if digest != nil && entry.Bytes != size || digest == nil && entry.Bytes > size {
			return invalid()
		}
		r, err := storage.OpenBlob(blob)
		if err != nil {
			return err
		}
		readers = append(readers, r)
		if err = r.Verify(); err != nil {
			return err
		}
		h := sha256.New()
		buf := make([]byte, CopyBufferBytes)
		var total int64
		for {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			n, e := r.Read(buf)
			if n > 0 {
				total += int64(n)
				if total > size {
					return invalid()
				}
				_, _ = h.Write(buf[:n])
			}
			if e == io.EOF {
				break
			}
			if e != nil {
				return e
			}
			if n == 0 {
				return io.ErrNoProgress
			}
		}
		if total != entry.Bytes || digest != nil && hex.EncodeToString(h.Sum(nil)) != *digest {
			return invalid()
		}
		if err = r.Verify(); err != nil {
			return err
		}
		return nil
	}
	for _, r := range v.image.Records {
		hash := r.Item.SHA256
		if verify(r.Blob, r.Item.Bytes, &hash, false) != nil {
			return fail()
		}
	}
	for _, st := range v.image.Stages {
		optional := st.Stage.Status == "reserved" || st.Stage.Status == "uploading" || st.Stage.Status == "discarding"
		if verify(st.Blob, st.Stage.Bytes, st.Stage.SHA256, optional) != nil {
			return fail()
		}
	}
	for _, entry := range entries {
		orphan = true
		if entry.Bytes > MaxPayloadBytes-charge {
			return fail()
		}
		charge += entry.Bytes
	}
	if orphan && !allowOrphans {
		return fail()
	}
	if ctx.Err() != nil {
		return fail()
	}
	again, e := storage.Load()
	if e != nil || again.Identity != im.Identity || !bytes.Equal(again.Raw, im.Raw) {
		return fail()
	}
	after, e := storage.Scan()
	if e != nil {
		return fail()
	}
	sort.Slice(inv.Entries, func(i, j int) bool { return inv.Entries[i].Name < inv.Entries[j].Name })
	sort.Slice(after.Entries, func(i, j int) bool { return after.Entries[i].Name < after.Entries[j].Name })
	if !reflect.DeepEqual(inv, after) || ctx.Err() != nil {
		return fail()
	}
	for _, r := range readers {
		if r.Verify() != nil {
			return fail()
		}
	}
	for _, r := range readers {
		if r.Close() != nil {
			return fail()
		}
	}
	unresolved := len(v.image.Intents)
	if v.extension.unresolved {
		unresolved++
	}
	return inspected{Inspection{unresolved, im.Identity.SHA256, bytes.Equal(im.Raw, rawInitial) && len(inv.Entries) == 1}, v, im, orphan}, nil
}

// checkRuntimeInventory checks continuity immediately before a metadata write.
// Concurrent upload bytes may grow only inside their declared reservation;
// immutable references and every unrecognized entry remain fail-closed. It uses
// the same private records as Inspect, without hashing a changing upload.
func checkRuntimeInventory(storage ReadStorage, previous ImageIdentity, d *diskImage) error {
	im, e := storage.Load()
	if e != nil || im.Identity != previous || !im.Identity.Present || sha256.Sum256(im.Raw) != previous.SHA256 {
		return invalid()
	}
	inv, e := storage.Scan()
	if e != nil {
		return e
	}
	entries := map[string]Entry{}
	var observed int64
	for _, entry := range inv.Entries {
		if entry.Kind != "file" || entry.Bytes < 0 {
			return invalid()
		}
		if _, ok := entries[entry.Name]; ok {
			return invalid()
		}
		entries[entry.Name] = entry
		if entry.Name != "index.json" {
			if entry.Bytes > MaxPayloadBytes-observed {
				return invalid()
			}
			observed += entry.Bytes
		}
	}
	index, ok := entries["index.json"]
	if !ok || index.Bytes != int64(len(im.Raw)) || inv.PayloadBytes != observed {
		return invalid()
	}
	delete(entries, "index.json")
	var charge int64
	for _, r := range d.Records {
		entry, ok := entries[string(r.Blob)]
		if !ok || entry.Bytes != r.Item.Bytes {
			return invalid()
		}
		delete(entries, string(r.Blob))
		charge += entry.Bytes
	}
	for _, st := range d.Stages {
		entry, exists := entries[string(st.Blob)]
		if st.Stage.Status == "ready" && (!exists || entry.Bytes != st.Stage.Bytes) {
			return invalid()
		}
		if exists && entry.Bytes > st.Stage.Bytes {
			return invalid()
		}
		delete(entries, string(st.Blob))
		charge += st.Stage.Bytes
	}
	if len(entries) != 0 || charge > MaxPayloadBytes {
		return invalid()
	}
	return nil
}
