package filebrowser_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	fb "happy.local/happy/internal/filebrowser"
	ft "happy.local/happy/internal/filebrowser/filebrowsertest"
	"reflect"
	"strings"
	"testing"
)

func TestBoundNonemptyFolderReader(t *testing.T) {
	ctx := context.Background()
	s, store, a := opened(t)
	receipt := publish(t, s, a, "owned.txt", []byte("actual owned publication"), key(95))
	prior, blobs := store.Snapshot()
	var current struct {
		Records []struct {
			Owner string `json:"ownerId"`
			Epoch string `json:"ownerEpoch"`
		} `json:"records"`
	}
	if e := json.Unmarshal(prior.Raw, &current); e != nil || len(current.Records) != 1 {
		t.Fatal("genuine source")
	}
	binding := [4]string{current.Records[0].Owner, current.Records[0].Epoch, testStoreID, "mi-" + strings.Repeat("a", 32)}
	raw, inspect, e := fb.NewNonemptyFixture(prior.Raw, binding, sha256.Sum256([]byte("pinned separately observed management subject")))
	if e != nil {
		t.Fatal(e)
	}
	f := ft.NewStorage(image(raw), blobs)
	before, owned := f.Snapshot()
	root, e := inspect(ctx, f, "root")
	if e != nil || len(root.Folders) != 1 || len(root.Files) != 0 || root.Folders[0].Name != "Owned archive" {
		t.Fatal("root projection", e)
	}
	folder, e := inspect(ctx, f, root.Folders[0].ID)
	if e != nil || len(folder.Files) != 1 || folder.Files[0] != receipt.After || len(folder.Folders) != 0 {
		t.Fatal("owned folder view", e)
	}
	for _, tc := range []struct {
		name   string
		raw    []byte
		more   bool
		parent string
	}{
		{"modified outer even if structurally plausible", bytes.Replace(raw, []byte("Owned archive"), []byte("Other archive"), 1), false, "root"},
		{"unknown parent", raw, false, "d-" + strings.Repeat("9", 32)},
		{"orphan", raw, true, "root"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			extra := map[fb.BlobID][]byte{}
			for k, v := range blobs {
				extra[k] = v
			}
			if tc.more {
				extra[fb.BlobID("b-"+strings.Repeat("9", 32))] = []byte("ordinary unrelated bytes")
			}
			if v, e := inspect(ctx, ft.NewStorage(image(tc.raw), extra), tc.parent); e == nil || len(v.Files)+len(v.Folders) != 0 {
				t.Fatal("invalid candidate returned data")
			}
		})
	}
	for _, name := range []string{"folded collision", "noncanonical Unicode", "cycle", "wrong main", "foreign incarnation", "later generation", "pending", "changed receipt", "digest-only history"} {
		t.Run(name, func(t *testing.T) {
			other, read, e := fb.NewNonemptyFixture(prior.Raw, binding, sha256.Sum256([]byte("pinned separately observed management subject")), name)
			if e != nil {
				t.Fatal(e)
			}
			got, e := read(ctx, ft.NewStorage(image(other), blobs), "root")
			if e == nil || len(got.Files)+len(got.Folders) != 0 {
				t.Fatal("invalid exact-pinned source frame yielded view")
			}
		})
	}
	if _, e = fb.Inspect(ctx, f, testStoreID); e == nil {
		t.Fatal("default inspection selected folder reader")
	}
	after, retained := f.Snapshot()
	if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(owned, retained) {
		t.Fatal("read changed inventory")
	}
}
