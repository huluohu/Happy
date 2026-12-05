package filebrowser_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	fb "happy.local/happy/internal/filebrowser"
	ft "happy.local/happy/internal/filebrowser/filebrowsertest"
)

const testStoreID = "fs-00000000000000000000000000000001"

func image(raw []byte) fb.Image {
	return fb.Image{Identity: fb.ImageIdentity{Present: true, SHA256: sha256.Sum256(raw)}, Raw: raw}
}
func initial(t *testing.T) []byte {
	t.Helper()
	raw, e := fb.InitialImage(testStoreID)
	if e != nil {
		t.Fatal(e)
	}
	return raw
}
func TestFileInitialImageAndValidation(t *testing.T) {
	raw := initial(t)
	want := `{"schema":1,"storeId":"fs-00000000000000000000000000000001","generation":1,"catalogVersion":0,"records":[],"stages":[],"intents":[],"receipts":[]}`
	if string(raw) != want {
		t.Fatalf("initial grammar: %s", raw)
	}
	if _, e := fb.ValidateImage(raw, testStoreID); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []string{"", "{}", strings.Replace(want, `"generation":1`, `"generation":0`, 1), strings.Replace(want, `"records":[]`, `"records":null`, 1), strings.Replace(want, `"schema":1`, `"schema":1,"schema":1`, 1), strings.Replace(want, `"schema":1`, `"Schema":1`, 1), strings.Replace(want, `"catalogVersion":0`, `"catalogVersion":9007199254740992`, 1), strings.Replace(want, `"stages":[]`, `"stages":[],"extra":0`, 1)} {
		if _, e := fb.ValidateImage([]byte(bad), testStoreID); e == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, e := fb.ValidateImage(raw, "fs-00000000000000000000000000000002"); e == nil {
		t.Fatal("wrong store accepted")
	}
}

func TestFileListPublicSchemaTwo(t *testing.T) {
	s, f, a := opened(t)
	before, _ := f.Snapshot()
	snapshot, err := s.List(a)
	if err != nil || snapshot.Schema != 2 {
		t.Fatalf("new reader of private schema1 must emit public schema2: %+v %v", snapshot, err)
	}
	if err = fb.DecodeExact(mustJSON(t, snapshot), &fb.Snapshot{}); err != nil {
		t.Fatal("emitted snapshot rejected", err)
	}
	after, _ := f.Snapshot()
	if !reflect.DeepEqual(before, after) {
		t.Fatal("list migrated private image")
	}
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func TestFileInspectIsReadOnly(t *testing.T) {
	f := ft.NewStorage(image(initial(t)), nil)
	before, blobs := f.Snapshot()
	for n := 0; n < 2; n++ {
		got, e := fb.Inspect(context.Background(), f, testStoreID)
		if e != nil || !got.Empty || got.Unresolved != 0 {
			t.Fatalf("inspection %+v %v", got, e)
		}
	}
	after, afterBlobs := f.Snapshot()
	if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(blobs, afterBlobs) {
		t.Fatal("inspection modified bytes")
	}
	for _, c := range f.Calls() {
		switch c {
		case ft.PointLoad, ft.PointScan, ft.PointOpenBlob, ft.PointVerifyBlob:
		default:
			t.Fatalf("write checkpoint %s", c)
		}
	}
	if f.OpenReaders() != 0 {
		t.Fatal("reader leak")
	}
	if _, e := f.Load(); e != nil {
		t.Fatal("borrowed storage closed")
	}
	for _, bad := range []fb.Image{{}, image(nil), {Identity: fb.ImageIdentity{Present: true}, Raw: initial(t)}} {
		if _, e := fb.Inspect(context.Background(), ft.NewStorage(bad, nil), testStoreID); e == nil {
			t.Fatal("invalid image accepted")
		}
	}
	orphan := ft.NewStorage(before, map[fb.BlobID][]byte{"b-00000000000000000000000000000001": {1}})
	if _, e := fb.Inspect(context.Background(), orphan, testStoreID); e == nil {
		t.Fatal("orphan accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := fb.Inspect(ctx, f, testStoreID); e == nil {
		t.Fatal("cancel ignored")
	}
	// A semantically empty later generation is not the initializer's exact image.
	var d map[string]any
	json.Unmarshal(before.Raw, &d)
	d["generation"] = float64(2)
	raw, _ := json.Marshal(d)
	got, e := fb.Inspect(context.Background(), ft.NewStorage(image(raw), nil), testStoreID)
	if e != nil || got.Empty {
		t.Fatalf("later image empty: %+v %v", got, e)
	}
}
