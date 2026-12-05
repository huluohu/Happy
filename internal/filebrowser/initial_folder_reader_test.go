package filebrowser_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"reflect"
	"strings"
	"testing"

	fb "happy.local/happy/internal/filebrowser"
	ft "happy.local/happy/internal/filebrowser/filebrowsertest"
)

func TestInitialOnlyFolderV3Reader(t *testing.T) {
	owner, epoch, media := strings.Repeat("a", 64), strings.Repeat("b", 64), "mi-"+strings.Repeat("c", 32)
	raw := []byte(fmt.Sprintf(`{"schema":3,"binding":{"ownerId":%q,"ownerEpoch":%q,"storeId":%q,"mediaIncarnation":%q},"generation":1,"catalogVersion":0,"current":{"files":[],"stages":[],"intents":[],"receipts":[]},"namespace":{"root":{"id":"root","revision":1},"folders":[],"placements":[]}}`, owner, epoch, testStoreID, media))
	repl := func(old, after string) []byte {
		t.Helper()
		if !bytes.Contains(raw, []byte(old)) {
			t.Fatalf("missing fixture fragment: %s", old)
		}
		return bytes.Replace(raw, []byte(old), []byte(after), 1)
	}
	different := func(raw []byte, owner, epoch, store, media string, orphans bool, want bool) {
		t.Helper()
		blobs := map[fb.BlobID][]byte{}
		if orphans {
			blobs["b-00000000000000000000000000000001"] = []byte("outside empty frame")
		}
		a := ft.NewStorage(image(raw), blobs)
		before, beforeBlobs := a.Snapshot()
		got, e := fb.InspectInitialFolderV3Fixture(context.Background(), a, owner, epoch, store, media)
		if want {
			if e != nil || !got.Empty || got.Fingerprint != sha256.Sum256(raw) || got.Unresolved != 0 {
				t.Fatalf("initial owned inspection: %+v %v", got, e)
			}
		} else if e == nil || got != (fb.Inspection{}) {
			t.Fatalf("invalid initial frame yielded classification: %+v %v", got, e)
		}
		for _, call := range a.Calls() {
			if call != ft.PointLoad && call != ft.PointScan {
				t.Fatalf("unexpected native inventory operation: %s", call)
			}
		}
		after, afterBlobs := a.Snapshot()
		if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(beforeBlobs, afterBlobs) {
			t.Fatal("inspection changed inventory")
		}
	}
	t.Run("canonical", func(t *testing.T) { different(raw, owner, epoch, testStoreID, media, false, true) })
	for name, bad := range map[string][]byte{
		"v2":                      repl(`"schema":3`, `"schema":2`),
		"late empty":              repl(`"generation":1`, `"generation":2`),
		"nonzero catalog":         repl(`"catalogVersion":0`, `"catalogVersion":1`),
		"changed root":            repl(`"id":"root"`, `"id":"other"`),
		"stale root":              repl(`"revision":1`, `"revision":2`),
		"missing namespace child": repl(`,"placements":[]`, ``),
		"null stages":             repl(`"stages":[]`, `"stages":null`),
		"duplicate generation":    repl(`"generation":1`, `"generation":1,"generation":1`),
		"different whitespace":    append(bytes.Clone(raw), '\n'),
		"noncanonical escape":     repl(`"id":"root"`, `"id":"\u0072oot"`),
		"folder":                  repl(`"folders":[]`, `"folders":[{}]`),
		"placement":               repl(`"placements":[]`, `"placements":[{}]`),
		"receipt":                 repl(`"receipts":[]`, `"receipts":[{}]`),
		"intent":                  repl(`"intents":[]`, `"intents":[{}]`),
		"stage":                   repl(`"stages":[]`, `"stages":[{}]`),
		"record or tombstone":     repl(`"files":[]`, `"files":[{}]`),
		"unsupported history":     repl(`"current":{`, `"history":[],"current":{`),
		"oversized":               bytes.Repeat([]byte{' '}, fb.MaxIndexBytes+1),
	} {
		t.Run(name, func(t *testing.T) { different(bad, owner, epoch, testStoreID, media, false, false) })
	}
	for _, x := range []struct {
		name, o, e, s, m string
		orphans          bool
	}{
		{"wrong owner", epoch, epoch, testStoreID, media, false},
		{"wrong epoch", owner, owner, testStoreID, media, false},
		{"wrong store", owner, epoch, "fs-" + strings.Repeat("a", 32), media, false},
		{"wrong media", owner, epoch, testStoreID, "mi-" + strings.Repeat("d", 32), false},
		{"malformed media", owner, epoch, testStoreID, "x", false},
		{"foreign blob", owner, epoch, testStoreID, media, true},
	} {
		t.Run(x.name, func(t *testing.T) { different(raw, x.o, x.e, x.s, x.m, x.orphans, false) })
	}
	badBinding := ft.NewStorage(image(raw), nil)
	if _, e := fb.InspectInitialFolderV3Fixture(context.Background(), badBinding, owner, epoch, testStoreID, "invalid"); e == nil || len(badBinding.Calls()) != 0 {
		t.Fatal("malformed independently expected binding reached storage")
	}
	if _, e := fb.Inspect(context.Background(), ft.NewStorage(image(raw), nil), testStoreID); e == nil {
		t.Fatal("public legacy inspector adopted new format")
	}
}
