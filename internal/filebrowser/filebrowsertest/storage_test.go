package filebrowsertest_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	fb "happy.local/happy/internal/filebrowser"
	ft "happy.local/happy/internal/filebrowser/filebrowsertest"
)

var blobID = fb.BlobID("b-" + strings.Repeat("1", 32))

func image(raw string) fb.Image {
	return fb.Image{Identity: fb.ImageIdentity{Present: true, SHA256: sha256.Sum256([]byte(raw))}, Raw: []byte(raw)}
}
func requireReached(t *testing.T, b *ft.Barrier) {
	t.Helper()
	select {
	case <-b.Reached:
	case <-time.After(5 * time.Second):
		t.Fatal("barrier not reached")
	}
}
func TestFakeStoragePresenceAndFailurePhases(t *testing.T) {
	t.Run("absent-vs-empty", func(t *testing.T) {
		a := ft.NewStorage(fb.Image{}, nil)
		v, e := a.Load()
		if e != nil || v.Identity != (fb.ImageIdentity{}) || v.Raw != nil {
			t.Fatalf("absent %#v %v", v, e)
		}
		s := ft.NewStorage(image(""), nil)
		v, e = s.Load()
		if e != nil || !v.Identity.Present || v.Identity.SHA256 != sha256.Sum256(nil) || v.Raw == nil {
			t.Fatalf("present-empty %#v %v", v, e)
		}
		if r, e := s.Commit(fb.ImageIdentity{}, []byte("new")); e == nil || r.Durable || r.MayHavePublished {
			t.Fatal("present-empty overwritten as absence")
		}
	})
	injected := errors.New("synthetic injected fault")
	for _, point := range []ft.Point{ft.PointFirstCreate, ft.PointIndexWrite, ft.PointIndexSync, ft.PointIndexClose, ft.PointDirectorySync} {
		t.Run("first/"+string(point), func(t *testing.T) {
			s := ft.NewStorage(fb.Image{}, nil)
			s.FailOnce(point, injected)
			r, e := s.Commit(fb.ImageIdentity{}, []byte("next"))
			if !errors.Is(e, injected) || r.Durable || r.MayHavePublished != (point != ft.PointFirstCreate) {
				t.Fatalf("result %#v %v", r, e)
			}
			v, _ := s.Snapshot()
			switch point {
			case ft.PointFirstCreate:
				if v.Identity.Present || v.Raw != nil {
					t.Fatal("failed creation published")
				}
			case ft.PointIndexWrite:
				if !v.Identity.Present || len(v.Raw) != 0 || v.Identity.SHA256 != sha256.Sum256(nil) {
					t.Fatal("exclusive empty file lost")
				}
			default:
				if string(v.Raw) != "next" {
					t.Fatal("visible first image lost")
				}
			}
			if _, e = s.Commit(fb.ImageIdentity{}, []byte("retry")); e == nil {
				t.Fatal("first capability restored after failure")
			}
			reopened := s.Reopen()
			if _, e = reopened.Commit(fb.ImageIdentity{}, []byte("retry")); e == nil {
				t.Fatal("reopen restored initial capability")
			}
			got, _ := reopened.Load()
			if !reflect.DeepEqual(v, got) {
				t.Fatal("reopen altered retained first image")
			}
		})
	}
	for _, point := range []ft.Point{ft.PointIndexWrite, ft.PointIndexSync, ft.PointIndexClose, ft.PointBeforeRename, ft.PointAfterRename, ft.PointDirectorySync} {
		t.Run("replace/"+string(point), func(t *testing.T) {
			old := image("old")
			s := ft.NewStorage(old, nil)
			s.FailOnce(point, injected)
			r, e := s.Commit(old.Identity, []byte("new"))
			visible := point == ft.PointAfterRename || point == ft.PointDirectorySync
			if !errors.Is(e, injected) || r.Durable || r.MayHavePublished != visible {
				t.Fatalf("result %#v %v", r, e)
			}
			v, _ := s.Snapshot()
			want := "old"
			if visible {
				want = "new"
			}
			if string(v.Raw) != want || v.Identity.SHA256 != sha256.Sum256([]byte(want)) {
				t.Fatalf("visible=%q", v.Raw)
			}
			got, e := s.Reopen().Load()
			if e != nil || !reflect.DeepEqual(v, got) {
				t.Fatal("reopen changed publication outcome")
			}
			r, e = s.Commit(v.Identity, []byte("later"))
			if e != nil || !r.Durable || !r.MayHavePublished {
				t.Fatal("FailOnce repeated", r, e)
			}
		})
	}
	t.Run("continuity-and-bound", func(t *testing.T) {
		s := ft.NewStorage(image("old"), nil)
		if _, e := s.Commit(image("other").Identity, []byte("new")); e == nil {
			t.Fatal("stale identity accepted")
		}
		if _, e := s.Commit(image("old").Identity, bytes.Repeat([]byte("x"), 2097153)); e == nil {
			t.Fatal("oversized image accepted")
		}
		v, _ := s.Snapshot()
		if string(v.Raw) != "old" {
			t.Fatal("failed check changed image")
		}
	})
	t.Run("successful-first-checkpoint-order", func(t *testing.T) {
		s := ft.NewStorage(fb.Image{}, nil)
		r, e := s.Commit(fb.ImageIdentity{}, []byte("first"))
		if e != nil || !r.Durable || !r.MayHavePublished {
			t.Fatal(r, e)
		}
		want := []ft.Point{ft.PointFirstCreate, ft.PointIndexWrite, ft.PointIndexSync, ft.PointIndexClose, ft.PointDirectorySync}
		if !reflect.DeepEqual(s.Calls(), want) {
			t.Fatalf("calls %v", s.Calls())
		}
		if _, e = s.Commit(fb.ImageIdentity{}, nil); e == nil {
			t.Fatal("first create repeated")
		}
	})
}
func TestFakeStorageBarrierReopenAndDetachedCopies(t *testing.T) {
	input := image("old")
	payload := []byte{0, 255, '<', 's', 'v', 'g', '>'}
	blobs := map[fb.BlobID][]byte{blobID: payload}
	s := ft.NewStorage(input, blobs)
	input.Raw[0] = 'X'
	payload[0] = 9
	delete(blobs, blobID)
	v, e := s.Load()
	if e != nil || string(v.Raw) != "old" {
		t.Fatal("constructor aliases image")
	}
	v.Raw[0] = 'X'
	saved, bs := s.Snapshot()
	if string(saved.Raw) != "old" || bs[blobID][0] != 0 {
		t.Fatal("snapshot input alias")
	}
	saved.Raw[0] = 'X'
	bs[blobID][0] = 9
	delete(bs, blobID)
	saved, bs = s.Snapshot()
	if string(saved.Raw) != "old" || bs[blobID][0] != 0 {
		t.Fatal("snapshot output alias")
	}
	b := s.Pause(ft.PointAfterRename)
	done := make(chan error, 1)
	next := []byte("new")
	go func() { _, e := s.Commit(saved.Identity, next); done <- e }()
	requireReached(t, b)
	visible, _ := s.Snapshot()
	if string(visible.Raw) != "new" {
		t.Fatal("after_rename barrier precedes visibility")
	}
	next[0] = 'X'
	reopened := s.Reopen()
	if _, e = reopened.Load(); e != nil {
		t.Fatal(e)
	}
	b.Release()
	b.Release()
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	visible, _ = s.Snapshot()
	if string(visible.Raw) != "new" {
		t.Fatal("commit aliases next bytes")
	}
	calls := s.Calls()
	calls[0] = "changed"
	if s.Calls()[0] == "changed" {
		t.Fatal("Calls alias")
	}
	if e := s.Close(); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Load(); e == nil {
		t.Fatal("closed handle read")
	}
	if _, e = reopened.Load(); e != nil {
		t.Fatal("reopen shares closed flag")
	}
	reopened.FailOnce(ft.PointLoad, errors.New("once"))
	if _, e = reopened.Load(); e == nil {
		t.Fatal("failure missing")
	}
	again := reopened.Reopen()
	if _, e = again.Load(); e != nil {
		t.Fatal("failure survived reopen")
	}
	if len(again.Calls()) != 1 {
		t.Fatal("process call log survived reopen")
	}
	t.Run("before-effect-pause", func(t *testing.T) {
		s := ft.NewStorage(image("old"), nil)
		b := s.Pause(ft.PointBeforeRename)
		done := make(chan error, 1)
		go func() { _, e := s.Commit(image("old").Identity, []byte("new")); done <- e }()
		requireReached(t, b)
		v, _ := s.Snapshot()
		if string(v.Raw) != "old" {
			t.Fatal("rename happened before barrier")
		}
		b.Release()
		if e := <-done; e != nil {
			t.Fatal(e)
		}
		if _, e := s.Commit(image("new").Identity, []byte("later")); e != nil {
			t.Fatal("Pause was not one-shot", e)
		}
	})
}
func TestFakeStorageBlobLifecycle(t *testing.T) {
	s := ft.NewStorage(image("index"), nil)
	for _, id := range []fb.BlobID{"../x", "b-A" + fb.BlobID(strings.Repeat("0", 31)), "f-" + fb.BlobID(strings.Repeat("0", 32))} {
		if _, e := s.CreateBlob(id); e == nil {
			t.Fatalf("unsafe BlobID accepted %s", id)
		}
	}
	w, e := s.CreateBlob(blobID)
	if e != nil {
		t.Fatal(e)
	}
	data := []byte{0, 255, '<', 'h', 't', 'm', 'l', '>'}
	if n, e := w.Write(data); e != nil || n != len(data) {
		t.Fatal(n, e)
	}
	if e = w.Verify(); e != nil {
		t.Fatal(e)
	}
	if e = w.Sync(); e != nil {
		t.Fatal(e)
	}
	if e = w.Close(); e != nil {
		t.Fatal(e)
	}
	if _, e = w.Write([]byte("again")); e == nil {
		t.Fatal("closed writer write")
	}
	if _, e = s.CreateBlob(blobID); e == nil {
		t.Fatal("duplicate blob overwrite")
	}
	r, e := s.OpenBlob(blobID)
	if e != nil {
		t.Fatal(e)
	}
	if s.OpenReaders() != 1 {
		t.Fatal("reader accounting")
	}
	got, e := io.ReadAll(r)
	if e != nil || !bytes.Equal(got, data) {
		t.Fatal(got, e)
	}
	if _, e = r.Seek(0, io.SeekStart); e != nil {
		t.Fatal(e)
	}
	if e = r.Verify(); e != nil {
		t.Fatal(e)
	}
	inventory, e := s.Scan()
	if e != nil || inventory.PayloadBytes != int64(len(data)) || len(inventory.Entries) != 2 {
		t.Fatalf("inventory %#v %v", inventory, e)
	}
	for _, entry := range inventory.Entries {
		if entry.Kind != "file" {
			t.Fatal("wrong ordinary entry kind")
		}
	}
	inventory.Entries[0].Name = "alias"
	again, _ := s.Scan()
	if again.Entries[0].Name == "alias" {
		t.Fatal("Scan aliases internal entries")
	}
	injected := errors.New("remove-sync")
	s.FailOnce(ft.PointRemoveSync, injected)
	if e = s.RemoveBlob(blobID); !errors.Is(e, injected) {
		t.Fatal(e)
	}
	_, blobs := s.Snapshot()
	if _, exists := blobs[blobID]; exists {
		t.Fatal("remove_sync restored unlinked blob")
	}
	if e = r.Verify(); e == nil {
		t.Fatal("reader missed unlinked reference")
	}
	if e = r.Close(); e != nil {
		t.Fatal(e)
	}
	if e = r.Close(); e != nil {
		t.Fatal(e)
	}
	if s.OpenReaders() != 0 {
		t.Fatal("reader leaked")
	}
	if _, e = r.Read(make([]byte, 1)); e == nil {
		t.Fatal("closed reader read")
	}
	if _, e = s.OpenBlob(blobID); e == nil {
		t.Fatal("unlinked blob reopened")
	}
	for _, point := range []ft.Point{ft.PointLoad, ft.PointScan, ft.PointOpenBlob, ft.PointVerifyBlob, ft.PointCreateBlob, ft.PointWriteBlob, ft.PointSyncBlob, ft.PointCloseBlob, ft.PointRemove} {
		t.Run(string(point), func(t *testing.T) {
			s := ft.NewStorage(image("index"), map[fb.BlobID][]byte{blobID: []byte("blob")})
			inj := fmt.Errorf("fault %s", point)
			var op func() error
			switch point {
			case ft.PointLoad:
				op = func() error { _, e := s.Load(); return e }
			case ft.PointScan:
				op = func() error { _, e := s.Scan(); return e }
			case ft.PointOpenBlob:
				op = func() error {
					r, e := s.OpenBlob(blobID)
					if r != nil {
						r.Close()
					}
					return e
				}
			case ft.PointVerifyBlob:
				r, _ := s.OpenBlob(blobID)
				defer r.Close()
				op = r.Verify
			case ft.PointCreateBlob:
				op = func() error { _, e := s.CreateBlob(fb.BlobID("b-" + strings.Repeat("2", 32))); return e }
			case ft.PointRemove:
				op = func() error { return s.RemoveBlob(blobID) }
			default:
				w, e := s.CreateBlob(fb.BlobID("b-" + strings.Repeat("2", 32)))
				if e != nil {
					t.Fatal(e)
				}
				switch point {
				case ft.PointWriteBlob:
					op = func() error { _, e := w.Write([]byte("x")); return e }
				case ft.PointSyncBlob:
					op = w.Sync
				case ft.PointCloseBlob:
					op = w.Close
				}
			}
			s.FailOnce(point, inj)
			if e := op(); !errors.Is(e, inj) {
				t.Fatalf("injected error lost: %v", e)
			}
			if e := op(); point == ft.PointCloseBlob {
				if !errors.Is(e, inj) {
					t.Fatalf("close did not preserve original failure: %v", e)
				}
			} else if e != nil {
				t.Fatalf("FailOnce persisted: %v", e)
			}
		})
	}
}
func TestFakeStorageConcurrentHandles(t *testing.T) {
	s := ft.NewStorage(image("old"), nil)
	other := s.Reopen()
	b := s.Pause(ft.PointBeforeRename)
	done := make(chan error, 1)
	go func() { _, e := s.Commit(image("old").Identity, []byte("one")); done <- e }()
	requireReached(t, b)
	if _, e := other.Commit(image("old").Identity, []byte("two")); e != nil {
		t.Fatal(e)
	}
	b.Release()
	if e := <-done; e == nil {
		t.Fatal("stale paused publication overwrote concurrent image")
	}
	v, _ := s.Load()
	if string(v.Raw) != "two" {
		t.Fatal("concurrent continuity lost")
	}
}

func TestFakeStorageBlobCloseDirectorySync(t *testing.T) {
	s := ft.NewStorage(image("index"), nil)
	w, e := s.CreateBlob(blobID)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = w.Write([]byte("sealed")); e != nil {
		t.Fatal(e)
	}
	if e = w.Sync(); e != nil {
		t.Fatal(e)
	}
	injected := errors.New("blob directory sync failed")
	s.FailOnce(ft.PointDirectorySync, injected)
	if e = w.Close(); !errors.Is(e, injected) {
		t.Fatalf("Close must own final blob directory sync: %v", e)
	}
	_, blobs := s.Reopen().Snapshot()
	if string(blobs[blobID]) != "sealed" {
		t.Fatal("sync failure erased visible blob")
	}
	if _, e = w.Write([]byte("retry")); e == nil {
		t.Fatal("directory failure reopened closed writer")
	}
	before := s.Calls()
	if e = w.Close(); !errors.Is(e, injected) {
		t.Fatal("repeated Close lost original failure", e)
	}
	if !reflect.DeepEqual(before, s.Calls()) {
		t.Fatal("Close retried failed directory sync")
	}
}

func TestFakeStorageBlobCloseFailureIsOneShot(t *testing.T) {
	for _, point := range []ft.Point{ft.PointCloseBlob, ft.PointDirectorySync} {
		t.Run(string(point), func(t *testing.T) {
			s := ft.NewStorage(image("index"), nil)
			w, e := s.CreateBlob(blobID)
			if e != nil {
				t.Fatal(e)
			}
			w.Write([]byte("retained"))
			w.Sync()
			injected := errors.New("close failure")
			s.FailOnce(point, injected)
			if e = w.Close(); !errors.Is(e, injected) {
				t.Fatal(e)
			}
			before := s.Calls()
			for i := 0; i < 2; i++ {
				if e = w.Close(); !errors.Is(e, injected) {
					t.Fatal("repeated close hid failure", e)
				}
			}
			if !reflect.DeepEqual(before, s.Calls()) {
				t.Fatal("repeated close reran effects")
			}
			if _, e = w.Write([]byte("again")); e == nil {
				t.Fatal("failed Close left writer usable")
			}
			if e = w.Sync(); e == nil {
				t.Fatal("failed Close left writer syncable")
			}
			if e = w.Verify(); e == nil {
				t.Fatal("failed Close left writer verifiable")
			}
			_, blobs := s.Reopen().Snapshot()
			if string(blobs[blobID]) != "retained" {
				t.Fatal("failed close lost bytes")
			}
		})
	}
	t.Run("successful-order", func(t *testing.T) {
		s := ft.NewStorage(image("index"), nil)
		w, e := s.CreateBlob(blobID)
		if e != nil {
			t.Fatal(e)
		}
		w.Write([]byte("x"))
		if e = w.Verify(); e != nil {
			t.Fatal(e)
		}
		w.Sync()
		if e = w.Close(); e != nil {
			t.Fatal(e)
		}
		want := []ft.Point{ft.PointCreateBlob, ft.PointWriteBlob, ft.PointVerifyBlob, ft.PointSyncBlob, ft.PointCloseBlob, ft.PointDirectorySync}
		if !reflect.DeepEqual(s.Calls(), want) {
			t.Fatalf("order %v", s.Calls())
		}
		if e = w.Verify(); e == nil {
			t.Fatal("closed writer verified")
		}
	})
	t.Run("reader-release-after-storage-close", func(t *testing.T) {
		s := ft.NewStorage(image("index"), map[fb.BlobID][]byte{blobID: []byte("x")})
		r, e := s.OpenBlob(blobID)
		if e != nil {
			t.Fatal(e)
		}
		s.Close()
		if e = r.Verify(); e == nil {
			t.Fatal("reader verified after storage close")
		}
		if e = r.Close(); e != nil {
			t.Fatal(e)
		}
		if s.OpenReaders() != 0 {
			t.Fatal("reader leaked after storage close")
		}
	})
}

func TestFakeStorageFirstAttemptValidationConsumesCapability(t *testing.T) {
	for _, c := range []struct {
		name     string
		previous fb.ImageIdentity
		next     []byte
	}{
		{"oversized", fb.ImageIdentity{}, bytes.Repeat([]byte("x"), 2097153)},
		{"nonzero-absent-checksum", fb.ImageIdentity{SHA256: sha256.Sum256([]byte("not-absent"))}, []byte("next")},
		{"expected-present", image("not-there").Identity, []byte("next")},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := ft.NewStorage(fb.Image{}, nil)
			r, e := s.Commit(c.previous, c.next)
			if e == nil || r.Durable || r.MayHavePublished {
				t.Fatal("invalid first attempt admitted", r, e)
			}
			v, _ := s.Snapshot()
			if v.Identity.Present || v.Raw != nil {
				t.Fatal("invalid attempt created bytes")
			}
			if _, e = s.Commit(fb.ImageIdentity{}, []byte("retry")); e == nil {
				t.Fatal("failed first attempt restored capability")
			}
			if _, e = s.Reopen().Commit(fb.ImageIdentity{}, []byte("retry")); e == nil {
				t.Fatal("reopen restored capability")
			}
		})
	}
}
func TestFakeStorageVisibilityBarriers(t *testing.T) {
	for _, point := range []ft.Point{ft.PointFirstCreate, ft.PointIndexWrite, ft.PointIndexSync, ft.PointDirectorySync} {
		t.Run("first/"+string(point), func(t *testing.T) {
			s := ft.NewStorage(fb.Image{}, nil)
			b := s.Pause(point)
			done := make(chan error, 1)
			go func() { _, e := s.Commit(fb.ImageIdentity{}, []byte("new")); done <- e }()
			requireReached(t, b)
			v, _ := s.Snapshot()
			switch point {
			case ft.PointFirstCreate:
				if v.Identity.Present {
					t.Fatal("creation happened before checkpoint")
				}
			case ft.PointIndexWrite:
				if !v.Identity.Present || len(v.Raw) != 0 {
					t.Fatal("exclusive creation not retained before write")
				}
			default:
				if string(v.Raw) != "new" {
					t.Fatal("directory/sync checkpoint before visibility")
				}
			}
			b.Release()
			if e := <-done; e != nil {
				t.Fatal(e)
			}
		})
	}
	for _, point := range []ft.Point{ft.PointRemove, ft.PointRemoveSync} {
		t.Run(string(point), func(t *testing.T) {
			s := ft.NewStorage(image("index"), map[fb.BlobID][]byte{blobID: []byte("held")})
			b := s.Pause(point)
			done := make(chan error, 1)
			go func() { done <- s.RemoveBlob(blobID) }()
			requireReached(t, b)
			_, blobs := s.Snapshot()
			_, exists := blobs[blobID]
			if exists != (point == ft.PointRemove) {
				t.Fatal("unlink barrier on wrong side of effect")
			}
			b.Release()
			if e := <-done; e != nil {
				t.Fatal(e)
			}
		})
	}
	t.Run("close-does-not-join-pause", func(t *testing.T) {
		s := ft.NewStorage(image("old"), nil)
		b := s.Pause(ft.PointBeforeRename)
		done := make(chan error, 1)
		go func() { _, e := s.Commit(image("old").Identity, []byte("new")); done <- e }()
		requireReached(t, b)
		if e := s.Close(); e != nil {
			t.Fatal(e)
		}
		v, _ := s.Snapshot()
		if string(v.Raw) != "old" {
			t.Fatal("paused operation already published")
		}
		b.Release()
		if e := <-done; e == nil {
			t.Fatal("closed paused operation published")
		}
		v, _ = s.Reopen().Snapshot()
		if string(v.Raw) != "old" {
			t.Fatal("Close completed interrupted operation")
		}
	})
}
func TestFakeStorageBlobBoundsAndIdentity(t *testing.T) {
	s := ft.NewStorage(image("index"), nil)
	w, e := s.CreateBlob(blobID)
	if e != nil {
		t.Fatal(e)
	}
	data := bytes.Repeat([]byte{0, 255, '<', 's', 'v', 'g', '>', '\n'}, 16777216/7+1)[:16777216]
	if n, e := w.Write(data); n != len(data) || e != nil {
		t.Fatal("16MiB rejected", n, e)
	}
	if n, e := w.Write([]byte{1}); n != 0 || e == nil {
		t.Fatal("16MiB+1 accepted", n, e)
	}
	if e = w.Sync(); e != nil {
		t.Fatal(e)
	}
	if e = w.Close(); e != nil {
		t.Fatal(e)
	}
	r, e := s.OpenBlob(blobID)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	got, e := io.ReadAll(r)
	if e != nil || !bytes.Equal(got, data) {
		t.Fatal("binary synthetic bytes changed", e)
	}
	if e = s.RemoveBlob(blobID); e != nil {
		t.Fatal(e)
	}
	replacement, e := s.CreateBlob(blobID)
	if e != nil {
		t.Fatal(e)
	}
	replacement.Write(data)
	replacement.Sync()
	replacement.Close()
	if e = r.Verify(); e == nil {
		t.Fatal("same-byte named replacement escaped identity check")
	}
	fresh, e := s.OpenBlob(blobID)
	if e != nil {
		t.Fatal(e)
	}
	defer fresh.Close()
	if e = fresh.Verify(); e != nil {
		t.Fatal(e)
	}
}

func TestFakeStorageConstructorPreservesInconsistentInputs(t *testing.T) {
	// Such deliberate negative-test input is not certified native Storage output.
	initial := fb.Image{Identity: fb.ImageIdentity{Present: false, SHA256: sha256.Sum256([]byte("inconsistent"))}, Raw: []byte("retained-invalid-shape")}
	empty := fb.BlobID("b-" + strings.Repeat("3", 32))
	s := ft.NewStorage(initial, map[fb.BlobID][]byte{empty: nil})
	got, blobs := s.Snapshot()
	if !reflect.DeepEqual(got, initial) || blobs[empty] != nil {
		t.Fatal("constructor silently normalized its inputs", got, blobs)
	}
	initial.Raw[0] = 'X'
	again, _ := s.Reopen().Snapshot()
	if string(again.Raw) != "retained-invalid-shape" || again.Identity != got.Identity {
		t.Fatal("constructor/reopen repaired or aliased corrupted evidence")
	}
	present := fb.Image{Identity: fb.ImageIdentity{Present: true}, Raw: []byte("unmatched-hash")}
	got, _ = ft.NewStorage(present, nil).Snapshot()
	if !reflect.DeepEqual(got, present) {
		t.Fatal("constructor repaired present hash")
	}
}
