package filebrowser_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"reflect"
	"testing"

	fb "happy.local/happy/internal/filebrowser"
	ft "happy.local/happy/internal/filebrowser/filebrowsertest"
)

func TestPrivateIndexFormatSeam(t *testing.T) {
	ctx := context.Background()
	raw := initial(t)
	wrapped := fb.WrappedTestMedia(raw)
	adapter := ft.NewStorage(image(wrapped), nil)
	counters := new(fb.SeamTestCounters)
	in, e := fb.InspectWithSeamTestCodec(ctx, adapter, testStoreID, counters)
	if e != nil || !in.Empty || in.Fingerprint != sha256.Sum256(wrapped) {
		t.Fatalf("explicit codec inspection must use exact outer custody: %+v %v", in, e)
	}
	if counters.Encode.Load() != 0 || counters.Reserve.Load() != 0 || counters.Decode.Load() != 1 {
		t.Fatal("read-only format invoked a writer or retried decode")
	}
	if _, e := fb.Inspect(ctx, adapter, testStoreID); e == nil {
		t.Fatal("default inspection accepted private test representation")
	}
	before, blobs := adapter.Snapshot()
	if defaultStore, e := fb.Open(adapter, testStoreID); e == nil {
		defaultStore.Close()
		t.Fatal("default Open selected alt format")
	}
	after, retained := adapter.Snapshot()
	if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(blobs, retained) {
		t.Fatal("default refusal wrote data")
	}
	s, e := fb.OpenWithSeamTestCodec(adapter, testStoreID, counters)
	if e != nil {
		t.Fatal(e)
	}
	owner := access("owner", "epoch", "old-session")
	body := []byte("unchanged bounded synthetic bytes")
	receipt := publish(t, s, owner, "owned.bin", body, key(92))
	current, e := s.List(owner)
	if e != nil || current.Schema != 2 || len(current.Items) != 1 || !reflect.DeepEqual(current.Items[0], receipt.After) {
		t.Fatalf("public List changed: %+v %v", current, e)
	}
	newer, stored := adapter.Snapshot()
	if _, e := fb.ValidateImage(newer.Raw, testStoreID); e == nil {
		t.Fatal("legacy decode accepted explicit alternate bytes")
	}
	if counters.Decode.Load() < 2 || counters.Encode.Load() == 0 || counters.Reserve.Load() == 0 {
		t.Fatal("open/inspect/commit/reserve did not share one selected codec")
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	copyAdapter := ft.NewStorage(newer, stored)
	s, e = fb.OpenWithSeamTestCodec(copyAdapter, testStoreID, counters)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	fresh := access("owner", "epoch", "next-session")
	var downloaded bytes.Buffer
	req := fb.DownloadRequest{FileID: receipt.FileID, Revision: receipt.After.Revision, SHA256: receipt.After.SHA256}
	if e = s.Download(ctx, fresh, req, &downloaded); e != nil || !bytes.Equal(downloaded.Bytes(), body) {
		t.Fatalf("exact download after reopen: %v", e)
	}
	again, e := s.Receipt(fresh, receipt.PlanID)
	if e != nil || !reflect.DeepEqual(receipt, again) {
		t.Fatalf("original receipt changed: %v", e)
	}
	native := ft.NewStorage(image(raw), nil)
	legacy, e := fb.Inspect(ctx, native, testStoreID)
	if e != nil || !legacy.Empty || legacy.Fingerprint != sha256.Sum256(raw) {
		t.Fatal("legacy inspection changed")
	}
	forbidden := bytes.Replace(raw, []byte(`"schema":1`), []byte(`"schema":3`), 1)
	n := ft.NewStorage(image(forbidden), nil)
	if _, e := fb.Inspect(ctx, n, testStoreID); e == nil {
		t.Fatal("schema3 inspection activated")
	}
	if h, e := fb.Open(n, testStoreID); e == nil {
		h.Close()
		t.Fatal("schema3 Open activated")
	}
}

func TestPrivateIndexFormatEmptySuccessAndInitialErrors(t *testing.T) {
	makeStore := func(t *testing.T) (*fb.Store, *ft.Storage, *fb.SeamTestCounters) {
		t.Helper()
		storage := ft.NewStorage(image(fb.WrappedTestMedia(initial(t))), nil)
		counters := new(fb.SeamTestCounters)
		s, err := fb.OpenWithSeamTestCodec(storage, testStoreID, counters)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		return s, storage, counters
	}
	t.Run("empty encode does not commit", func(t *testing.T) {
		s, storage, c := makeStore(t)
		c.EmptyEncodeAt.Store(c.Encode.Load() + 1)
		before, blobs := storage.Snapshot()
		if _, err := s.Reserve(access("owner", "epoch", "session"), "owned.bin", 1); fb.ErrorCode(err) != "files_capacity" {
			t.Fatalf("empty media admitted: %v", err)
		}
		after, retained := storage.Snapshot()
		if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(blobs, retained) {
			t.Fatal("empty image reached Commit")
		}
	})
	t.Run("empty reserve never admits", func(t *testing.T) {
		s, storage, c := makeStore(t)
		a := access("owner", "epoch", "session")
		stage := upload(t, s, a, "owned.bin", []byte("fixture"))
		c.EmptyReserve.Store(true)
		before, blobs := storage.Snapshot()
		if _, err := s.Preview(a, fb.Mutation{Operation: "publish", StageID: stage.ID, Version: 0}); fb.ErrorCode(err) != "files_capacity" {
			t.Fatalf("empty reserve admitted: %v", err)
		}
		after, retained := storage.Snapshot()
		if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(blobs, retained) {
			t.Fatal("empty reservation changed custody")
		}
	})
	t.Run("empty postintent terminal is fenced", func(t *testing.T) {
		s, storage, c := makeStore(t)
		a := access("owner", "epoch", "session")
		stage := upload(t, s, a, "owned.bin", []byte("fixture"))
		plan, err := s.Preview(a, fb.Mutation{Operation: "publish", StageID: stage.ID, Version: 0})
		if err != nil {
			t.Fatal(err)
		}
		c.EmptyEncodeAt.Store(c.Encode.Load() + 2)
		if _, err = s.Execute(a, plan.ID, key(93)); fb.ErrorCode(err) != "files_storage_uncertain" {
			t.Fatalf("terminal not fenced: %v", err)
		}
		if blocked, _ := s.AuthorityState(); !blocked {
			t.Fatal("healthy writable Store after admitted failure")
		}
		im, _ := storage.Snapshot()
		inspection, e := fb.InspectWithSeamTestCodec(context.Background(), storage, testStoreID, c)
		if e != nil || len(im.Raw) == 0 || inspection.Unresolved != 1 {
			t.Fatalf("original durable intent did not survive: %+v %v", inspection, e)
		}
		original, e := s.Receipt(a, plan.ID)
		if e != nil || original.PlanID != plan.ID || original.Status != "unknown" {
			t.Fatalf("original uncertain receipt changed: %v %+v", e, original)
		}
	})
	t.Run("initial callback error refuses open and inspect", func(t *testing.T) {
		adapter := ft.NewStorage(image(fb.WrappedTestMedia(initial(t))), nil)
		c := new(fb.SeamTestCounters)
		c.FailInitial.Store(true)
		before, blobs := adapter.Snapshot()
		for i := 0; i < 2; i++ {
			if _, err := fb.InspectWithSeamTestCodec(context.Background(), adapter, testStoreID, c); err == nil {
				t.Fatal("invalid initial codec inspected")
			}
			if s, e := fb.OpenWithSeamTestCodec(adapter, testStoreID, c); e == nil {
				s.Close()
				t.Fatal("invalid initial codec opened")
			}
		}
		after, retained := adapter.Snapshot()
		if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(blobs, retained) {
			t.Fatal("invalid initial codec changed custody")
		}
	})
}
