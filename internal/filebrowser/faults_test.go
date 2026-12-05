package filebrowser_test

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"runtime"
	"testing"
	"time"

	fb "happy.local/happy/internal/filebrowser"
	ft "happy.local/happy/internal/filebrowser/filebrowsertest"
)

func TestFileUploadFailureEvidence(t *testing.T) {
	for _, point := range []ft.Point{ft.PointCreateBlob, ft.PointWriteBlob, ft.PointSyncBlob, ft.PointCloseBlob, ft.PointVerifyBlob} {
		t.Run(string(point), func(t *testing.T) {
			s, f, a := opened(t)
			st, e := s.Reserve(a, "fault", 4)
			if e != nil {
				t.Fatal(e)
			}
			f.FailOnce(point, errors.New("private path must not leak"))
			if _, e = s.Upload(context.Background(), a, st.ID, bytes.NewReader([]byte("data"))); fb.ErrorCode(e) != "files_storage_uncertain" {
				t.Fatalf("failure classification %v", e)
			}
			snap, e := s.List(a)
			if e != nil || !snap.Blocked || len(snap.Stages) != 1 || snap.Stages[0].Status != "uploading" {
				t.Fatalf("failure evidence %+v %v", snap, e)
			}
			for _, call := range f.Calls() {
				if call == ft.PointRemove {
					t.Fatal("uncertain blob cleaned")
				}
			}
			if _, e = s.Upload(context.Background(), a, st.ID, bytes.NewReader([]byte("data"))); e == nil {
				t.Fatal("uncertain upload retried")
			}
		})
	}
}
func TestFileUploadLengthAndSingleUse(t *testing.T) {
	for _, raw := range [][]byte{[]byte("short"), []byte("toolong!")} {
		s, _, a := opened(t)
		st, e := s.Reserve(a, "size", 6)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = s.Upload(context.Background(), a, st.ID, bytes.NewReader(raw)); fb.ErrorCode(e) != "files_size" {
			t.Fatalf("size %d: %v", len(raw), e)
		}
		snap, e := s.List(a)
		if e != nil || len(snap.Stages) != 0 || snap.Blocked {
			t.Fatalf("known body error cleanup %+v %v", snap, e)
		}
		s.Close()
	}
	s, f, a := opened(t)
	st := upload(t, s, a, "once", nil)
	before, blobs := f.Snapshot()
	if _, e := s.Upload(context.Background(), a, st.ID, bytes.NewReader(nil)); fb.ErrorCode(e) != "files_conflict" {
		t.Fatalf("ready body retry %v", e)
	}
	after, b := f.Snapshot()
	if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(blobs, b) {
		t.Fatal("ready retry wrote storage")
	}
}
func TestFileIntentFailureWindows(t *testing.T) {
	for _, point := range []ft.Point{ft.PointIndexWrite, ft.PointIndexSync, ft.PointIndexClose, ft.PointBeforeRename, ft.PointAfterRename, ft.PointDirectorySync} {
		t.Run(string(point), func(t *testing.T) {
			s, f, a := opened(t)
			st := upload(t, s, a, "intent", []byte("data"))
			p, e := s.Preview(a, fb.Mutation{Operation: "publish", Version: 0, StageID: st.ID})
			if e != nil {
				t.Fatal(e)
			}
			f.FailOnce(point, errors.New("intent failure"))
			if _, e = s.Execute(a, p.ID, key(1)); fb.ErrorCode(e) != "files_storage_uncertain" {
				t.Fatalf("intent outcome %v", e)
			}
			r, e := s.Receipt(a, p.ID)
			if e != nil || r.Status != "unknown" {
				t.Fatalf("original in-process context %+v %v", r, e)
			}
			before, b := f.Snapshot()
			if _, e = s.Execute(a, p.ID, key(1)); e != nil {
				t.Fatal(e)
			}
			after, ab := f.Snapshot()
			if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(b, ab) {
				t.Fatal("unknown replay wrote")
			}
			s.Close()
			re, e := fb.Open(f.Reopen(), testStoreID)
			if e != nil {
				t.Fatal(e)
			}
			defer re.Close()
			r, e = re.Receipt(access("owner", "epoch", "new"), p.ID)
			if point == ft.PointAfterRename || point == ft.PointDirectorySync {
				if e != nil || r.Status != "unknown" {
					t.Fatalf("retained intent %+v %v", r, e)
				}
				if _, e = re.Reserve(access("owner", "epoch", "new"), "blocked", 0); fb.ErrorCode(e) != "files_storage_uncertain" {
					t.Fatalf("intent writes allowed %v", e)
				}
			} else if e == nil {
				t.Fatal("invented receipt from pre-intent image")
			}
		})
	}
}
func TestFileOrphanRetainedAndFenced(t *testing.T) {
	raw := initial(t)
	blob := fb.BlobID("b-00000000000000000000000000000001")
	f := ft.NewStorage(image(raw), map[fb.BlobID][]byte{blob: []byte("orphan")})
	s, e := fb.Open(f, testStoreID)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	a := access("owner", "epoch", "session")
	snap, e := s.List(a)
	if e != nil || !snap.Blocked || snap.Observation != "last_verified" {
		t.Fatalf("orphan state %+v %v", snap, e)
	}
	if _, e = s.Reserve(a, "new", 0); fb.ErrorCode(e) != "files_storage_uncertain" {
		t.Fatalf("orphan allowed writes %v", e)
	}
	_, b := f.Snapshot()
	if string(b[blob]) != "orphan" {
		t.Fatal("orphan deleted")
	}
}
func TestFileDownloadBeforeHeadersAndContinuity(t *testing.T) {
	s, f, a := opened(t)
	r := publish(t, s, a, "checked", []byte("data"), key(1))
	d := fb.DownloadRequest{FileID: r.FileID, Revision: 1, SHA256: r.After.SHA256}
	prepared, e := s.PrepareDownload(context.Background(), a, d)
	if e != nil {
		t.Fatal(e)
	}
	_, blobs := f.Snapshot()
	var id fb.BlobID
	for b := range blobs {
		id = b
	}
	other := f.Reopen()
	if e = other.RemoveBlob(id); e != nil {
		t.Fatal(e)
	}
	w, e := other.CreateBlob(id)
	if e != nil {
		t.Fatal(e)
	}
	w.Write([]byte("evil"))
	w.Sync()
	w.Close()
	var dst bytes.Buffer
	if _, e = prepared.WriteTo(&dst); fb.ErrorCode(e) != "files_storage_uncertain" || dst.Len() != 0 {
		t.Fatalf("replaced descriptor sent bytes %q %v", dst.Bytes(), e)
	}
	prepared.Close()
	if f.OpenReaders() != 0 {
		t.Fatal("replaced descriptor leaked")
	}
	if _, e = s.PrepareDownload(context.Background(), a, d); e == nil {
		t.Fatal("fence allowed new preparation")
	}
}
func TestFileInspectCancelledClosesReaders(t *testing.T) {
	s, f, a := opened(t)
	_ = upload(t, s, a, "cancelled-inspection", []byte("data"))
	bar := f.Pause(ft.PointVerifyBlob)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, e := fb.Inspect(ctx, f, testStoreID); done <- e }()
	reached(t, bar.Reached)
	cancel()
	bar.Release()
	if e := <-done; e == nil {
		t.Fatal("cancel ignored")
	}
	if f.OpenReaders() != 0 {
		t.Fatal("cancel reader leak")
	}
}
func TestFileInspectCountsOnlyAcceptedIntent(t *testing.T) {
	s, f, a := opened(t)
	st := upload(t, s, a, "intent-count", []byte("data"))
	p, e := s.Preview(a, fb.Mutation{Operation: "publish", Version: 0, StageID: st.ID})
	if e != nil {
		t.Fatal(e)
	}
	before, e := fb.Inspect(context.Background(), f, testStoreID)
	if e != nil || before.Unresolved != 0 {
		t.Fatalf("preview invented unresolved %+v %v", before, e)
	}
	bar := f.Pause(ft.PointDirectorySync)
	done := make(chan error, 1)
	go func() { _, e := s.Execute(a, p.ID, key(1)); done <- e }()
	reached(t, bar.Reached)
	retained, blobs := f.Snapshot()
	in, e := fb.Inspect(context.Background(), f, testStoreID)
	if e != nil || in.Unresolved != 1 || in.Empty {
		t.Fatalf("accepted intent count %+v %v", in, e)
	}
	after, b := f.Snapshot()
	if !reflect.DeepEqual(retained, after) || !reflect.DeepEqual(blobs, b) || f.OpenReaders() != 0 {
		t.Fatal("inspection changed admitted work")
	}
	bar.Release()
	if e = <-done; e != nil {
		t.Fatal(e)
	}
	final, e := fb.Inspect(context.Background(), f, testStoreID)
	if e != nil || final.Unresolved != 0 || final.Empty {
		t.Fatalf("terminal history counted unresolved %+v %v", final, e)
	}
}
func TestFileCloseWaitsForEnteredFilesystem(t *testing.T) {
	s, f, a := opened(t)
	st, e := s.Reserve(a, "close-sync", 1)
	if e != nil {
		t.Fatal(e)
	}
	bar := f.Pause(ft.PointSyncBlob)
	uploadDone := make(chan error, 1)
	go func() {
		_, e := s.Upload(context.Background(), a, st.ID, bytes.NewReader([]byte("x")))
		uploadDone <- e
	}()
	reached(t, bar.Reached)
	closeDone := make(chan error, 1)
	go func() { closeDone <- s.Close() }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := s.List(a); fb.ErrorCode(err) == "files_storage_unavailable" {
			break
		}
		if time.Now().After(deadline) {
			bar.Release()
			t.Fatal("Close did not enter cancellation")
		}
		runtime.Gosched()
	}
	a.Revoke()
	bar.Release()
	if e = <-uploadDone; e == nil {
		t.Fatal("closed upload advertised ready")
	}
	if e = <-closeDone; e != nil {
		t.Fatal(e)
	}
	retained, blobs := f.Snapshot()
	if len(blobs) != 1 || len(retained.Raw) == 0 {
		t.Fatal("close erased staging evidence")
	}
	for _, call := range f.Calls() {
		if call == ft.PointRemove {
			t.Fatal("close cleaned while filesystem outcome outstanding")
		}
	}
}
func TestFileDiscardRetainsQuotaThroughFinalIndexSync(t *testing.T) {
	s, f, a := opened(t)
	st := upload(t, s, a, "final-discard-sync", []byte("data"))
	first := f.Pause(ft.PointDirectorySync)
	done := make(chan error, 1)
	go func() { done <- s.CancelStage(a, st.ID) }()
	reached(t, first.Reached)
	last := f.Pause(ft.PointDirectorySync)
	first.Release()
	reached(t, last.Reached)
	snap, e := s.List(a)
	if e != nil || len(snap.Stages) != 1 || snap.Stages[0].Status != "discarding" || snap.Stages[0].SHA256 == nil {
		last.Release()
		t.Fatalf("reservation/hash released before final sync %+v %v", snap, e)
	}
	last.Release()
	if e = <-done; e != nil {
		t.Fatal(e)
	}
	snap, e = s.List(a)
	if e != nil || len(snap.Stages) != 0 {
		t.Fatalf("durable discard did not release %+v %v", snap, e)
	}
}
func TestFileUnavailableStartupNeverReturnsEmpty(t *testing.T) {
	for _, raw := range [][]byte{nil, {}, []byte("{\"schema\":1"), []byte("{}")} {
		if s, e := fb.Open(ft.NewStorage(image(raw), nil), testStoreID); e == nil || s != nil {
			t.Fatal("invalid index opened as empty")
		}
	}
	if s, e := fb.Open(ft.NewStorage(fb.Image{}, nil), testStoreID); e == nil || s != nil {
		t.Fatal("absent index initialized")
	}
}
func TestFileNewOrphanFencesBeforeWrite(t *testing.T) {
	s, f, a := opened(t)
	other := f.Reopen()
	w, e := other.CreateBlob("b-ffffffffffffffffffffffffffffffff")
	if e != nil {
		t.Fatal(e)
	}
	w.Write([]byte("orphan"))
	w.Sync()
	w.Close()
	before, blobs := f.Snapshot()
	if _, e = s.Reserve(a, "must-not-write", 0); fb.ErrorCode(e) != "files_storage_uncertain" {
		t.Fatalf("new orphan not detected at write boundary: %v", e)
	}
	after, b := f.Snapshot()
	if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(blobs, b) {
		t.Fatal("orphan admission changed evidence")
	}
	snap, e := s.List(a)
	if e != nil || !snap.Blocked {
		t.Fatalf("orphan not fenced %+v %v", snap, e)
	}
}
func TestFileConcurrentStorageFenceStopsAcceptedPublication(t *testing.T) {
	s, f, a := opened(t)
	r := publish(t, s, a, "active", []byte("data"), key(1))
	other := access("other", "epoch", "other")
	st, e := s.Reserve(other, "failing-upload", 1)
	if e != nil {
		t.Fatal(e)
	}
	body := newHeldReader()
	defer body.Close()
	up := make(chan error, 1)
	go func() { _, e := s.Upload(context.Background(), other, st.ID, body); up <- e }()
	reached(t, body.entered)
	p, e := s.Preview(a, fb.Mutation{Operation: "trash", Version: 1, FileID: r.FileID, Revision: 1})
	if e != nil {
		t.Fatal(e)
	}
	bar := f.Pause(ft.PointOpenBlob)
	done := make(chan error, 1)
	go func() { _, e := s.Execute(a, p.ID, key(2)); done <- e }()
	reached(t, bar.Reached)
	f.FailOnce(ft.PointWriteBlob, errors.New("concurrent storage fault"))
	if _, e = body.writer.Write([]byte("x")); e != nil {
		t.Fatal(e)
	}
	if e = <-up; fb.ErrorCode(e) != "files_storage_uncertain" {
		t.Fatalf("upload fault %v", e)
	}
	before, _ := f.Snapshot()
	bar.Release()
	if e = <-done; fb.ErrorCode(e) != "files_storage_uncertain" {
		t.Fatalf("accepted work published after module fence: %v", e)
	}
	after, _ := f.Snapshot()
	if !bytes.Equal(before.Raw, after.Raw) {
		t.Fatal("post-fence publication changed image")
	}
	receipt, e := s.Receipt(a, p.ID)
	if e != nil || receipt.Status != "unknown" {
		t.Fatalf("fenced original evidence %+v %v", receipt, e)
	}
}
func TestFileFencedStageReadDoesNotClaimCurrentState(t *testing.T) {
	s, f, a := opened(t)
	st, e := s.Reserve(a, "fenced-read", 1)
	if e != nil {
		t.Fatal(e)
	}
	f.FailOnce(ft.PointSyncBlob, errors.New("uncertain blob"))
	if _, e = s.Upload(context.Background(), a, st.ID, bytes.NewReader([]byte("x"))); e == nil {
		t.Fatal("fault hidden")
	}
	if _, e = s.ReadStage(a, st.ID); fb.ErrorCode(e) != "files_storage_uncertain" {
		t.Fatalf("stage response has no last_verified marker but was returned after fence: %v", e)
	}
	snap, e := s.List(a)
	if e != nil || !snap.Blocked || snap.Observation != "last_verified" {
		t.Fatalf("annotated snapshot unavailable %+v %v", snap, e)
	}
}

func TestFileUploadCleanupUncertaintyPrecedesBodyError(t *testing.T) {
	phases := []struct {
		name    string
		barrier ft.Point
		points  []ft.Point
	}{
		{"discard_mark", ft.PointDirectorySync, []ft.Point{ft.PointIndexWrite, ft.PointIndexSync, ft.PointIndexClose, ft.PointBeforeRename, ft.PointAfterRename, ft.PointDirectorySync}},
		{"unlink", ft.PointDirectorySync, []ft.Point{ft.PointRemove, ft.PointRemoveSync}},
		{"final_metadata", ft.PointRemoveSync, []ft.Point{ft.PointIndexWrite, ft.PointIndexSync, ft.PointIndexClose, ft.PointBeforeRename, ft.PointAfterRename, ft.PointDirectorySync}},
	}
	for _, phase := range phases {
		for _, point := range phase.points {
			t.Run(phase.name+"/"+string(point), func(t *testing.T) {
				s, f, a := opened(t)
				st, e := s.Reserve(a, "short-with-uncertain-cleanup", 4)
				if e != nil {
					t.Fatal(e)
				}
				body := newHeldReader()
				defer body.Close()
				done := make(chan error, 1)
				go func() { _, e := s.Upload(context.Background(), a, st.ID, body); done <- e }()
				reached(t, body.entered) // uploading metadata is durable before this body read.
				barrier := f.Pause(phase.barrier)
				defer barrier.Release()
				if _, e = body.writer.Write([]byte("x")); e != nil {
					t.Fatal(e)
				}
				if e = body.writer.Close(); e != nil {
					t.Fatal(e)
				} // definite short body, before cleanup.
				reached(t, barrier.Reached)
				// This paused checkpoint already captured its outcome. The injected fault
				// applies to the following cleanup metadata/unlink phase, not writer Close.
				f.FailOnce(point, errors.New("cleanup persistence failure"))
				barrier.Release()
				e = <-done
				if fb.ErrorCode(e) != "files_storage_uncertain" {
					t.Errorf("cleanup uncertainty hidden by body error: %v", e)
				}
				snap, e := s.List(a)
				if e != nil || !snap.Blocked || snap.Observation != "last_verified" || len(snap.Stages) != 1 {
					t.Fatalf("cleanup evidence released: %+v %v", snap, e)
				}
				before, blobs := f.Snapshot()
				if _, e = s.Upload(context.Background(), a, st.ID, bytes.NewReader([]byte("xxxx"))); fb.ErrorCode(e) != "files_storage_uncertain" {
					t.Fatalf("uncertain upload retried: %v", e)
				}
				after, retained := f.Snapshot()
				if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(blobs, retained) {
					t.Fatal("retry changed uncertain cleanup evidence")
				}
			})
		}
	}
}
