package filebrowser_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"reflect"
	"testing"
	"time"

	fb "happy.local/happy/internal/filebrowser"
	ft "happy.local/happy/internal/filebrowser/filebrowsertest"
)

func identityID(label string) string {
	h := sha256.Sum256([]byte(label))
	return hex.EncodeToString(h[:])
}
func access(owner, epoch, session string) *ft.Access {
	return ft.NewAccess(ft.Claims{OwnerID: identityID(owner), Epoch: identityID(epoch), SessionBinding: session, IdentityVersion: 1, ExpiresAt: time.Now().Add(time.Hour)}, nil)
}
func opened(t *testing.T) (*fb.Store, *ft.Storage, *ft.Access) {
	t.Helper()
	f := ft.NewStorage(image(initial(t)), nil)
	s, e := fb.Open(f, testStoreID)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.Close() })
	return s, f, access("owner", "epoch", "session")
}
func upload(t *testing.T, s *fb.Store, a fb.Access, name string, raw []byte) fb.Stage {
	t.Helper()
	st, e := s.Reserve(a, name, int64(len(raw)))
	if e != nil {
		t.Fatal(e)
	}
	st, e = s.Upload(context.Background(), a, st.ID, bytes.NewReader(raw))
	if e != nil {
		t.Fatal(e)
	}
	return st
}
func publish(t *testing.T, s *fb.Store, a fb.Access, name string, raw []byte, key string) fb.Receipt {
	t.Helper()
	st := upload(t, s, a, name, raw)
	snap, e := s.List(a)
	if e != nil {
		t.Fatal(e)
	}
	p, e := s.Preview(a, fb.Mutation{Operation: "publish", Version: snap.Version, StageID: st.ID})
	if e != nil {
		t.Fatal(e)
	}
	r, e := s.Execute(a, p.ID, key)
	if e != nil || r.Status != "committed" {
		t.Fatalf("publish %+v %v", r, e)
	}
	return r
}
func key(n int) string { return fmt.Sprintf("k-%032x", n) }
func TestFileOriginalBytesLifecycle(t *testing.T) {
	for i, raw := range [][]byte{{}, []byte{0, 1, 0, 255, 2}, []byte("<html><script>x</script></html>"), []byte("<svg onload='x'>\x00</svg>")} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			s, _, a := opened(t)
			r := publish(t, s, a, "original.dat", raw, key(1))
			hash := sha256.Sum256(raw)
			if r.After.SHA256 != hex.EncodeToString(hash[:]) {
				t.Fatal("original hash changed")
			}
			d := fb.DownloadRequest{FileID: r.FileID, Revision: 1, SHA256: r.After.SHA256}
			var dst bytes.Buffer
			if e := s.Download(context.Background(), a, d, &dst); e != nil || !bytes.Equal(dst.Bytes(), raw) {
				t.Fatalf("download %q %v", dst.Bytes(), e)
			}
			p, e := s.Preview(a, fb.Mutation{Operation: "trash", Version: 1, FileID: r.FileID, Revision: 1})
			if e != nil {
				t.Fatal(e)
			}
			tr, e := s.Execute(a, p.ID, key(2))
			if e != nil || !tr.After.Trashed {
				t.Fatalf("trash %+v %v", tr, e)
			}
			if e = s.Download(context.Background(), a, d, io.Discard); e == nil {
				t.Fatal("trash downloadable")
			}
			p, e = s.Preview(a, fb.Mutation{Operation: "restore", Version: 2, FileID: r.FileID, Revision: 2})
			if e != nil {
				t.Fatal(e)
			}
			rr, e := s.Execute(a, p.ID, key(3))
			if e != nil || rr.After.Trashed || rr.After.SHA256 != r.After.SHA256 {
				t.Fatalf("restore %+v %v", rr, e)
			}
			d.Revision = 3
			dst.Reset()
			if e = s.Download(context.Background(), a, d, &dst); e != nil || !bytes.Equal(raw, dst.Bytes()) {
				t.Fatalf("restored bytes: %v", e)
			}
			for _, other := range []*ft.Access{access("other", "epoch", "s"), access("owner", "new-epoch", "s")} {
				snap, e := s.List(other)
				if e != nil || len(snap.Items)+len(snap.Stages)+len(snap.Receipts) != 0 {
					t.Fatalf("owner isolation %+v %v", snap, e)
				}
				if _, e = s.Receipt(other, r.PlanID); e == nil {
					t.Fatal("receipt crossed owner/epoch")
				}
			}
		})
	}
}
func TestFileReceiptIdempotency(t *testing.T) {
	s, f, a := opened(t)
	r := publish(t, s, a, "one", []byte("payload"), key(1))
	im, b := f.Snapshot()
	again, e := s.Execute(a, r.PlanID, key(1))
	if e != nil || !reflect.DeepEqual(r, again) {
		t.Fatalf("repeat %+v %v", again, e)
	}
	if _, e = s.Execute(a, r.PlanID, key(2)); e == nil {
		t.Fatal("changed key accepted")
	}
	after, ab := f.Snapshot()
	if !reflect.DeepEqual(im, after) || !reflect.DeepEqual(b, ab) {
		t.Fatal("receipt replay wrote storage")
	}
	s.Close()
	reopened, e := fb.Open(f.Reopen(), testStoreID)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	fresh := access("owner", "epoch", "new-session")
	rr, e := reopened.Receipt(fresh, r.PlanID)
	if e != nil || !reflect.DeepEqual(r, rr) {
		t.Fatalf("historical receipt %+v %v", rr, e)
	}
	again, e = reopened.Execute(fresh, r.PlanID, key(1))
	if e != nil || !reflect.DeepEqual(r, again) {
		t.Fatal("receipt-only repeat")
	}
}
func TestFileQuotaReservation(t *testing.T) {
	s, _, a := opened(t)
	st, e := s.Reserve(a, "a", fb.MaxFileBytes)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Reserve(a, "b", 1); fb.ErrorCode(e) != "files_busy" {
		t.Fatalf("session budget %v", e)
	}
	b := access("b", "epoch", "b")
	if _, e = s.Reserve(b, "b", 0); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Reserve(access("c", "epoch", "c"), "c", 0); fb.ErrorCode(e) != "files_busy" {
		t.Fatalf("global stages %v", e)
	}
	if e = s.CancelStage(a, st.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Reserve(a, "a", 0); e != nil {
		t.Fatal(e)
	}
}
func TestFileStageDiscardOrdering(t *testing.T) {
	s, f, a := opened(t)
	st := upload(t, s, a, "discard", []byte("bytes"))
	bar := f.Pause(ft.PointRemoveSync)
	done := make(chan error, 1)
	go func() { done <- s.CancelStage(a, st.ID) }()
	<-bar.Reached
	snap, e := s.List(a)
	if e != nil || len(snap.Stages) != 1 || snap.Stages[0].Status != "discarding" {
		t.Fatalf("reservation released early: %+v %v", snap, e)
	}
	bar.Release()
	if e = <-done; e != nil {
		t.Fatal(e)
	}
	snap, e = s.List(a)
	if e != nil || len(snap.Stages) != 0 {
		t.Fatalf("discard not finalized: %+v %v", snap, e)
	}
	st = upload(t, s, a, "failed", []byte("bytes"))
	f.FailOnce(ft.PointRemoveSync, errors.New("failure"))
	if e = s.CancelStage(a, st.ID); e == nil {
		t.Fatal("remove sync failure hidden")
	}
	snap, e = s.List(a)
	if e != nil || !snap.Blocked || snap.Observation != "last_verified" || len(snap.Stages) != 1 {
		t.Fatalf("uncertain discard: %+v %v", snap, e)
	}
}
func TestFileReopenWindows(t *testing.T) {
	for _, point := range []ft.Point{ft.PointIndexWrite, ft.PointIndexSync, ft.PointIndexClose, ft.PointBeforeRename, ft.PointAfterRename, ft.PointDirectorySync} {
		t.Run(string(point), func(t *testing.T) {
			s, f, a := opened(t)
			st := upload(t, s, a, "fault", []byte("owned"))
			p, e := s.Preview(a, fb.Mutation{Operation: "publish", Version: 0, StageID: st.ID})
			if e != nil {
				t.Fatal(e)
			}
			bar := f.Pause(ft.PointDirectorySync)
			done := make(chan error, 1)
			go func() { _, e := s.Execute(a, p.ID, key(1)); done <- e }()
			<-bar.Reached
			f.FailOnce(point, errors.New("final fault"))
			bar.Release()
			if e = <-done; e == nil {
				t.Fatal("uncertainty hidden")
			}
			snap, e := s.List(a)
			if e != nil || !snap.Blocked {
				t.Fatalf("not fenced %+v %v", snap, e)
			}
			s.Close()
			re, e := fb.Open(f.Reopen(), testStoreID)
			if e != nil {
				t.Fatal(e)
			}
			defer re.Close()
			r, e := re.Receipt(access("owner", "epoch", "new"), p.ID)
			if e != nil {
				t.Fatal(e)
			}
			want := "unknown"
			if point == ft.PointAfterRename || point == ft.PointDirectorySync {
				want = "committed"
			}
			if r.Status != want {
				t.Fatalf("receipt %s want %s", r.Status, want)
			}
			_, blobs := f.Snapshot()
			if len(blobs) != 1 {
				t.Fatal("accepted blob cleaned")
			}
		})
	}
}
func TestFileRuntimeInvalidatesOldStages(t *testing.T) {
	s, f, a := opened(t)
	st := upload(t, s, a, "old", []byte("x"))
	before, b := f.Snapshot()
	if _, e := fb.Inspect(context.Background(), f, testStoreID); e != nil {
		t.Fatal(e)
	}
	after, ab := f.Snapshot()
	if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(b, ab) {
		t.Fatal("inspection changed ready stage")
	}
	s.Close()
	re, e := fb.Open(f.Reopen(), testStoreID)
	if e != nil {
		t.Fatal(e)
	}
	defer re.Close()
	if _, e = re.ReadStage(a, st.ID); e == nil {
		t.Fatal("old stage resumed")
	}
	snap, e := re.List(a)
	if e != nil || len(snap.Stages) != 0 {
		t.Fatalf("old staging retained %+v %v", snap, e)
	}
}
func TestFileErrorCodes(t *testing.T) {
	if fb.ErrorCode(nil) != "" {
		t.Fatal("nil code")
	}
	for _, c := range []string{"files_invalid", "files_storage_uncertain", "files_busy"} {
		e := &fb.Error{Code: c}
		if e.Error() != c || fb.ErrorCode(fmt.Errorf("wrapped: %w", e)) != c {
			t.Fatal("typed code lost")
		}
	}
	e := &fb.Error{Code: "/secret/name"}
	if e.Error() != "files_storage_unavailable" || fb.ErrorCode(errors.New("/secret/path")) != "files_storage_unavailable" {
		t.Fatal("raw error leaked")
	}
}
