package filebrowser_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	fb "happy.local/happy/internal/filebrowser"
	ft "happy.local/happy/internal/filebrowser/filebrowsertest"
)

func reached(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("deterministic checkpoint not reached")
	}
}

type heldReader struct {
	reader  *io.PipeReader
	writer  *io.PipeWriter
	once    sync.Once
	entered chan struct{}
}

func newHeldReader() *heldReader {
	r, w := io.Pipe()
	return &heldReader{reader: r, writer: w, entered: make(chan struct{})}
}
func (r *heldReader) Read(p []byte) (int, error) {
	r.once.Do(func() { close(r.entered) })
	return r.reader.Read(p)
}
func (r *heldReader) Close() error { _ = r.writer.Close(); return r.reader.Close() }
func TestFileConcurrentReservations(t *testing.T) {
	for n := 0; n < 10; n++ {
		s, f, a := opened(t)
		bar := f.Pause(ft.PointDirectorySync)
		done := make(chan error, 1)
		go func() { _, e := s.Reserve(a, "first", 0); done <- e }()
		reached(t, bar.Reached)
		if _, e := s.Reserve(access("second", "epoch", "other"), "second", 0); fb.ErrorCode(e) != "files_busy" {
			t.Fatalf("parallel transaction admitted: %v", e)
		}
		if _, e := s.List(a); e != nil {
			t.Fatal(e)
		}
		a.Revoke()
		bar.Release()
		if e := <-done; e != nil {
			t.Fatal(e)
		}
		fresh := access("owner", "epoch", "session")
		snap, e := s.List(fresh)
		if e != nil || len(snap.Stages) != 1 {
			t.Fatalf("reservation %+v %v", snap, e)
		}
		s.Close()
	}
}
func TestFileRevocationAdmissionBoundary(t *testing.T) {
	t.Run("before", func(t *testing.T) {
		s, f, a := opened(t)
		st := upload(t, s, a, "before", []byte("x"))
		p, e := s.Preview(a, fb.Mutation{Operation: "publish", Version: 0, StageID: st.ID})
		if e != nil {
			t.Fatal(e)
		}
		before, _ := f.Snapshot()
		bar := a.PauseAdmission()
		done := make(chan error, 1)
		go func() { _, e := s.Execute(a, p.ID, key(1)); done <- e }()
		reached(t, bar.Reached)
		a.Revoke()
		bar.Release()
		if e = <-done; e == nil {
			t.Fatal("revoked admission succeeded")
		}
		after, _ := f.Snapshot()
		if !bytes.Equal(before.Raw, after.Raw) {
			t.Fatal("revocation before callback wrote intent")
		}
	})
	t.Run("after", func(t *testing.T) {
		s, f, a := opened(t)
		st := upload(t, s, a, "after", []byte("x"))
		p, e := s.Preview(a, fb.Mutation{Operation: "publish", Version: 0, StageID: st.ID})
		if e != nil {
			t.Fatal(e)
		}
		bar := f.Pause(ft.PointOpenBlob)
		done := make(chan error, 1)
		go func() {
			r, e := s.Execute(a, p.ID, key(1))
			if e == nil && r.Status != "committed" {
				e = errors.New("not committed")
			}
			done <- e
		}()
		reached(t, bar.Reached)
		a.Revoke()
		bar.Release()
		if e = <-done; e != nil {
			t.Fatal(e)
		}
		r, e := s.Receipt(access("owner", "epoch", "fresh"), p.ID)
		if e != nil || r.Status != "committed" {
			t.Fatalf("receipt %+v %v", r, e)
		}
	})
}
func TestFileTwoBlockedUploadsRevocationAndClose(t *testing.T) {
	s, _, a := opened(t)
	b := access("other", "epoch", "second")
	sa, e := s.Reserve(a, "a", 1)
	if e != nil {
		t.Fatal(e)
	}
	sb, e := s.Reserve(b, "b", 1)
	if e != nil {
		t.Fatal(e)
	}
	ra, rb := newHeldReader(), newHeldReader()
	defer ra.Close()
	defer rb.Close()
	doneA, doneB := make(chan error, 1), make(chan error, 1)
	go func() { _, e := s.Upload(context.Background(), a, sa.ID, ra); doneA <- e }()
	reached(t, ra.entered)
	go func() { _, e := s.Upload(context.Background(), b, sb.ID, rb); doneB <- e }()
	reached(t, rb.entered)
	if _, e = s.List(a); e != nil {
		t.Fatal("body I/O held store lock", e)
	}
	a.Revoke()
	select {
	case e = <-doneA:
		if e == nil {
			t.Fatal("revoked upload ready")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("blocked upload not cancelled")
	}
	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	select {
	case e = <-closed:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not cancel and join")
	}
	if e = <-doneB; e == nil {
		t.Fatal("closed upload ready")
	}
}
func TestFilePreparedDownloadOwnership(t *testing.T) {
	s, f, a := opened(t)
	r := publish(t, s, a, "download", []byte("payload"), key(1))
	request := fb.DownloadRequest{FileID: r.FileID, Revision: 1, SHA256: r.After.SHA256}
	one, e := s.PrepareDownload(context.Background(), a, request)
	if e != nil {
		t.Fatal(e)
	}
	two, e := s.PrepareDownload(context.Background(), a, request)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.PrepareDownload(context.Background(), a, request); fb.ErrorCode(e) != "files_busy" {
		t.Fatalf("third payload %v", e)
	}
	if f.OpenReaders() != 2 {
		t.Fatalf("prepared descriptors %d", f.OpenReaders())
	}
	if e = one.Close(); e != nil {
		t.Fatal(e)
	}
	if e = two.Close(); e != nil {
		t.Fatal(e)
	}
	if f.OpenReaders() != 0 {
		t.Fatal("prepared close leaked")
	}
	dl, e := s.PrepareDownload(context.Background(), a, request)
	if e != nil {
		t.Fatal(e)
	}
	var dst bytes.Buffer
	n, e := dl.WriteTo(&dst)
	if e != nil || n != 7 || dst.String() != "payload" {
		t.Fatalf("stream %d %v %q", n, e, dst.String())
	}
	if _, e = dl.WriteTo(&dst); e == nil {
		t.Fatal("prepared stream replayed")
	}
	dl.Close()
	if _, e = dl.WriteTo(&dst); e == nil {
		t.Fatal("closed stream replayed")
	}
	if f.OpenReaders() != 0 {
		t.Fatal("descriptor leak")
	}
}
func TestFileDownloadCancelBlockedWriter(t *testing.T) {
	s, f, a := opened(t)
	r := publish(t, s, a, "download", []byte("payload"), key(1))
	ctx, cancel := context.WithCancel(context.Background())
	dl, e := s.PrepareDownload(ctx, a, fb.DownloadRequest{FileID: r.FileID, Revision: 1, SHA256: r.After.SHA256})
	if e != nil {
		t.Fatal(e)
	}
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	done := make(chan error, 1)
	go func() { _, e := dl.WriteTo(writer); done <- e }()
	buf := make([]byte, 1)
	if _, e = reader.Read(buf); e != nil {
		t.Fatal(e)
	}
	cancel()
	select {
	case e = <-done:
		if e == nil {
			t.Fatal("cancel reported success")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("blocked writer not interrupted")
	}
	dl.Close()
	if f.OpenReaders() != 0 {
		t.Fatal("cancel leaked descriptor")
	}
}
func TestFilePreviewAndNotAppliedBoundaries(t *testing.T) {
	s, _, a := opened(t)
	st := upload(t, s, a, "plans", []byte("x"))
	plans := []fb.Plan{}
	for i := 0; i < 4; i++ {
		p, e := s.Preview(a, fb.Mutation{Operation: "publish", Version: 0, StageID: st.ID})
		if e != nil {
			t.Fatal(e)
		}
		plans = append(plans, p)
	}
	if _, e := s.Preview(a, fb.Mutation{Operation: "publish", Version: 0, StageID: st.ID}); fb.ErrorCode(e) != "files_busy" {
		t.Fatalf("fifth preview %v", e)
	}
	r, e := s.Execute(a, plans[0].ID, key(1))
	if e != nil || r.Status != "committed" {
		t.Fatal(e)
	}
	for i := 1; i < 4; i++ {
		r, e = s.Execute(a, plans[i].ID, key(i+1))
		if e != nil || r.Status != "not_applied" || *r.ResultVersion != 0 {
			t.Fatalf("stale recognized plan %+v %v", r, e)
		}
	}
	snap, e := s.List(a)
	if e != nil || snap.Version != 1 || len(snap.Items) != 1 || len(snap.Receipts) != 4 {
		t.Fatalf("stale plans mutated %+v %v", snap, e)
	}
	p, e := s.Preview(a, fb.Mutation{Operation: "trash", Version: 1, FileID: r.FileID, Revision: 1})
	if e == nil {
		t.Fatal("stale proposal file unexpectedly exists", p)
	}
}
func TestFileCancelledPlanDurableNotApplied(t *testing.T) {
	s, _, a := opened(t)
	st := upload(t, s, a, "cancel", []byte("x"))
	p, e := s.Preview(a, fb.Mutation{Operation: "publish", Version: 0, StageID: st.ID})
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Cancel(a, p.ID); e != nil {
		t.Fatal(e)
	}
	r, e := s.Execute(a, p.ID, key(1))
	if e != nil || r.Status != "not_applied" {
		t.Fatalf("cancel receipt %+v %v", r, e)
	}
	snap, e := s.List(a)
	if e != nil || len(snap.Items)+len(snap.Stages) != 0 {
		t.Fatalf("cancel did not discard %+v %v", snap, e)
	}
}

// observedContext only instruments calls; all authorization semantics remain
// the reviewed Task1 Access fake, unchanged.
type observedContext struct {
	*ft.Access
	once    sync.Once
	entered chan struct{}
}

func (a *observedContext) Context() context.Context {
	a.once.Do(func() { close(a.entered) })
	return a.Access.Context()
}
func TestFileExecuteWaitsAndRechecks(t *testing.T) {
	s, f, a := opened(t)
	st := upload(t, s, a, "waiting", []byte("x"))
	p, e := s.Preview(a, fb.Mutation{Operation: "publish", Version: 0, StageID: st.ID})
	if e != nil {
		t.Fatal(e)
	}
	bar := f.Pause(ft.PointDirectorySync)
	reserved := make(chan error, 1)
	go func() { _, e := s.Reserve(access("other", "epoch", "other"), "other", 0); reserved <- e }()
	reached(t, bar.Reached)
	oa := &observedContext{Access: access("owner", "epoch", "session"), entered: make(chan struct{})}
	admit := oa.PauseAdmission()
	done := make(chan error, 1)
	go func() { _, e := s.Execute(oa, p.ID, key(1)); done <- e }()
	reached(t, oa.entered)
	bar.Release()
	if e = <-reserved; e != nil {
		t.Fatal(e)
	}
	select {
	case <-admit.Reached:
	case e = <-done:
		t.Fatalf("recognized execute did not wait: %v", e)
	case <-time.After(5 * time.Second):
		t.Fatal("wait did not reach live admission")
	}
	oa.Revoke()
	admit.Release()
	if e = <-done; e == nil {
		t.Fatal("wait reused revoked authority")
	}
	fresh := access("owner", "epoch", "session")
	r, e := s.Execute(fresh, p.ID, key(1))
	if e != nil || r.Status != "committed" {
		t.Fatalf("failed wait consumed authority/key %+v %v", r, e)
	}
}
func TestFileExecuteBusyDeadlinePreservesPreview(t *testing.T) {
	s, f, a := opened(t)
	st := upload(t, s, a, "busy", []byte("x"))
	p, e := s.Preview(a, fb.Mutation{Operation: "publish", Version: 0, StageID: st.ID})
	if e != nil {
		t.Fatal(e)
	}
	bar := f.Pause(ft.PointDirectorySync)
	reserved := make(chan error, 1)
	go func() { _, e := s.Reserve(access("other", "epoch", "other"), "other", 0); reserved <- e }()
	reached(t, bar.Reached)
	oa := &observedContext{Access: access("owner", "epoch", "session"), entered: make(chan struct{})}
	done := make(chan error, 1)
	go func() { _, e := s.Execute(oa, p.ID, key(1)); done <- e }()
	reached(t, oa.entered)
	oa.Revoke()
	if e = <-done; fb.ErrorCode(e) != "files_busy" {
		t.Fatalf("contention created uncertainty %v", e)
	}
	if oa.Admitted() != 0 {
		t.Fatal("busy call consumed admission")
	}
	bar.Release()
	if e = <-reserved; e != nil {
		t.Fatal(e)
	}
	fresh := access("owner", "epoch", "session")
	if _, e = s.Receipt(fresh, p.ID); fb.ErrorCode(e) != "files_not_found" {
		t.Fatalf("busy call fabricated receipt %v", e)
	}
	snap, e := s.List(fresh)
	if e != nil || snap.Blocked {
		t.Fatalf("busy call fenced store %+v %v", snap, e)
	}
	r, e := s.Execute(fresh, p.ID, key(1))
	if e != nil || r.Status != "committed" {
		t.Fatalf("preview was consumed %+v %v", r, e)
	}
}
func TestFileCancelStageLiveAdmission(t *testing.T) {
	s, f, a := opened(t)
	st, e := s.Reserve(a, "cancel-admission", 0)
	if e != nil {
		t.Fatal(e)
	}
	before, _ := f.Snapshot()
	bar := a.PauseAdmission()
	done := make(chan error, 1)
	go func() { done <- s.CancelStage(a, st.ID) }()
	select {
	case <-bar.Reached:
	case e = <-done:
		t.Fatalf("cancel bypassed final live admission: %v", e)
	case <-time.After(5 * time.Second):
		t.Fatal("cancel did not reach admission")
	}
	a.Revoke()
	bar.Release()
	if e = <-done; fb.ErrorCode(e) != "files_forbidden" {
		t.Fatalf("revoked cancel %v", e)
	}
	after, _ := f.Snapshot()
	if !bytes.Equal(before.Raw, after.Raw) {
		t.Fatal("revoked cancel modified stage")
	}
}
func TestFileUploadRevokedAdmissionIsSanitized(t *testing.T) {
	s, f, a := opened(t)
	st, e := s.Reserve(a, "upload-admission", 0)
	if e != nil {
		t.Fatal(e)
	}
	before, _ := f.Snapshot()
	bar := a.PauseAdmission()
	done := make(chan error, 1)
	go func() { _, e := s.Upload(context.Background(), a, st.ID, bytes.NewReader(nil)); done <- e }()
	reached(t, bar.Reached)
	a.Revoke()
	bar.Release()
	if e = <-done; fb.ErrorCode(e) != "files_forbidden" || e.Error() != "files_forbidden" {
		t.Fatalf("raw admission error %v", e)
	}
	after, _ := f.Snapshot()
	if !bytes.Equal(before.Raw, after.Raw) {
		t.Fatal("revoked upload persisted")
	}
}
func TestFileClosedStoreRejectsExecuteReplay(t *testing.T) {
	s, _, a := opened(t)
	r := publish(t, s, a, "closed", nil, key(1))
	if e := s.Close(); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Execute(a, r.PlanID, key(1)); fb.ErrorCode(e) != "files_storage_unavailable" {
		t.Fatalf("closed store returned executable endpoint result %v", e)
	}
}
func TestFileExecuteControlDeadline(t *testing.T) {
	s, f, a := opened(t)
	st := upload(t, s, a, "deadline", nil)
	p, e := s.Preview(a, fb.Mutation{Operation: "publish", Version: 0, StageID: st.ID})
	if e != nil {
		t.Fatal(e)
	}
	bar := f.Pause(ft.PointDirectorySync)
	defer bar.Release()
	reserved := make(chan error, 1)
	go func() { _, e := s.Reserve(access("other", "epoch", "other"), "other", 0); reserved <- e }()
	reached(t, bar.Reached)
	started := time.Now()
	if _, e = s.Execute(a, p.ID, key(1)); fb.ErrorCode(e) != "files_busy" {
		t.Fatalf("control deadline %v", e)
	}
	elapsed := time.Since(started)
	if elapsed < fb.ControlTimeout || elapsed > fb.ControlTimeout+2*time.Second {
		t.Fatalf("control deadline duration %s", elapsed)
	}
	bar.Release()
	if e = <-reserved; e != nil {
		t.Fatal(e)
	}
	if _, e = s.Receipt(a, p.ID); fb.ErrorCode(e) != "files_not_found" {
		t.Fatalf("timeout fabricated receipt %v", e)
	}
}
func TestFileTransferRequestDeadlinePrecedesIdle(t *testing.T) {
	s, _, a := opened(t)
	st, e := s.Reserve(a, "short-deadline", 1)
	if e != nil {
		t.Fatal(e)
	}
	body := newHeldReader()
	defer body.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, e := s.Upload(ctx, a, st.ID, body); done <- e }()
	reached(t, body.entered)
	select {
	case e = <-done:
		if e == nil {
			t.Fatal("expired body ready")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("earlier request deadline ignored")
	}
	snap, e := s.List(a)
	if e != nil || snap.Blocked || len(snap.Stages) != 0 {
		t.Fatalf("deadline cleanup %+v %v", snap, e)
	}
}
func TestFileUploadIdleDeadline(t *testing.T) {
	s, _, a := opened(t)
	st, e := s.Reserve(a, "idle-deadline", 1)
	if e != nil {
		t.Fatal(e)
	}
	body := newHeldReader()
	defer body.Close()
	done := make(chan error, 1)
	go func() { _, e := s.Upload(context.Background(), a, st.ID, body); done <- e }()
	reached(t, body.entered)
	started := time.Now()
	select {
	case e = <-done:
		if e == nil {
			t.Fatal("idle upload ready")
		}
	case <-time.After(fb.IdleTimeout + 2*time.Second):
		t.Fatal("idle deadline ignored")
	}
	elapsed := time.Since(started)
	if elapsed < fb.IdleTimeout-time.Second {
		t.Fatalf("idle fired prematurely %s", elapsed)
	}
}
func TestFileExecuteDeadlineBeforeAdmission(t *testing.T) {
	s, f, a := opened(t)
	st := upload(t, s, a, "admission-deadline", nil)
	p, e := s.Preview(a, fb.Mutation{Operation: "publish", Version: 0, StageID: st.ID})
	if e != nil {
		t.Fatal(e)
	}
	before, _ := f.Snapshot()
	bar := a.PauseAdmission()
	done := make(chan error, 1)
	go func() { _, e := s.Execute(a, p.ID, key(1)); done <- e }()
	reached(t, bar.Reached)
	timer := time.NewTimer(fb.ControlTimeout + 100*time.Millisecond)
	defer timer.Stop()
	<-timer.C
	bar.Release()
	if e = <-done; fb.ErrorCode(e) != "files_busy" {
		t.Fatalf("expired pre-admission control executed: %v", e)
	}
	after, _ := f.Snapshot()
	if !bytes.Equal(before.Raw, after.Raw) {
		t.Fatal("expired control consumed key/intent")
	}
	r, e := s.Execute(a, p.ID, key(1))
	if e != nil || r.Status != "committed" {
		t.Fatalf("expired control lost preview %+v %v", r, e)
	}
}
func TestFileStageAndPreviewExpiryNeverExtend(t *testing.T) {
	s, _, a := opened(t)
	before := time.Now()
	st, e := s.Reserve(a, "expiry", 0)
	after := time.Now()
	if e != nil {
		t.Fatal(e)
	}
	if st.ExpiresAt.Before(before.Add(600*time.Second)) || st.ExpiresAt.After(after.Add(600*time.Second)) {
		t.Fatalf("reservation expiry %s", st.ExpiresAt)
	}
	ready, e := s.Upload(context.Background(), a, st.ID, bytes.NewReader(nil))
	if e != nil {
		t.Fatal(e)
	}
	if !ready.ExpiresAt.Equal(st.ExpiresAt) {
		t.Fatal("upload extended stage lifetime")
	}
	before = time.Now()
	p, e := s.Preview(a, fb.Mutation{Operation: "publish", Version: 0, StageID: st.ID})
	after = time.Now()
	if e != nil {
		t.Fatal(e)
	}
	if p.ExpiresAt.Before(before.Add(120*time.Second)) || p.ExpiresAt.After(after.Add(120*time.Second)) || p.ExpiresAt.After(st.ExpiresAt) {
		t.Fatalf("preview expiry %s", p.ExpiresAt)
	}
}

func TestFileConcurrentUploadKeepsPreviewGenerationReserve(t *testing.T) {
	s, f, a := nearCeilingCatalog(t, 7)
	p := trashPreview(t, s, a)
	st, e := s.Reserve(a, "stream-with-completion-reserve", 1)
	if e != nil {
		t.Fatal(e)
	}
	body := newHeldReader()
	defer body.Close()
	done := make(chan error, 1)
	go func() { _, e := s.Upload(context.Background(), a, st.ID, body); done <- e }()
	reached(t, body.entered)
	before, _ := f.Snapshot()
	if _, e = s.Reserve(access("other", "epoch", "other"), "must-not-borrow", 0); fb.ErrorCode(e) != "files_capacity" {
		t.Fatalf("parallel stage borrowed completion generations: %v", e)
	}
	if _, e = s.Preview(a, fb.Mutation{Operation: "trash", Version: 1, FileID: "f-00000000000000000000000000000001", Revision: 1}); fb.ErrorCode(e) != "files_capacity" {
		t.Fatalf("parallel preview borrowed completion generations: %v", e)
	}
	after, _ := f.Snapshot()
	if !bytes.Equal(before.Raw, after.Raw) {
		t.Fatal("capacity refusals advanced metadata during upload")
	}
	if _, e = body.writer.Write([]byte("x")); e != nil {
		t.Fatal(e)
	}
	if e = body.writer.Close(); e != nil {
		t.Fatal(e)
	}
	if e = <-done; e != nil {
		t.Fatal(e)
	}
	if e = s.CancelStage(a, st.ID); e != nil {
		t.Fatal(e)
	}
	receipt, e := s.Execute(a, p.ID, key(2))
	if e != nil || receipt.Status != "committed" {
		t.Fatalf("funded preview did not finish %+v %v", receipt, e)
	}
	if got := retainedGeneration(t, f); got != fb.MaxSafeInteger {
		t.Fatalf("generation %d", got)
	}
	snap, e := s.List(a)
	if e != nil || snap.Blocked {
		t.Fatalf("funded concurrent sequence fenced %+v %v", snap, e)
	}
}
