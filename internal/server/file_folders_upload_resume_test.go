package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	fb "happy.local/happy/internal/filebrowser"
)

func TestFolderUploadResumeKeepsOffsetAndPublishesAtMostOnce(t *testing.T) {
	var stage folderResumeState
	owner := folderResumeOwner{"owner", "epoch", "session", 99}
	other := folderResumeOwner{"owner", "epoch", "different", 99}
	access := func() error { return nil }
	sum := sha256.Sum256([]byte("first second"))
	request := &folderResumeMeta{Action: "start", Upload: &fb.FolderUploadRequest{Parent: "root", Name: "report.bin", ParentRevision: 1, Version: 1, Generation: 1}, Size: 12, SHA256: hex.EncodeToString(sum[:])}
	ctx := context.Background()
	saved, e := stage.apply(ctx, owner, request, nil, access, nil)
	if e != nil || saved.ID == "" || saved.Offset != 0 {
		t.Fatal(saved, e)
	}
	chunk := &folderResumeMeta{Action: "chunk", ID: saved.ID, Offset: 0}
	if r, e := stage.apply(ctx, owner, chunk, []byte("first "), access, nil); e != nil || r.Offset != 6 {
		t.Fatal(r, e)
	}
	check := &folderResumeMeta{Action: "status", ID: saved.ID}
	if r, e := stage.apply(ctx, owner, check, nil, access, nil); e != nil || r.Offset != 6 {
		t.Fatal(r, e)
	}
	if _, e := stage.apply(ctx, other, check, nil, access, nil); e == nil {
		t.Fatal("cross-session prefix disclosed")
	}
	if _, e := stage.apply(ctx, owner, chunk, []byte("first "), access, nil); e == nil {
		t.Fatal("old offset accepted")
	}
	finish := &folderResumeMeta{Action: "finish", ID: saved.ID}
	if _, e := stage.apply(ctx, owner, finish, nil, access, nil); e == nil {
		t.Fatal("published an incomplete file")
	}
	chunk.Offset = 6
	if r, e := stage.apply(ctx, owner, chunk, []byte("second"), access, nil); e != nil || r.Offset != 12 {
		t.Fatal(r, e)
	}
	calls := 0
	upload := func(req fb.FolderUploadRequest, body []byte) (fb.Item, error) {
		calls++
		if req.Name != "report.bin" || string(body) != "first second" {
			t.Fatal(req, string(body))
		}
		return fb.Item{Name: req.Name, Bytes: 12}, nil
	}
	if r, e := stage.apply(ctx, owner, finish, nil, access, upload); e != nil || r.Item == nil || calls != 1 {
		t.Fatal(r, e, calls)
	}
	if _, e := stage.apply(ctx, owner, finish, nil, access, upload); e == nil || calls != 1 {
		t.Fatal("duplicate publication", e, calls)
	}
	stage.mu.Lock()
	if stage.active != nil {
		t.Fatal("retained published body")
	}
	stage.mu.Unlock()
}
func TestFolderUploadResumeExpiresAndRefusesRevokedOrCorruptBytes(t *testing.T) {
	var stage folderResumeState
	owner := folderResumeOwner{"owner", "epoch", "session", 99}
	access := func() error { return nil }
	ctx := context.Background()
	sum := sha256.Sum256([]byte("good"))
	req := &folderResumeMeta{Action: "start", Upload: &fb.FolderUploadRequest{Parent: "root", Name: "report.bin", ParentRevision: 1, Version: 1, Generation: 1}, Size: 4, SHA256: hex.EncodeToString(sum[:])}
	first, e := stage.apply(ctx, owner, req, nil, access, nil)
	if e != nil {
		t.Fatal(e)
	}
	revoked := func() error { return &fb.Error{Code: "files_forbidden"} }
	chunk := &folderResumeMeta{Action: "chunk", ID: first.ID}
	if _, e = stage.apply(ctx, owner, chunk, []byte("good"), revoked, nil); e == nil {
		t.Fatal("revoked chunk")
	}
	if r, e := stage.apply(ctx, owner, chunk, []byte("evil"), access, nil); e != nil || r.Offset != 4 {
		t.Fatal(r, e)
	}
	finish := &folderResumeMeta{Action: "finish", ID: first.ID}
	if _, e = stage.apply(ctx, owner, finish, nil, access, func(fb.FolderUploadRequest, []byte) (fb.Item, error) {
		t.Fatal("bad digest reached storage")
		return fb.Item{}, nil
	}); e == nil {
		t.Fatal("bad digest accepted")
	}
	next, e := stage.apply(ctx, owner, req, nil, access, nil)
	if e != nil {
		t.Fatal(e)
	}
	stage.mu.Lock()
	stage.active.expires = time.Now().Add(-time.Second)
	stage.mu.Unlock()
	if _, e = stage.apply(ctx, owner, &folderResumeMeta{Action: "status", ID: next.ID}, nil, access, nil); e == nil {
		t.Fatal("expired prefix retained")
	}
}

func TestFolderUploadResumeOneFinalizerWhileConcurrentReadOrFinish(t *testing.T) {
	var stage folderResumeState
	owner := folderResumeOwner{"owner", "epoch", "session", 99}
	check := func() error { return nil }
	ctx := context.Background()
	content := []byte("bounded")
	sum := sha256.Sum256(content)
	start := &folderResumeMeta{Action: "start", Upload: &fb.FolderUploadRequest{Parent: "root", Name: "fixture.bin", ParentRevision: 1, Version: 1, Generation: 1}, Size: int64(len(content)), SHA256: hex.EncodeToString(sum[:])}
	created, e := stage.apply(ctx, owner, start, nil, check, nil)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := stage.apply(ctx, owner, &folderResumeMeta{Action: "chunk", ID: created.ID}, content, check, nil); e != nil {
		t.Fatal(e)
	}
	finish := &folderResumeMeta{Action: "finish", ID: created.ID}
	entered, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	completed := make(chan error, 1)
	go func() {
		_, e := stage.apply(ctx, owner, finish, nil, check, func(_ fb.FolderUploadRequest, body []byte) (fb.Item, error) {
			close(entered)
			if string(body) != "bounded" {
				t.Error("wrong owned payload")
			}
			<-release
			return fb.Item{}, nil
		})
		completed <- e
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("did not reach publication")
	}
	for _, action := range []string{"status", "cancel", "finish"} {
		_, e := stage.apply(ctx, owner, &folderResumeMeta{Action: action, ID: created.ID}, nil, check,
			func(fb.FolderUploadRequest, []byte) (fb.Item, error) {
				t.Fatal("duplicate finalizer")
				return fb.Item{}, nil
			})
		if fb.ErrorCode(e) != "files_busy" {
			t.Fatal(action, e)
		}
	}
	// Release the admitted finalizer without awaiting while holding the state lock.
	release <- struct{}{}
	if e := <-completed; e != nil {
		t.Fatal(e)
	}
}
