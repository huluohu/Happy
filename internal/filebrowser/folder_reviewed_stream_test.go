package filebrowser_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"

	fb "happy.local/happy/internal/filebrowser"
	ft "happy.local/happy/internal/filebrowser/filebrowsertest"
)

type untouchedUpload struct{ t *testing.T }

func (b untouchedUpload) Read([]byte) (int, error) {
	b.t.Fatal("request body read before admission")
	return 0, io.EOF
}

func TestFolderReviewedStreamRejectsUnapprovedBytesWithoutPublishing(t *testing.T) {
	a := access("owner", "epoch", "session")
	binding := fb.FolderBinding{Store: testStoreID, Owner: a.OwnerID(), Epoch: a.IdentityEpoch()}
	initial, err := fb.InitialFolderMedia(binding)
	if err != nil {
		t.Fatal(err)
	}
	disk := ft.NewStorage(image(initial), nil)
	f, err := fb.OpenFolderMedia(disk, binding)
	if err != nil {
		t.Fatal(err)
	}
	listing := func() fb.FolderListing {
		t.Helper()
		l, e := f.List(a, "root")
		if e != nil {
			t.Fatal(e)
		}
		return l
	}
	req := func() fb.FolderUploadRequest {
		l := listing()
		return fb.FolderUploadRequest{Parent: "root", Name: "approved.wav", ParentRevision: l.Current.Revision, Version: l.Version, Generation: l.Generation}
	}
	approved := []byte("reviewed contents")
	different := []byte("changed  contents")
	if len(approved) != len(different) {
		t.Fatal("fixture requires same byte lengths")
	}
	sum := sha256.Sum256(approved)
	digest := hex.EncodeToString(sum[:])
	cleanGeneration := listing().Generation
	for _, invalid := range []string{"", "bad", strings.ToUpper(digest)} {
		_, err := f.UploadReviewedStream(a, req(), io.NopCloser(bytes.NewReader(approved)), int64(len(approved)), invalid)
		if fb.ErrorCode(err) != "files_invalid" || listing().Generation != cleanGeneration {
			t.Fatalf("noncanonical digest was admitted: %v", err)
		}
	}
	for _, upload := range []struct {
		access fb.Access
		size   int64
		code   string
	}{
		{a, fb.MaxFolderUploadBytes + 4, "files_size"},
		{access("different-owner", "epoch", "session"), int64(len(approved)), "files_forbidden"},
	} {
		_, err := f.UploadReviewedStream(upload.access, req(), io.NopCloser(untouchedUpload{t}), upload.size, digest)
		if fb.ErrorCode(err) != upload.code || listing().Generation != cleanGeneration {
			t.Fatalf("unauthorized size or actor altered generation: %v", err)
		}
	}
	_, err = f.UploadReviewedStream(a, req(), io.NopCloser(bytes.NewReader(different)), int64(len(different)), digest)
	if fb.ErrorCode(err) != "files_conflict" || len(listing().Items) != 0 {
		t.Fatalf("unapproved bytes were published: %v", err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	f, err = fb.OpenFolderMedia(disk.Reopen(), binding)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if len(listing().Items) != 0 {
		t.Fatal("unapproved bytes reappeared after restart")
	}
	item, err := f.UploadReviewedStream(a, req(), io.NopCloser(bytes.NewReader(approved)), int64(len(approved)), digest)
	if err != nil || item.SHA256 != digest {
		t.Fatalf("valid retry after reopened stage retirement: %+v %v", item, err)
	}
}

type failLaterMountedBody struct {
	*bytes.Reader
	Reads   int
	Trigger func()
}

func (r *failLaterMountedBody) Read(out []byte) (int, error) {
	r.Reads++
	if r.Reads == 2 {
		r.Trigger()
	}
	return r.Reader.Read(out)
}

func TestMountedFolderLargeStreamDoesNotReplayOrPublishPartial(t *testing.T) {
	a := access("owner", "epoch", "session")
	b := fb.FolderBinding{Store: testStoreID, Owner: a.OwnerID(), Epoch: a.IdentityEpoch(), LargeMediaProfile: fb.MountedFolderMediaProfile}
	initial, err := fb.InitialFolderMedia(b)
	if err != nil {
		t.Fatal(err)
	}
	disk := ft.NewMountedMediaStorage(image(initial))
	f, err := fb.OpenFolderMedia(disk, b)
	if err != nil {
		t.Fatal(err)
	}
	l, err := f.List(a, "root")
	if err != nil {
		t.Fatal(err)
	}
	folder, err := f.Create(a, fb.FolderCreateRequest{Parent: "root", Name: "media", ParentRevision: l.Current.Revision, Version: l.Version, Generation: l.Generation})
	if err != nil {
		t.Fatal(err)
	}
	req := func() fb.FolderUploadRequest {
		t.Helper()
		l, e := f.List(a, folder.ID)
		if e != nil {
			t.Fatal(e)
		}
		return fb.FolderUploadRequest{Parent: folder.ID, Name: "owned.wav", ParentRevision: l.Current.Revision, Version: l.Version, Generation: l.Generation}
	}
	payload := bytes.Repeat([]byte{3, 4, 5, 6}, int(fb.MaxFileBytes/4+1))
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])
	if _, e := f.UploadReviewedStream(a, req(), io.NopCloser(untouchedUpload{t}), int64(len(payload)), digest); fb.ErrorCode(e) != "files_size" {
		t.Fatalf("ordinary upload widened: %v", e)
	}
	if _, e := f.UploadMountedMediaStream(a, req(), io.NopCloser(bytes.NewReader(payload[:33])), int64(len(payload)), digest); fb.ErrorCode(e) != "files_size" {
		t.Fatalf("partial admitted: %v", e)
	}
	if e := f.Close(); e != nil {
		t.Fatal(e)
	}
	disk = disk.Reopen()
	f, err = fb.OpenFolderMedia(disk, b)
	if err != nil {
		t.Fatal(err)
	}
	current, err := f.List(a, folder.ID)
	if err != nil || len(current.Items) != 0 {
		t.Fatalf("partial survived: %v %v", current, err)
	}
	durableBody := &failLaterMountedBody{Reader: bytes.NewReader(payload), Trigger: func() {
		disk.FailOnce(ft.PointWriteBlob, errors.New("owned mounted write failure"))
	}}
	if _, e := f.UploadMountedMediaStream(a, req(), io.NopCloser(durableBody), int64(len(payload)), digest); fb.ErrorCode(e) != "files_storage_uncertain" {
		t.Fatalf("unknown partial write did not fence: %v", e)
	}
	_, stuck := disk.Snapshot()
	if len(stuck) != 1 {
		t.Fatalf("expected retained incomplete blob before cold reopen: %d", len(stuck))
	}
	for _, data := range stuck {
		if len(data) == 0 || len(data) >= len(payload) {
			t.Fatalf("injected failure never committed an exact partial body: %d", len(data))
		}
	}
	if e := f.Close(); e != nil {
		t.Fatal(e)
	}
	disk = disk.Reopen()
	f, err = fb.OpenFolderMedia(disk, b)
	if err != nil {
		t.Fatal(err)
	}
	if _, stuck = disk.Snapshot(); len(stuck) != 0 {
		t.Fatal("old stage blob was not removed after cold reopen")
	}
	item, err := f.UploadMountedMediaStream(a, req(), io.NopCloser(boundedFolderReader{bytes.NewReader(payload), t}), int64(len(payload)), digest)
	if err != nil || item.SHA256 != digest || item.Bytes != int64(len(payload)) {
		t.Fatalf("approved mounted stream failed: %v %v", item, err)
	}
	if e := f.Close(); e != nil {
		t.Fatal(e)
	}
	f, err = fb.OpenFolderMedia(disk.Reopen(), b)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	current, err = f.List(a, folder.ID)
	if err != nil || len(current.Items) != 1 || current.Items[0] != item {
		t.Fatalf("committed exact asset absent after reopen: %v %v", current, err)
	}
}

type controlledMediaCapacity struct {
	*ft.Storage
	t     *testing.T
	want  int64
	calls int
}

func (bc *controlledMediaCapacity) CheckMountedMediaRoom(size int64) error {
	bc.calls++
	if size != bc.want {
		bc.t.Fatalf("capacity checked for %d, wanted %d", size, bc.want)
	}
	return &fb.Error{Code: "files_capacity"}
}

func TestMountedFolderChecksCapacityBeforeReadingOrStaging(t *testing.T) {
	a := access("owner", "epoch", "session")
	b := fb.FolderBinding{Store: testStoreID, Owner: a.OwnerID(), Epoch: a.IdentityEpoch(), LargeMediaProfile: fb.MountedFolderMediaProfile}
	initial, err := fb.InitialFolderMedia(b)
	if err != nil {
		t.Fatal(err)
	}
	size := fb.MaxFolderUploadBytes + 4
	disk := &controlledMediaCapacity{Storage: ft.NewMountedMediaStorage(image(initial)), t: t, want: size}
	f, err := fb.OpenFolderMedia(disk, b)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	root, err := f.List(a, "root")
	if err != nil {
		t.Fatal(err)
	}
	dir, err := f.Create(a, fb.FolderCreateRequest{Parent: "root", Name: "approved", ParentRevision: root.Current.Revision, Version: root.Version, Generation: root.Generation})
	if err != nil {
		t.Fatal(err)
	}
	v, err := f.List(a, dir.ID)
	if err != nil {
		t.Fatal(err)
	}
	req := fb.FolderUploadRequest{Parent: dir.ID, Name: "capacity.wav", ParentRevision: v.Current.Revision, Version: v.Version, Generation: v.Generation}
	before, _ := disk.Snapshot()
	_, err = f.UploadMountedMediaStream(a, req, io.NopCloser(untouchedUpload{t}), size, strings.Repeat("1", 64))
	if fb.ErrorCode(err) != "files_capacity" || disk.calls != 1 {
		t.Fatalf("capacity result: %v calls=%d", err, disk.calls)
	}
	after, blobs := disk.Snapshot()
	if before.Identity != after.Identity || !bytes.Equal(before.Raw, after.Raw) || len(blobs) != 0 {
		t.Fatal("preflight refusal changed catalog or blobs")
	}
}

func TestMountedFolderPreviewsExactDestinationWithoutMutation(t *testing.T) {
	a := access("owner", "epoch", "session")
	b := fb.FolderBinding{Store: testStoreID, Owner: a.OwnerID(), Epoch: a.IdentityEpoch(), LargeMediaProfile: fb.MountedFolderMediaProfile}
	raw, err := fb.InitialFolderMedia(b)
	if err != nil {
		t.Fatal(err)
	}
	disk := ft.NewMountedMediaStorage(image(raw))
	f, err := fb.OpenFolderMedia(disk, b)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	root, err := f.List(a, "root")
	if err != nil {
		t.Fatal(err)
	}
	folder, err := f.Create(a, fb.FolderCreateRequest{Parent: "root", Name: "Reviewed media", ParentRevision: root.Current.Revision, Version: root.Version, Generation: root.Generation})
	if err != nil {
		t.Fatal(err)
	}
	v, err := f.List(a, folder.ID)
	if err != nil {
		t.Fatal(err)
	}
	req := fb.FolderUploadRequest{Parent: folder.ID, Name: "reviewed.wav", ParentRevision: folder.Revision, Version: v.Version, Generation: v.Generation}
	before, _ := disk.Snapshot()
	size, digest := fb.MaxFolderUploadBytes+4, strings.Repeat("d", 64)
	if got, e := f.PreviewMountedMedia(a, req, size, digest); e != nil || got != folder {
		t.Fatalf("preview %+v %v", got, e)
	}
	stale := req
	stale.Generation++
	if _, e := f.PreviewMountedMedia(a, stale, size, digest); fb.ErrorCode(e) != "files_conflict" {
		t.Fatalf("stale preview: %v", e)
	}
	if _, e := f.PreviewMountedMedia(access("someone-else", "epoch", "session"), req, size, digest); fb.ErrorCode(e) != "files_forbidden" {
		t.Fatalf("outsider preview: %v", e)
	}
	after, blobs := disk.Snapshot()
	if before.Identity != after.Identity || !bytes.Equal(before.Raw, after.Raw) || len(blobs) != 0 {
		t.Fatal("preview changed catalog or blob")
	}
}
