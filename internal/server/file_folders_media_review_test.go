package server

import (
	"strings"
	"sync"
	"testing"
	"time"

	fb "happy.local/happy/internal/filebrowser"
)

func mountedMediaReviewFixture() (mountedMediaReviewOwner, mountedMediaReviewScope, mountedMediaProposal) {
	return mountedMediaReviewOwner{"owner", "epoch", "session", 5, 6},
		mountedMediaReviewScope{"store", "https://owned.invalid", 100, 200, 3, 4},
		mountedMediaProposal{
			Upload: fb.FolderUploadRequest{Parent: "d-" + strings.Repeat("a", 32), Name: "test.wav", ParentRevision: 1, Version: 1, Generation: 2},
			Bytes:  fb.MaxFolderUploadBytes + 4, SHA256: strings.Repeat("a", 64),
		}
}

func TestMountedMediaReviewExactScopeAndConcurrentSingleUse(t *testing.T) {
	owner, mount, req := mountedMediaReviewFixture()
	now := time.Now()
	var stage mountedMediaReviewStage
	r, err := stage.issue(owner, mount, req, now)
	if err != nil || r.ID == "" || r.Proposal != req || !r.Expires.Equal(now.Add(mountedMediaReviewLifetime)) {
		t.Fatalf("issue: %+v %v", r, err)
	}
	other := owner
	other.authVersion++
	if _, e := stage.consume(other, mount, r.ID, req.Bytes, now); fb.ErrorCode(e) != "files_forbidden" {
		t.Fatalf("retired authority: %v", e)
	}
	if _, e := stage.consume(owner, mount, strings.Repeat("0", 32), req.Bytes, now); fb.ErrorCode(e) != "files_expired" {
		t.Fatalf("incorrect review: %v", e)
	}
	if _, e := stage.issue(owner, mount, req, now); fb.ErrorCode(e) != "files_busy" {
		t.Fatalf("overlapping issue: %v", e)
	}
	var wg sync.WaitGroup
	done := make(chan error, 2)
	for range 2 {
		wg.Go(func() {
			p, e := stage.consume(owner, mount, r.ID, req.Bytes, now)
			if e == nil && p != req {
				t.Errorf("substituted proposal: %+v", p)
			}
			done <- e
		})
	}
	wg.Wait()
	a, b := <-done, <-done
	if a == nil {
		a, b = b, a
	}
	if b != nil || fb.ErrorCode(a) != "files_expired" {
		t.Fatalf("single-use results: %v %v", a, b)
	}
}

func TestMountedMediaReviewRetiresChangedPlacementFramingAndTime(t *testing.T) {
	owner, mount, req := mountedMediaReviewFixture()
	now := time.Now()
	for _, tc := range []struct {
		name   string
		mutate func(*mountedMediaReviewScope, *int64, *time.Time)
		code   string
	}{
		{"same-store-mount-rebound", func(s *mountedMediaReviewScope, _ *int64, _ *time.Time) { s.mountID++ }, "files_conflict"},
		{"different-origin", func(s *mountedMediaReviewScope, _ *int64, _ *time.Time) { s.origin = "https://different.invalid" }, "files_conflict"},
		{"wrong-size", func(_ *mountedMediaReviewScope, n *int64, _ *time.Time) { *n-- }, "files_size"},
		{"expired", func(_ *mountedMediaReviewScope, _ *int64, n *time.Time) { *n = n.Add(mountedMediaReviewLifetime) }, "files_expired"},
		{"clock-regress", func(_ *mountedMediaReviewScope, _ *int64, n *time.Time) { *n = n.Add(-time.Nanosecond) }, "files_expired"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stage mountedMediaReviewStage
			r, e := stage.issue(owner, mount, req, now)
			if e != nil {
				t.Fatal(e)
			}
			s, n, at := mount, req.Bytes, now
			tc.mutate(&s, &n, &at)
			if _, e = stage.consume(owner, s, r.ID, n, at); fb.ErrorCode(e) != tc.code {
				t.Fatalf("refusal: %v", e)
			}
			if _, e = stage.consume(owner, mount, r.ID, req.Bytes, now); fb.ErrorCode(e) != "files_expired" {
				t.Fatalf("old review reusable: %v", e)
			}
		})
	}
	for _, change := range []func(*mountedMediaProposal){
		func(p *mountedMediaProposal) { p.Upload.Parent = "root" },
		func(p *mountedMediaProposal) { p.Upload.Name = "../test.wav" },
		func(p *mountedMediaProposal) { p.Upload.Name = "script.exe" },
		func(p *mountedMediaProposal) { p.Upload.ParentRevision = 0 },
		func(p *mountedMediaProposal) { p.SHA256 = strings.Repeat("A", 64) },
		func(p *mountedMediaProposal) { p.Bytes = fb.MaxFolderUploadBytes },
	} {
		var stage mountedMediaReviewStage
		bad := req
		change(&bad)
		if r, e := stage.issue(owner, mount, bad, now); e == nil || r.ID != "" {
			t.Fatalf("invalid proposal received review: %+v %v", r, e)
		}
	}
}
