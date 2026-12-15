package server

import (
	"context"
	"testing"
	"time"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
)

func TestOfficial115InboundPlacementReceipt(t *testing.T) {
	for _, phase := range []string{"changed", "unknown during stop", "partial write during stop"} {
		t.Run(phase, func(t *testing.T) {
			s := enrolledFixture(t)
			intent := request(s, "GET", "/api/auth/mode", "", nil).Result().Cookies()[0]
			login := request(s, "POST", "/api/login", `{"username":"fixture-owner","password":"synthetic enrolled server fixture"}`, intent)
			if login.Code != 200 {
				t.Fatal("login failed", login.Code)
			}
			owner := s.sessions[login.Result().Cookies()[0].Value].principal
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			source := &inboundReceiptSource{ctx: ctx}
			job := &storageScheduleJob{provider: cloudstorage.Official115Provider, owner: owner, source: source, cancel: cancel, done: make(chan struct{})}
			original := core.MountedFolderMediaReviewScope{MountID: 123, Inode: 456}
			if err := job.baiduPairMedia.observe(original, nil); err != nil {
				t.Fatal(err)
			}
			copied, calls := 0, 0
			s.runStorageSchedule(ctx, job, func(context.Context, *storageScheduleJob) (storageScheduleStatus, error) {
				calls++
				if calls != 1 {
					t.Fatal("retried a terminal round")
				}
				if phase != "changed" {
					cancel()
				}
				switch phase {
				case "partial write during stop":
					copied = 1
					return storageScheduleStatus{Copied: copied}, errStorageScheduleWrite
				case "unknown during stop":
					return storageScheduleStatus{}, job.baiduPairMedia.verifyInbound(original, context.Canceled)
				default:
					changed := original
					changed.MountID++
					return storageScheduleStatus{}, job.baiduPairMedia.verifyInbound(changed, nil)
				}
			})
			got := job.status
			if calls != 1 || got.Active || got.State != "check-local" || got.Next != nil || got.Copied != copied || got.Rounds != 1 ||
				source.revoked || job.source != nil || job.baiduPairMedia.observed || job.baiduPairReceiptRevision != "" {
				t.Fatalf("wrong local reconciliation or retained placement: %+v", got)
			}
		})
	}
}

func TestOfficial115RunSelectionAndTotals(t *testing.T) {
	s := enrolledFixture(t)
	intent := request(s, "GET", "/api/auth/mode", "", nil).Result().Cookies()[0]
	login := request(s, "POST", "/api/login", `{"username":"fixture-owner","password":"synthetic enrolled server fixture"}`, intent)
	if login.Code != 200 {
		t.Fatal("login", login.Code)
	}
	p := s.sessions[login.Result().Cookies()[0].Value].principal
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	const id = "0123456789abcdef0123456789abcdef0123456789abcdef"
	j := &storageScheduleJob{provider: cloudstorage.Official115Provider, owner: p, source: &inboundReceiptSource{ctx: ctx}, cancel: cancel, done: make(chan struct{}), status: storageScheduleStatus{Active: true, Official115Job: id}}
	s.storageSchedule = j
	other := p
	other.AuthVersion++
	if official115Slot(j, other) != "idle" || official115Slot(j, p) != id ||
		s.stopReviewedStorageSchedule(ctx, other, j.provider, id) || s.stopReviewedStorageSchedule(ctx, p, j.provider, "b"+id[1:]) || ctx.Err() != nil {
		t.Fatal("a replaced receipt could stop the job")
	}
	s.storageScheduleInterval = time.Millisecond
	n := 0
	s.runStorageSchedule(ctx, j, func(context.Context, *storageScheduleJob) (storageScheduleStatus, error) {
		n++
		if n < 3 {
			return storageScheduleStatus{Copied: n}, nil
		}
		return storageScheduleStatus{}, errBaiduPairMedia
	})
	if n != 3 || j.status.State != "check-local" || j.status.Active || j.status.TotalCopied != 3 || j.status.Copied != 0 || j.status.Official115Job != id {
		t.Fatal("original local counts lost", j.status)
	}
}
