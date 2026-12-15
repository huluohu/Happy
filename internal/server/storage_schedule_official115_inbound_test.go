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
