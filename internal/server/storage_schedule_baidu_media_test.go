package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"happy.local/happy/internal/core"
)

func TestBaiduPairMediaAdmission(t *testing.T) {
	type placement = core.MountedFolderMediaReviewScope
	live := placement{
		Store: "store", Session: "session", Epoch: "epoch", IdentityVersion: 1,
		MountID: 123, Inode: 456, DeviceMajor: 8, DeviceMinor: 2,
	}
	var approved baiduPairPlacement
	if err := approved.observe(live, nil); err != nil || !approved.observed || approved.scope != live {
		t.Fatal("first live observation failed")
	}
	for _, change := range []string{"same", "mount", "inode", "major", "minor", "store", "session", "epoch", "version", "ordinary", "unavailable"} {
		t.Run(change, func(t *testing.T) {
			observed := live
			var failure error
			switch change {
			case "mount":
				observed.MountID++
			case "inode":
				observed.Inode++
			case "major":
				observed.DeviceMajor++
			case "minor":
				observed.DeviceMinor++
			case "store":
				observed.Store += "-other"
			case "session":
				observed.Session += "-other"
			case "epoch":
				observed.Epoch += "-other"
			case "version":
				observed.IdentityVersion++
			case "ordinary":
				observed = placement{}
			case "unavailable":
				failure = errors.New("unique mount identity not available")
			}
			err := approved.observe(observed, failure)
			if (err == nil) != (change == "same") || approved.scope != live {
				t.Fatal("admission silently replaced original placement", err)
			}
			if err != nil && !errors.Is(err, errBaiduPairMedia) {
				t.Fatal("wrong stop cause", err)
			}
		})
	}
	var ordinary baiduPairPlacement
	if ordinary.observe(placement{}, nil) != nil ||
		ordinary.observe(placement{}, nil) != nil ||
		!errors.Is(ordinary.observe(live, nil), errBaiduPairMedia) {
		t.Fatal("ordinary schedule changed media profile")
	}
	var missing baiduPairPlacement
	err := missing.observe(placement{}, errors.New("no unique ID"))
	if missing.observed || !errors.Is(err, errBaiduPairMedia) {
		t.Fatal("unknown placement accepted as an ordinary library")
	}
	w := httptest.NewRecorder()
	pairAdmissionProblem(w, err)
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "baidu_pair_media_unavailable") {
		t.Fatal("missing typed refusal", w.Code)
	}
}

func TestBaiduUploadMediaStopRetainsEffects(t *testing.T) {
	s, owner, _ := baiduDisconnectFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	job := &storageScheduleJob{provider: baiduUploadSchedule, owner: owner, source: baiduDrainSource{ctx},
		cancel: cancel, done: make(chan struct{}), status: storageScheduleStatus{State: "waiting", Active: true}}
	live := core.MountedFolderMediaReviewScope{MountID: 42, Inode: 10}
	if err := job.baiduPairMedia.observe(live, nil); err != nil {
		t.Fatal(err)
	}
	s.storageScheduleInterval = time.Millisecond
	calls := 0
	s.runStorageSchedule(ctx, job, func(context.Context, *storageScheduleJob) (storageScheduleStatus, error) {
		calls++
		if calls == 1 {
			return storageScheduleStatus{Copied: 1}, nil
		}
		if calls != 2 {
			t.Fatal("retried a changed upload volume")
		}
		live.MountID++
		return storageScheduleStatus{Copied: 1}, job.baiduPairMedia.observe(live, nil)
	})
	got := job.status
	if calls != 2 || got.Active || got.Next != nil || got.State != "pair-media-unavailable" ||
		got.Copied != 1 || got.CheckUploadName != "" || job.source != nil || job.baiduPairMedia.observed {
		t.Fatalf("unverified upload volume did not stop cleanly: %+v", got)
	}
}

func TestBaiduPairMediaStopRetainsEffects(t *testing.T) {
	s, owner, _ := baiduDisconnectFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	job := &storageScheduleJob{provider: baiduPairSchedule, owner: owner, source: baiduDrainSource{ctx},
		cancel: cancel, done: make(chan struct{}), status: storageScheduleStatus{State: "waiting", Active: true}}
	live := core.MountedFolderMediaReviewScope{MountID: 42, Inode: 10}
	if err := job.baiduPairMedia.observe(live, nil); err != nil {
		t.Fatal(err)
	}
	s.storageScheduleInterval = time.Millisecond
	calls := 0
	s.runStorageSchedule(ctx, job, func(context.Context, *storageScheduleJob) (storageScheduleStatus, error) {
		calls++
		if calls == 1 {
			return storageScheduleStatus{Imported: 1}, nil
		}
		if calls != 2 {
			t.Fatal("retried a changed mount")
		}
		live.MountID++
		return storageScheduleStatus{Uploaded: 1}, job.baiduPairMedia.observe(live, nil)
	})
	got := job.status
	if calls != 2 || got.Active || got.Next != nil || got.State != "pair-media-unavailable" ||
		got.TotalUploaded != 1 || got.TotalImported != 1 || job.source != nil || job.baiduPairMedia.observed {
		t.Fatalf("lost effects, retained placement or scheduled retry: %+v", got)
	}
}
