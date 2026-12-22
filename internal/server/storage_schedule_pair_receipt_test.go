package server

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"happy.local/happy/internal/cloudstorage"
)

// These are the destination states returned by the existing pair executor.
// A verified transfer must not disappear when its sibling is indeterminate.
func TestRegionalScheduledPairProjectsPartialReceipts(t *testing.T) {
	wire := []byte(`{"uploaded":1,"imported":0,"kept":2,"stopped":true,"steps":[{"name":"accepted.txt","direction":"upload","state":"verified"},{"name":"response-lost.txt","direction":"upload","state":"unknown"},{"name":"waiting.txt","direction":"import","state":"not-started"}]}`)
	var result cloudstorage.BaiduPairView
	if err := json.Unmarshal(wire, &result); err != nil {
		t.Fatal(err)
	}
	want := []storageSchedulePairRow{
		{"accepted.txt", "upload", "verified"},
		{"response-lost.txt", "upload", "unknown"},
		{"waiting.txt", "import", "not-started"},
	}
	for _, provider := range []string{baiduPairSchedule, reference115PairSchedule, reference115UploadSchedule, alipanPairSchedule, alipanUploadSchedule, quarkPairSchedule} {
		t.Run(provider, func(t *testing.T) {
			out := regionalScheduledPairStatus(provider, result)
			if out.Uploaded != 1 || out.Imported != 0 || out.Kept != 2 || !slices.Equal(out.PairRows, want) {
				t.Fatalf("partial receipt lost: %+v", out)
			}
		})
	}
	result.Stopped = false
	for _, provider := range []string{baiduPairSchedule, reference115PairSchedule, reference115UploadSchedule, alipanPairSchedule, alipanUploadSchedule} {
		t.Run(provider+"/success", func(t *testing.T) {
			out := regionalScheduledPairStatus(provider, result)
			if len(out.PairRows) != 0 || out.Uploaded != 1 || out.Kept != 2 {
				t.Fatalf("changed existing compact success summary: %+v", out)
			}
		})
	}
	if out := regionalScheduledPairStatus(quarkPairSchedule, result); !slices.Equal(out.PairRows, want) {
		t.Fatalf("changed existing Quark receipt: %+v", out)
	}
}

func TestBaiduPairTerminalUploadProof(t *testing.T) {
	s, owner, _ := baiduDisconnectFixture(t)
	for _, tc := range []struct {
		name, state string
		failure     error
		proof       bool
	}{
		{"first missing reply", "check-remote", cloudstorage.ErrBaiduUploadUncertain, true},
		{"prior reservation", "check-remote", cloudstorage.ErrBaiduScheduledWrite, true},
		{"missing proof", "check-remote", cloudstorage.ErrBaiduUploadUncertain, false},
		{"reservation without proof", "check-remote", cloudstorage.ErrBaiduScheduledWrite, false},
		{"lost grant and reply", "check-remote", errors.Join(cloudstorage.ErrBaiduGrant, cloudstorage.ErrBaiduUploadUncertain), false},
		{"grant only", "auth-failed", cloudstorage.ErrBaiduGrant, false},
		{"unrelated failure", "pair-stopped", cloudstorage.ErrIncomplete, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			job := &storageScheduleJob{provider: baiduPairSchedule, owner: owner, source: baiduDrainSource{ctx},
				cancel: cancel, done: make(chan struct{}), status: storageScheduleStatus{State: "waiting", Active: true}}
			calls := 0
			s.runStorageSchedule(ctx, job, func(context.Context, *storageScheduleJob) (storageScheduleStatus, error) {
				calls++
				result := storageScheduleStatus{Uploaded: 1, PairRows: []storageSchedulePairRow{
					{"first.txt", "upload", "verified"}, {"other.txt", "upload", "unknown"},
				}}
				if tc.proof {
					result.baiduPairProof = cloudstorage.BaiduFileDigest{Name: "other.txt", Size: 1, SHA256: strings.Repeat("a", 64)}
				}
				return result, tc.failure
			})
			got := job.status
			if calls != 1 || got.Active || got.Next != nil || got.State != tc.state || got.TotalUploaded != 1 ||
				got.TotalImported != 0 || (baiduTerminalPairCheckName(got) == "other.txt") != tc.proof {
				t.Fatalf("incorrect terminal receipt: %+v", got)
			}
		})
	}
}
