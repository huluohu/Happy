package server

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"happy.local/happy/internal/cloudstorage"
)

// The one-way upload tasks of the two reference write channels are paired
// tasks without the import direction: same classification, per-direction
// receipts and terminal states as their pair.
func TestUploadOnlySchedulesShareTheirPairClassification(t *testing.T) {
	for _, provider := range []string{reference115UploadSchedule, alipanUploadSchedule} {
		if !storagePaired(provider) || !uploadOnlySchedule(provider) {
			t.Fatal("one-way upload task is not a paired schedule", provider)
		}
	}
	if isBaiduSchedule(reference115UploadSchedule) || isBaiduSchedule(alipanUploadSchedule) ||
		officialInboundSchedule(reference115UploadSchedule) || officialInboundSchedule(alipanUploadSchedule) ||
		uploadOnlySchedule(reference115PairSchedule) || uploadOnlySchedule(alipanPairSchedule) {
		t.Fatal("one-way upload task borrowed another family")
	}
	if !isReference115Pair(reference115PairSchedule) || !isReference115Pair(reference115UploadSchedule) ||
		isReference115Pair(alipanPairSchedule) || isReference115Pair(alipanUploadSchedule) ||
		!isAlipanPair(alipanPairSchedule) || !isAlipanPair(alipanUploadSchedule) ||
		isAlipanPair(reference115PairSchedule) || isAlipanPair(reference115UploadSchedule) {
		t.Fatal("channel families crossed")
	}
	wire := []byte(`{"uploaded":1,"imported":0,"kept":1,"stopped":true,"steps":[{"name":"a.txt","direction":"upload","state":"verified"},{"name":"b.txt","direction":"upload","state":"unknown"}]}`)
	var result cloudstorage.BaiduPairView
	if err := json.Unmarshal(wire, &result); err != nil {
		t.Fatal(err)
	}
	want := []storageSchedulePairRow{{"a.txt", "upload", "verified"}, {"b.txt", "upload", "unknown"}}
	for _, provider := range []string{reference115UploadSchedule, alipanUploadSchedule} {
		if out := regionalScheduledPairStatus(provider, result); out.Uploaded != 1 || out.Imported != 0 || out.Kept != 1 || !slices.Equal(out.PairRows, want) {
			t.Fatalf("stopped one-way round lost its per-direction receipt: %+v", out)
		}
		result.Stopped = false
		if out := regionalScheduledPairStatus(provider, result); len(out.PairRows) != 0 || out.Uploaded != 1 || out.Kept != 1 {
			t.Fatalf("completed one-way round changed the compact summary: %+v", out)
		}
		result.Stopped = true
	}
}

func TestUploadOnlyScheduleLoopStates(t *testing.T) {
	s, owner, _ := baiduDisconnectFixture(t)
	for _, tc := range []struct {
		name, provider, state string
		failure               error
		rows, uploaded        int
	}{
		{"alipan lost create reply", alipanUploadSchedule, "alipan-upload-unknown", cloudstorage.ErrAlipanPairUploadUnknown, 2, 1},
		{"alipan folder out of scope", alipanUploadSchedule, "alipan-scope-stopped", cloudstorage.ErrAlipanPairScope, 0, 0},
		{"alipan other failure", alipanUploadSchedule, "pair-stopped", cloudstorage.ErrIncomplete, 2, 1},
		{"115 other failure", reference115UploadSchedule, "pair-stopped", cloudstorage.ErrIncomplete, 2, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			job := &storageScheduleJob{provider: tc.provider, owner: owner, source: baiduDrainSource{ctx},
				cancel: cancel, done: make(chan struct{}), status: storageScheduleStatus{State: "waiting", Active: true}}
			calls := 0
			s.runStorageSchedule(ctx, job, func(context.Context, *storageScheduleJob) (storageScheduleStatus, error) {
				calls++
				return storageScheduleStatus{Uploaded: 1, PairRows: []storageSchedulePairRow{
					{"a.txt", "upload", "verified"}, {"b.txt", "upload", "unknown"},
				}}, tc.failure
			})
			got := job.status
			if calls != 1 || got.Active || got.Next != nil || got.State != tc.state || got.TotalUploaded != tc.uploaded ||
				got.TotalImported != 0 || len(got.PairRows) != tc.rows {
				t.Fatalf("incorrect one-way receipt: %+v", got)
			}
		})
	}
}
