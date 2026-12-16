package server

import (
	"context"
	"time"

	"happy.local/happy/internal/cloudstorage"
)

const storageScheduleLifetime = 30 * time.Minute
const storageScheduleDrainWait = 5 * time.Second
const baiduUploadSchedule = "baidu-upload"
const baiduPairSchedule = "baidu-pair"
const alipanPairSchedule = "alipan-pair"

func isBaiduSchedule(provider string) bool {
	return provider == "baidu" || provider == baiduUploadSchedule || provider == baiduPairSchedule
}

func officialInboundSchedule(provider string) bool {
	return provider == cloudstorage.Official115Provider || provider == cloudstorage.OfficialAlipanProvider
}

type scheduledSourceBinding interface {
	Context() context.Context
	Name() string
	Active() bool
}

// The receipt describes the actual worker deadline, never a future renewal.
// The source may expire before either the local cap or its parent context.
func newStorageScheduleWindow(source scheduledSourceBinding, provider string) (context.Context, context.CancelFunc, *time.Time) {
	ends := time.Now().Add(storageScheduleLifetime)
	if bounded, ok := source.(interface{ Deadline() time.Time }); ok {
		if grant := bounded.Deadline(); grant.Before(ends) {
			ends = grant
		}
	}
	ctx, cancel := context.WithDeadline(source.Context(), ends)
	if !officialInboundSchedule(provider) && provider != alipanPairSchedule && !isBaiduSchedule(provider) {
		return ctx, cancel, nil
	}
	deadline, _ := ctx.Deadline()
	return ctx, cancel, &deadline
}

func awaitStorageScheduleDrain(ctx context.Context, job *storageScheduleJob) bool {
	wait, cancel := context.WithTimeout(ctx, storageScheduleDrainWait)
	defer cancel()
	select {
	case <-job.done:
		return true
	case <-wait.Done():
		return false
	}
}
