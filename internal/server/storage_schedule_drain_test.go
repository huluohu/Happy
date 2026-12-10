package server

import (
	"context"
	"testing"
	"time"

	"happy.local/happy/internal/core"
)

func TestBaiduPairStopWaitsForWorkerDrain(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	active, stop := context.WithCancel(ctx)
	defer stop()
	drained := make(chan struct{})
	s := Server{storageSchedule: &storageScheduleJob{
		provider: baiduPairSchedule,
		owner:    core.Principal{Session: "owner-fixture"},
		status:   storageScheduleStatus{State: "stopped"},
		done:     drained,
		cancel:   stop,
	}}
	if !s.stopStorageSchedule(ctx, "different-session", baiduPairSchedule) {
		t.Fatal("another session unexpectedly acquired the wait")
	}
	if active.Err() != nil {
		t.Fatal("another session canceled the worker")
	}
	result := make(chan bool, 1)
	go func() { result <- s.stopStorageSchedule(ctx, "owner-fixture", baiduPairSchedule) }()
	select {
	case <-result:
		t.Fatal("stop acknowledged before the exact worker released its storage references")
	case <-active.Done():
		if ctx.Err() != nil {
			t.Fatal("the exact worker was never canceled")
		}
	}
	select {
	case <-result:
		t.Fatal("stop acknowledged with the drain still open")
	default:
	}
	close(drained)
	select {
	case ok := <-result:
		if !ok {
			t.Fatal("stop refused a fully drained worker")
		}
	case <-ctx.Done():
		t.Fatal("stop ignored completed drain")
	}
}
