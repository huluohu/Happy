package server

import (
	"context"
	"errors"
	"testing"
)

func TestDrainStorageSchedulesWaitsForWorkerEvenAfterLastStatus(t *testing.T) {
	worker, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	s := &Server{storageSchedule: &storageScheduleJob{
		cancel: cancel,
		done:   done,
		status: storageScheduleStatus{State: "stopped"},
	}}
	// The worker has published its final status, but may still hold open
	// storage references while releasing them. A timed-out caller cannot
	// assume that the storage is safe to archive.
	bounded, stop := context.WithCancel(context.Background())
	stop()
	if err := s.DrainStorageSchedules(bounded); !errors.Is(err, context.Canceled) {
		t.Fatalf("drain reported success before the worker exited: %v", err)
	}
	if !s.storageScheduleClosing || worker.Err() != context.Canceled {
		t.Fatal("drain failed to close admission or cancel the worker")
	}
	close(done)
	if err := s.DrainStorageSchedules(bounded); err != nil {
		t.Fatal("already complete drain is safely repeatable", err)
	}
}

func TestDrainStorageSchedulesOnIdleServer(t *testing.T) {
	s := &Server{}
	if err := s.DrainStorageSchedules(t.Context()); err != nil || !s.storageScheduleClosing {
		t.Fatalf("empty shutdown: %v", err)
	}
}
