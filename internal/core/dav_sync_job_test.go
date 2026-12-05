package core

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"happy.local/happy/internal/davsource"
)

func TestDAVSyncJobTransitionFencesAndRecognizesDue(t *testing.T) {
	at := time.Date(2026, 12, 2, 2, 40, 0, 0, time.UTC)
	j := davSyncJobState{Version: 1, Job: strings.Repeat("a", 64), Phase: "ready", Next: at}
	stored := []davSyncJobState{}
	save := func(s davSyncJobState) error { stored = append(stored, s); return nil }
	run := func(context.Context) (davsource.SyncReceipt, error) {
		if len(stored) != 1 || stored[0].Phase != "attempting" || stored[0].Runs != 1 {
			t.Fatal("network before durable fence", stored)
		}
		return davsource.SyncReceipt{State: "unconfirmed", Failed: "target.txt"}, davsource.ErrWriteUnconfirmed
	}
	if _, e := advanceDAVSyncJob(t.Context(), j, at.Add(-time.Second), 5*time.Minute, save, run, func() time.Time { return at }); e != nil || len(stored) != 0 {
		t.Fatal("early run", e, stored)
	}
	state, e := advanceDAVSyncJob(t.Context(), j, at, 5*time.Minute, save, run, func() time.Time { return at })
	if e != nil || state.Phase != "blocked" || state.Last.Failed != "target.txt" || len(stored) != 2 {
		t.Fatal(state, e, stored)
	}
	for _, st := range []davSyncJobState{state, stored[0]} {
		_, e := advanceDAVSyncJob(t.Context(), st, at.Add(time.Hour), 5*time.Minute, save, func(context.Context) (davsource.SyncReceipt, error) {
			t.Fatal("unsafe automatic retry")
			return davsource.SyncReceipt{}, nil
		}, func() time.Time { return at })
		if !errors.Is(e, ErrDAVSyncJobStopped) {
			t.Fatal("retry not fenced", e)
		}
	}
}

func TestDAVSyncJobDurabilityAndNoCatchUpBurst(t *testing.T) {
	at := time.Unix(100000, 0).UTC()
	state := davSyncJobState{Version: 1, Job: strings.Repeat("b", 64), Phase: "ready", Next: at}
	run := func(context.Context) (davsource.SyncReceipt, error) {
		t.Fatal("a failed journal flush must not allow a remote operation")
		return davsource.SyncReceipt{}, nil
	}
	attempt, err := advanceDAVSyncJob(t.Context(), state, at, time.Minute, func(davSyncJobState) error {
		return errDAVSyncJobJournal
	}, run, func() time.Time { return at })
	if err != errDAVSyncJobJournal || attempt.Phase != "attempting" {
		t.Fatal(attempt, err)
	}
	start := at.Add(24 * time.Hour)
	end := start.Add(75 * time.Second)
	result, err := advanceDAVSyncJob(t.Context(), state, start, time.Minute, func(davSyncJobState) error {
		return nil
	}, func(context.Context) (davsource.SyncReceipt, error) {
		return davsource.SyncReceipt{State: "completed"}, nil
	}, func() time.Time { return end })
	if err != nil || result.Runs != 1 || !result.Next.Equal(end.Add(time.Minute)) {
		t.Fatal("missed time slots must not cause catch-up work", result, err)
	}
}
