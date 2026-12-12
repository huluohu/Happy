package server

import (
	"context"
	"testing"
	"time"
)

func TestBaiduRunDrainWaitsForRelease(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	lease, revoke := context.WithCancel(ctx)
	worker, cancel := context.WithCancel(lease)
	defer cancel()
	done := make(chan struct{})
	release := make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	cleaning := make(chan struct{})
	go func() {
		defer close(done)
		<-worker.Done()
		close(cleaning)
		<-release
	}()
	revoke()
	<-cleaning
	run := baiduDrainRun{done, lease, cancel}
	expired, expire := context.WithCancel(ctx)
	expire()
	if drainBaiduRun(expired, done, run) {
		t.Fatal("worker entering cleanup is not a release receipt")
	}
	// The worker clears its source before the deferred close(done).
	run.lease = nil
	if drainBaiduRun(expired, done, run) {
		t.Fatal("a cleared source is not a receipt")
	}
	close(release)
	if !drainBaiduRun(ctx, done, run) {
		t.Fatal("released original worker was not acknowledged")
	}
	if !drainBaiduRun(expired, done, run) {
		t.Fatal("closed release channel was not recognized")
	}
}

func TestBaiduRunDrainPreservesReplacement(t *testing.T) {
	request, end := context.WithCancel(t.Context())
	end()
	prior := make(chan struct{})
	close(prior)
	lease, revoke := context.WithCancel(t.Context())
	defer revoke()
	worker, cancel := context.WithCancel(lease)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-worker.Done()
	}()
	run := baiduDrainRun{done, lease, cancel}
	if !drainBaiduRun(request, prior, run) || worker.Err() != nil {
		t.Fatal("old disconnect followed the fresh lease")
	}
	if drainBaiduRun(request, done, run) || worker.Err() != nil {
		t.Fatal("an unrevoked original lease was canceled or acknowledged")
	}
	if !drainBaiduRun(request, prior, baiduDrainRun{}) {
		t.Fatal("no owned job remained")
	}
	revoke()
	<-done
}

func TestBaiduRunAdmittedDuringRevocation(t *testing.T) {
	lease, revoke := context.WithCancel(t.Context())
	revoke()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	defer close(done)
	run := baiduDrainRun{done, lease, cancel}
	if drainBaiduRun(t.Context(), nil, run) || ctx.Err() != nil {
		t.Fatal("a newly admitted, already revoked run must drain independently")
	}
}
