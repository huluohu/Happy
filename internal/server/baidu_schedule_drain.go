package server

import "context"

type baiduDrainRun struct {
	done   <-chan struct{}
	lease  context.Context
	cancel context.CancelFunc
}

// drainBaiduRun waits only for the invocation captured before the owner
// disconnected. Each admission allocates a fresh done channel and cannot
// replace an earlier run until that channel has closed. A terminal status
// and a cleared source can both be visible before the deferred close.
func drainBaiduRun(ctx context.Context, before <-chan struct{}, run baiduDrainRun) bool {
	if run.done == nil {
		return true
	}
	select {
	case <-run.done:
		return true
	default:
	}
	live := run.lease != nil && run.lease.Err() == nil
	if run.done != before {
		// A later grant may already be running. Never cancel it, and do
		// not report success for a replacement still draining revocation.
		return live
	}
	if live {
		return false
	}
	run.cancel()
	select {
	case <-run.done:
		return true
	case <-ctx.Done():
		return false
	}
}
