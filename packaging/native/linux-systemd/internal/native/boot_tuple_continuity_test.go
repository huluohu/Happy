package native

import (
	"context"
	"testing"
)

type bootContinuityHost struct {
	*transitionHost
	replaced     bool
	observations []ProcessTuple
}

func (h *bootContinuityHost) HealthAndOwnership(ctx context.Context, r Release, o Owner) (ProcessHealth, error) {
	p, err := h.transitionHost.HealthAndOwnership(ctx, r, o)
	if err != nil {
		return p, err
	}
	if h.replaced {
		// Same manager PID, executable and service cgroup, but another
		// kernel process lifetime and independently owned listening socket.
		p.StartTime++
		p.ListenSocketInode++
		p.Before.StartTime = p.StartTime
		p.After.StartTime = p.StartTime
		p.Before.ListenSocketInode = p.ListenSocketInode
		p.After.ListenSocketInode = p.ListenSocketInode
	}
	h.observations = append(h.observations, p.After)
	return p, nil
}

func TestNativeBootEnableCannotFinalizeReplacementOfInitiallyStartedProcess(t *testing.T) {
	h, _ := transitionFixture(t)
	adapter := &bootContinuityHost{transitionHost: h}
	h.onAction = func(action ManagerAction) {
		if action == ManagerEnable {
			adapter.replaced = true
		}
	}
	out, err := Start(context.Background(), adapter, true)
	if len(adapter.observations) != 2 || adapter.observations[0].PID != adapter.observations[1].PID ||
		adapter.observations[0].StartTime == adapter.observations[1].StartTime {
		t.Fatalf("fixture did not simulate independently valid recycled process: %v", adapter.observations)
	}
	if err == nil || out.ManagementReady || out.TransactionID == "" {
		t.Fatalf("receipt incorrectly certifies original process enabled: %+v err=%v", out, err)
	}
	if got := pendingTx(t, h); got.TerminalStatus != "" || !got.DesiredBoot || !got.CandidateMayHaveRun {
		t.Fatalf("changed process must leave actual operation unresolved, not auto-retry: %+v", got)
	}
}
