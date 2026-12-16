package native

import (
	"context"
	"errors"
	"slices"
	"testing"
)

type bootContinuityHost struct {
	*transitionHost
	replaced     bool
	observations []ProcessTuple
	afterProbe   func(int)
	observeError error
}

func (h *bootContinuityHost) Observe(ctx context.Context) (HostSnapshot, error) {
	if h.observeError != nil {
		return HostSnapshot{}, h.observeError
	}
	return h.transitionHost.Observe(ctx)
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
	if h.afterProbe != nil {
		h.afterProbe(len(h.observations))
	}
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

func TestNativeStartObservesBootAfterConfirmingManagement(t *testing.T) {
	for _, tc := range []struct {
		name          string
		enable, prior bool
		change        string
	}{
		{name: "enable-same", enable: true},
		{name: "plain-start-leaves-boot-disabled"},
		{name: "manager-unreadable-after-health", enable: true, change: "unreadable"},
		{name: "enable-then-disabled-by-operator", enable: true, change: "disabled"},
		{name: "disabled-then-enabled-by-operator", change: "enabled"},
		{name: "already-running-same", enable: true, prior: true},
		{name: "already-running-disabled-by-operator", enable: true, prior: true, change: "disabled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			h, _ := transitionFixture(t)
			want := []ManagerAction{ManagerStart}
			if tc.enable {
				want = append(want, ManagerEnable)
			}
			lastHealth := 2
			if tc.prior {
				if out, err := Start(ctx, h, true); err != nil || !out.BootEnabled {
					t.Fatal("could not establish running preview", out, err)
				}
				h.actions = nil
				want = nil
				lastHealth = 1
			}
			adapter := &bootContinuityHost{transitionHost: h}
			adapter.afterProbe = func(n int) {
				if n != lastHealth {
					return
				}
				switch tc.change {
				case "unreadable":
					adapter.observeError = errors.New("synthetic manager read unavailable")
				case "enabled", "disabled":
					h.snap.Unit.UnitFileState = tc.change
				}
			}
			out, err := Start(ctx, adapter, tc.enable)
			if !slices.Equal(h.actions, want) || len(adapter.observations) != lastHealth {
				t.Fatal("unexpected manager mutation or readiness checks", h.actions, adapter.observations)
			}
			if tc.change == "" {
				if err != nil || out.Status != "running_management_ready" || !out.ManagementReady || out.BootEnabled != tc.enable {
					t.Fatal("could not confirm unchanged service and boot intent", out, err)
				}
				return
			}
			if !errors.Is(err, ErrOutcomeUnknown) || out.Status != "start_unknown" || out.ManagementReady {
				t.Fatal("reported stale boot intent as confirmed", out, err)
			}
			if !tc.prior {
				got := pendingTx(t, h)
				if got.TerminalStatus != "" || got.DesiredBoot != tc.enable || !got.CandidateMayHaveRun {
					t.Fatal("unexpected lifecycle settlement; keep the actual start unresolved", got)
				}
			} else if out.TransactionID != "" {
				t.Fatal("a read-only repeated start created a new transaction", out)
			}
		})
	}
}
