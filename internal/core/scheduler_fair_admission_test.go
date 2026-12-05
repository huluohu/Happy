package core

import (
	"reflect"
	"testing"
	"time"
)

func TestSchedulerFairBoundedAdmissionAcrossNormalTicks(t *testing.T) {
	testSchedulerFairWaves(t, "none", []string{"e", "a", "b", "c"}, "d")
}

func TestSchedulerFairAdmissionDoesNotCarryHistoryAcrossRevision(t *testing.T) {
	testSchedulerFairWaves(t, "revise", []string{"d", "e", "a", "b"}, "c")
}

func TestSchedulerFairAdmissionTieHistoryRestartsWithGateway(t *testing.T) {
	testSchedulerFairWaves(t, "restart", []string{"a", "b", "c", "d"}, "e")
}

func testSchedulerFairWaves(t *testing.T, transition string, second []string, secondSkipped string) {
	t.Helper()
	g, p := schedulerFixture(t)
	// Own exactly two foreground invocations of the same production tick, with
	// its actual service_status runner. The test clock and live ticker cannot race.
	stopTicker := func(g *Gateway) *scheduler {
		g.mu.Lock()
		s := g.scheduler
		s.stopLocked()
		g.mu.Unlock()
		<-s.done
		return s
	}
	s := stopTicker(g)
	now := time.Now().UTC().Truncate(time.Second)
	setSchedulerClock(g, now)
	makeSpec := func(name string) ScheduleSpec {
		spec := schedulerSpec()
		spec.Name = name
		spec.Enabled = true
		spec.Until = now.Add(time.Hour).Format(time.RFC3339)
		return spec
	}
	for _, name := range []string{"e", "c", "a", "d", "b"} {
		approveSchedule(t, g, p, makeSpec(name))
	}
	wave := func(at time.Time, want []string, skipped string) {
		t.Helper()
		setSchedulerClock(g, at)
		g.scheduleTick(at, false)
		s.runs.Wait()
		g.mu.Lock()
		runs := append([]ScheduleRun(nil), s.store.data.Runs...)
		g.mu.Unlock()
		var names, skippedNames []string
		for _, run := range runs {
			if !run.DueAt.Equal(at) {
				continue
			}
			if run.Status == "succeeded" && run.Result != nil && run.Result.Runtime == "stopped" {
				names = append(names, run.Name)
			} else if run.Status == "skipped" && run.Code == "capacity" && run.Result == nil {
				skippedNames = append(skippedNames, run.Name)
			} else {
				t.Fatalf("invalid run outcome: %+v", run)
			}
		}
		if !reflect.DeepEqual(names, want) || !reflect.DeepEqual(skippedNames, []string{skipped}) {
			t.Fatalf("due %v admitted %v and skipped %v; want %v and [%s]", at, names, skippedNames, want, skipped)
		}
	}
	first := now.Add(10 * time.Second)
	wave(first, []string{"a", "b", "c", "d"}, "e")
	switch transition {
	case "revise":
		approveSchedule(t, g, p, makeSpec("d"))
	case "restart":
		path := g.path
		g.Close()
		var err error
		g, err = Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(g.Close)
		s = stopTicker(g)
	}
	wave(first.Add(10*time.Second), second, secondSkipped)
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(s.store.data.Runs) != 10 {
		t.Fatalf("want precisely one outcome per due occurrence, got %d", len(s.store.data.Runs))
	}
}
