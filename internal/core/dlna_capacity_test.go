package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

type dlnaCapacityFixture struct {
	samples []storageCapacitySample
	failure error
	at      int
}

func (s *dlnaCapacityFixture) Read() (storageCapacitySample, error) {
	if s.failure != nil {
		return storageCapacitySample{}, s.failure
	}
	if s.at >= len(s.samples) {
		return storageCapacitySample{}, fmt.Errorf("unexpected capacity probe")
	}
	v := s.samples[s.at]
	s.at++
	return v, nil
}
func (*dlnaCapacityFixture) Close() error { return nil }

func TestDLNAStateHeadroomBeforeAndAfterCopy(t *testing.T) {
	sample := func(free uint64) storageCapacitySample {
		return storageCapacitySample{Available: free, Free: free, Total: 1 << 30}
	}
	for _, tc := range []struct {
		name, want string
		samples    []storageCapacitySample
		failure    error
		reads      int
	}{
		{"already-low", "dlna_state_space_low", []storageCapacitySample{sample(16 << 20)}, nil, 1},
		{"dropped-during-copy", "dlna_state_space_low", []storageCapacitySample{sample(32 << 20), sample((16 << 20) - 1)}, nil, 2},
		{"read-only", "dlna_state_space_unavailable", []storageCapacitySample{{Available: 32 << 20, Free: 32 << 20, Total: 1 << 30, ReadOnly: true}}, nil, 1},
		{"missing-observation", "dlna_state_space_unavailable", nil, fmt.Errorf("private injected observation failure"), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, p, store := fileLiveGateway(t)
			draft := dlnaDraft(t, dlnaOwnedFixture(t, g, p, store))
			before := privateTestBytes(t, g.path)
			original := g.storageCapacity
			guard := &dlnaCapacityFixture{samples: tc.samples, failure: tc.failure}
			g.storageCapacity = guard
			defer func() { g.storageCapacity = original }()
			if plan, e := g.PreviewDLNA(t.Context(), p, draft); e == nil || e.Error() != tc.want || plan.ID != "" {
				t.Fatalf("expected %s: review id %q, error %v", tc.want, plan.ID, e)
			}
			if guard.at != tc.reads || !bytes.Equal(before, privateTestBytes(t, g.path)) {
				t.Fatal("guard admitted state mutation or used wrong probe count", guard.at)
			}
			if deposits, e := filepath.Glob(filepath.Join(filepath.Dir(g.path), "happy-dlna-*")); e != nil || len(deposits) != 0 {
				t.Fatalf("snapshot debris %v %v", deposits, e)
			}
			l, e := net.Listen("tcp4", draft.Config.HTTPListen)
			if e != nil {
				t.Fatal("false preview opened media listener", e)
			}
			l.Close()
			// Fresh login and unrelated durable owner mutation must still work.
			principal, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "after denied share")
			if e != nil {
				t.Fatal(e)
			}
			if _, e = g.IssueManagementSession(principal); e != nil {
				t.Fatal(e)
			}
			version := g.state.Version
			setting, e := g.Preview(principal, Spec{Name: "unrelated-setting", Listen: freeAddress(t), Target: freeAddress(t), Enabled: false})
			if e != nil {
				t.Fatal(e)
			}
			receipt, e := g.Execute(principal, setting.ID, "unrelated-setting")
			if e != nil || receipt.Status != "succeeded" {
				t.Fatal("unrelated write not admitted", receipt, e)
			}
			state, e := load(g.path)
			if e != nil || state.Version != version+1 {
				t.Fatal("unrelated setting not durable", state.Version, e)
			}
		})
	}
}

type dlnaCapacityFunc func() (storageCapacitySample, error)

func (probe dlnaCapacityFunc) Read() (storageCapacitySample, error) { return probe() }
func (dlnaCapacityFunc) Close() error                               { return nil }

func TestDLNAStateHeadroomAllowsOnlyOneInFlightSnapshot(t *testing.T) {
	g, p, store := fileLiveGateway(t)
	selection := dlnaOwnedFixture(t, g, p, store)
	first := dlnaDraft(t, selection)
	second := dlnaDraft(t, selection)
	second.Name = "other-owned-media"
	original := g.storageCapacity
	entered, continueCopy := make(chan struct{}), make(chan struct{})
	var reads atomic.Int32
	release := continueCopy
	g.storageCapacity = dlnaCapacityFunc(func() (storageCapacitySample, error) {
		if reads.Add(1) == 1 {
			close(entered)
			<-release
		}
		return storageCapacitySample{Total: 64 << 20, Free: 48 << 20, Available: 48 << 20}, nil
	})
	type previewResult struct {
		plan DLNAReview
		err  error
	}
	firstDone := make(chan previewResult, 1)
	go func() { plan, err := g.PreviewDLNA(t.Context(), p, first); firstDone <- previewResult{plan, err} }()
	defer func() {
		if continueCopy != nil {
			close(continueCopy)
			<-firstDone
		}
		g.storageCapacity = original
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("first preview did not enter the state probe")
	}
	wait, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if r, e := g.PreviewDLNA(wait, p, second); !errors.Is(e, context.DeadlineExceeded) || r.ID != "" || reads.Load() != 1 {
		t.Fatalf("second preview used a stale free-space observation: %q %v reads=%d", r.ID, e, reads.Load())
	}
	close(continueCopy)
	result := <-firstDone
	continueCopy = nil
	if result.err != nil || result.plan.ID == "" || reads.Load() != 2 {
		t.Fatalf("first preview did not complete exactly one guarded copy: %q %v reads=%d", result.plan.ID, result.err, reads.Load())
	}
	if e := g.CancelDLNA(p, result.plan.ID); e != nil {
		t.Fatal(e)
	}
}
