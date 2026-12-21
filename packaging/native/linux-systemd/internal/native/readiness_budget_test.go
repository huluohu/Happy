package native

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func waitForReadinessFixture(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return ctx.Err()
	}
}

func TestReadinessCompletesTwoStableSamplesOnSlowerHosts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		observationTimes := []time.Duration{2250 * time.Millisecond, 2940 * time.Millisecond, 4080 * time.Millisecond, time.Second}
		observations, probes := 0, 0
		observe := func(ctx context.Context) (ProcessTuple, error) {
			if observations >= len(observationTimes) {
				return ProcessTuple{}, errors.New("unexpected_extra_observation")
			}
			delay := observationTimes[observations]
			observations++
			return goodTuple(), waitForReadinessFixture(ctx, delay)
		}
		probe := func(ctx context.Context) error {
			probes++
			return waitForReadinessFixture(ctx, 2500*time.Millisecond)
		}
		got, err := observeReadiness(t.Context(), testRelease(), goodOwner(), observe, probe, waitForReadinessFixture)
		if err != nil || !got.Ready || got.Before != goodTuple() || got.After != goodTuple() || observations != 4 || probes != 2 {
			t.Fatalf("two full stable probes did not complete: err=%v, observations=%d, probes=%d", err, observations, probes)
		}
	})
}

func TestReadinessStillObeysCallerDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		began := time.Now()
		got, err := observeReadiness(ctx, testRelease(), goodOwner(), func(ctx context.Context) (ProcessTuple, error) {
			return goodTuple(), waitForReadinessFixture(ctx, 2*time.Second)
		}, func(ctx context.Context) error {
			return waitForReadinessFixture(ctx, 2*time.Second)
		}, waitForReadinessFixture)
		if got.Ready || !errors.Is(err, context.DeadlineExceeded) || time.Since(began) != 3*time.Second {
			t.Fatalf("caller deadline was not respected: ready=%v err=%v elapsed=%v", got.Ready, err, time.Since(began))
		}
	})
}
