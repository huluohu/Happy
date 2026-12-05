package core

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"happy.local/happy/internal/acmeissuer"
)

type acmeScheduleTestClock struct {
	now       time.Time
	waits     []time.Duration
	afterWait func()
}

func (c *acmeScheduleTestClock) wait(ctx context.Context, duration time.Duration) error {
	c.waits = append(c.waits, duration)
	c.now = c.now.Add(duration)
	if c.afterWait != nil {
		c.afterWait()
	}
	return ctx.Err()
}

func TestNativeACMEScheduleWaitsThenDispatchesOnce(t *testing.T) {
	start := time.Unix(100, 0)
	clock := &acmeScheduleTestClock{now: start}
	due := start.Add(121 * time.Second)
	expiry := start.Add(8 * time.Minute)
	attempted := 0
	attemptErr := errors.New("unknown order; must not retry")
	s := nativeACMESchedule{due: due, expiry: expiry}
	ok, err := s.run(t.Context(), expiry, func() time.Time { return clock.now }, clock.wait,
		func() bool { return true }, func(_ context.Context) (bool, error) {
			attempted++
			if !clock.now.Equal(due) {
				t.Fatalf("attempt time: %v", clock.now)
			}
			return false, attemptErr
		})
	if ok || err != attemptErr || attempted != 1 ||
		!reflect.DeepEqual(clock.waits, []time.Duration{time.Minute, time.Minute, time.Second}) {
		t.Fatalf("unexpected scheduling result: %v %v calls=%d waits=%v", ok, err, attempted, clock.waits)
	}
}

func TestNativeACMEScheduleDoesNotActAfterExpiryCancellationOrGenerationChange(t *testing.T) {
	start := time.Unix(100, 0)
	for _, mode := range []string{"expiry", "approval-before-due", "approval-at-due", "cancel", "changed-generation", "forward-clock-jump"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			clock := &acmeScheduleTestClock{now: start}
			due, expiry := start.Add(61*time.Second), start.Add(4*time.Minute)
			approval := expiry
			live := true
			switch mode {
			case "expiry":
				clock.now = expiry
			case "approval-before-due":
				approval = due.Add(-time.Second)
			case "approval-at-due":
				approval = due
			case "cancel":
				clock.afterWait = cancel
			case "changed-generation":
				clock.afterWait = func() { live = false }
			case "forward-clock-jump":
				clock.afterWait = func() { clock.now = expiry }
			}
			s := nativeACMESchedule{due: due, expiry: expiry}
			ok, err := s.run(ctx, approval, func() time.Time { return clock.now }, clock.wait,
				func() bool { return live }, func(context.Context) (bool, error) {
					t.Fatal("ineligible schedule dispatched")
					return true, nil
				})
			if ok || !errors.Is(err, acmeissuer.ErrDenied) {
				t.Fatalf("denial was not explicit: %v %v", ok, err)
			}
		})
	}
}

func TestNativeACMEScheduleUsesWallTimeAfterWake(t *testing.T) {
	start := time.Unix(100, 0)
	due, expiry := start.Add(90*time.Second), start.Add(4*time.Minute)
	for _, tc := range []struct {
		name       string
		correction time.Time
		want       []time.Duration
	}{
		{"backward", start.Add(-30 * time.Second), []time.Duration{time.Minute, time.Minute, time.Minute}},
		{"forward-still-valid", due.Add(time.Second), []time.Duration{time.Minute}},
		{"already-due-on-start", time.Time{}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := &acmeScheduleTestClock{now: start}
			if tc.correction.IsZero() {
				clock.now = due.Add(time.Second)
			} else {
				clock.afterWait = func() {
					if len(clock.waits) == 1 {
						clock.now = tc.correction
					}
				}
			}
			s := nativeACMESchedule{due: due, expiry: expiry}
			count := 0
			ok, err := s.run(t.Context(), expiry, func() time.Time { return clock.now }, clock.wait,
				func() bool { return true }, func(context.Context) (bool, error) {
					if clock.now.Before(due) || !clock.now.Before(expiry) {
						t.Fatalf("attempt outside authorized time: %v", clock.now)
					}
					count++
					return true, nil
				})
			if !ok || err != nil || count != 1 || !reflect.DeepEqual(clock.waits, tc.want) {
				t.Fatalf("ok=%v err=%v calls=%d waits=%v wanted=%v", ok, err, count, clock.waits, tc.want)
			}
		})
	}
}
