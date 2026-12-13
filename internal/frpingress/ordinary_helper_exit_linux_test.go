//go:build linux && (happy_managed_stcp_helper || happy_managed_stcp_owner)

package frpingress

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
)

func TestManagedHelperExitOnlyNormalizesExpectedListenerCancellation(t *testing.T) {
	listener := errors.New("listener failed")
	action := errors.New("action failed")
	closeErr := errors.New("close failed")
	wrapped := fmt.Errorf("listener shutdown: %w", context.Canceled)
	joined := errors.Join(context.Canceled, listener)
	for _, tc := range []struct {
		name                      string
		owner, run, action, close error
		want                      []error
	}{
		{"idle", context.Canceled, context.Canceled, errManagedReviewIdleStop, nil, nil},
		{"idle-without-owner-signal", nil, context.Canceled, errManagedReviewIdleStop, nil, []error{context.Canceled, errManagedReviewIdleStop}},
		{"idle-without-listener-stop", context.Canceled, nil, errManagedReviewIdleStop, nil, []error{errManagedReviewIdleStop}},
		{"idle-close-failed", context.Canceled, context.Canceled, errManagedReviewIdleStop, closeErr, []error{closeErr}},
		{"idle-plus-error", context.Canceled, context.Canceled, errors.Join(errManagedReviewIdleStop, action), nil, []error{action, errManagedReviewIdleStop}},
		{"clean", nil, nil, nil, nil, nil},
		{"clean-after-signal", context.Canceled, nil, nil, nil, nil},
		{"normal-listener-stop", context.Canceled, context.Canceled, nil, nil, nil},
		{"unrequested-cancel", nil, context.Canceled, nil, nil, []error{context.Canceled}},
		{"listener-deadline", context.DeadlineExceeded, context.DeadlineExceeded, nil, nil, []error{context.DeadlineExceeded}},
		{"listener-failed", context.Canceled, listener, nil, nil, []error{listener}},
		{"joined-cancellation", context.Canceled, joined, nil, nil, []error{joined, listener, context.Canceled}},
		{"wrapped-cancellation", context.Canceled, wrapped, nil, nil, []error{wrapped, context.Canceled}},
		{"action-cancelled", context.Canceled, context.Canceled, context.Canceled, nil, []error{context.Canceled}},
		{"action-failed", context.Canceled, context.Canceled, action, nil, []error{action}},
		{"close-cancelled", context.Canceled, context.Canceled, nil, context.Canceled, []error{context.Canceled}},
		{"close-timeout", context.Canceled, context.Canceled, nil, context.DeadlineExceeded, []error{context.DeadlineExceeded}},
		{"both-failed", context.Canceled, context.Canceled, action, closeErr, []error{action, closeErr}},
		{"all-failed", context.Canceled, listener, action, closeErr, []error{listener, action, closeErr}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := managedHelperExit(tc.owner, tc.run, tc.action, tc.close)
			if (got == nil) != (len(tc.want) == 0) {
				t.Fatalf("unexpected completion: %v", got)
			}
			for _, w := range tc.want {
				if !errors.Is(got, w) {
					t.Fatalf("lost original cause %v: %v", w, got)
				}
			}
			if tc.owner == context.Canceled && tc.run == context.Canceled && tc.action != context.Canceled && tc.close != context.Canceled && errors.Is(got, context.Canceled) {
				t.Fatal("retained ordinary listener cancellation")
			}
		})
	}
}

func TestManagedHelperOnlyCleanIdlePipeStopsNormally(t *testing.T) {
	for _, tc := range []struct {
		name  string
		sent  int
		close bool
		idle  bool
	}{
		{"idle", 0, false, true},
		{"eof", 0, true, false},
		{"interrupted-write", 16, true, false},
		{"buffered-confirm", 32, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in, writer, e := os.Pipe()
			if e != nil {
				t.Fatal(e)
			}
			defer in.Close()
			defer writer.Close()
			reader, out, e := os.Pipe()
			if e != nil {
				t.Fatal(e)
			}
			defer reader.Close()
			defer out.Close()
			scope := ordinaryScope{owner: [32]byte{8}, boot: [32]byte{9}, uid: os.Geteuid()}
			a, request := ordinaryService{1}, [32]byte{17}
			frame := managedReviewFrame(ordinaryPipeSeal(scope, a, 1, request), 1, managedConfirm)
			if tc.sent != 0 {
				if n, e := writer.Write(frame[:tc.sent]); e != nil || n != tc.sent {
					t.Fatal("short fixture write")
				}
			}
			if tc.close {
				if e := writer.Close(); e != nil {
					t.Fatal(e)
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			actionErr := serveManagedReviewPipe(ctx, &ordinaryManager{}, scope, a, 1, request, in, out)
			if tc.idle {
				if actionErr != errManagedReviewIdleStop {
					t.Fatalf("quiet stop: %v", actionErr)
				}
			} else if actionErr != ErrRetirementUnavailable {
				t.Fatalf("unexpected receipt: %v", actionErr)
			}
			if got := managedHelperExit(ctx.Err(), ctx.Err(), actionErr, nil); (got == nil) != tc.idle {
				t.Fatalf("shutdown classification: %v", got)
			}
		})
	}
}
