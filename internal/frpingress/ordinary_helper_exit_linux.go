//go:build linux && (happy_managed_stcp_helper || happy_managed_stcp_owner)

package frpingress

import (
	"context"
	"errors"
)

var errManagedReviewIdleStop = errors.New("managed review stopped between frames")

// The pinned RunManagedSTCP returns its context's exact Err after Run.
// Normalize just that one expected signal-driven cancellation. A wrapped
// or joined error may describe other failures. Never discard an action or
// drain error: the owner uses a zero exit as part of a clean handoff.
func managedHelperExit(ownerErr, runErr, actionErr, closeErr error) error {
	if ownerErr == context.Canceled && runErr == context.Canceled {
		runErr = nil
		if actionErr == errManagedReviewIdleStop {
			actionErr = nil
		}
	}
	return errors.Join(runErr, actionErr, closeErr)
}
