package native

import (
	"context"
	"errors"
	"path"
	"reflect"
)

// FirstOwnerReview binds an operator's approved archive to the stopped
// selection of one fresh installation. It never checks or initializes owner
// data, locks the controller, executes the binary, or authorizes a later start.
type FirstOwnerReview struct {
	Status       string `json:"status"`
	Code         string `json:"code,omitempty"`
	ServiceUser  string `json:"serviceUser,omitempty"`
	Binary       string `json:"binary,omitempty"`
	BinarySHA256 string `json:"binarySHA256,omitempty"`
}

func ReviewFirstOwner(ctx context.Context, h ControllerHost, bundle *VerifiedBundle) (FirstOwnerReview, error) {
	refused := FirstOwnerReview{Status: "refused", Code: "stopped_fresh_install_required"}
	unknown := FirstOwnerReview{Status: "unknown", Code: "observation_uncertain"}
	if bundle.ValidateIdentity() != nil {
		return refused, ErrUnavailable
	}
	want := releaseIdentity(bundleRelease(bundle))
	before, owner, err := observeOwned(ctx, h)
	if errors.Is(err, ErrOutcomeUnknown) {
		return unknown, ErrOutcomeUnknown
	}
	if err != nil || validateStoppedObservation(before) != nil ||
		validateOwnedUnit(before.Unit) != nil || before.Unit.UnitFileState != "disabled" {
		return refused, ErrUnavailable
	}
	read := func() (Activation, map[string][]byte, error) {
		view, e := h.ReadOwned(ctx, ProductionPaths(), owner)
		if e != nil {
			return Activation{}, nil, e
		}
		if e = noPending(view); e != nil {
			return Activation{}, nil, e
		}
		receipt, active, release, e := established(view, owner)
		if e != nil {
			return Activation{}, nil, e
		}
		if receipt.Release != want || releaseIdentity(release) != want ||
			release.Manifest.Arch != before.Arch || active.State != "selected" || active.CandidateMayHaveRun {
			return Activation{}, nil, ErrUnavailable
		}
		tx, archived, e := readTransaction(view, active.TransactionID)
		if e != nil {
			return Activation{}, nil, e
		}
		if !archived || tx.Operation != "install" || tx.TerminalStatus != "installed_initialization_required" ||
			tx.DesiredRunning || tx.DesiredBoot {
			return Activation{}, nil, ErrUnavailable
		}
		pins, e := snapshotRecords(view, active.TransactionID)
		return active, pins, e
	}
	first, beforeRecords, err := read()
	if errors.Is(err, ErrOutcomeUnknown) {
		return unknown, ErrOutcomeUnknown
	}
	if err != nil {
		return refused, ErrUnavailable
	}
	last, afterRecords, err := read()
	after, lastOwner, observeErr := observeOwned(ctx, h)
	if err != nil || observeErr != nil || ctx.Err() != nil || bundle.ValidateIdentity() != nil ||
		last != first || owner != lastOwner || !reflect.DeepEqual(beforeRecords, afterRecords) ||
		!reflect.DeepEqual(before, after) {
		return unknown, ErrOutcomeUnknown
	}
	return FirstOwnerReview{Status: "stopped_fresh_install_reviewed", ServiceUser: owner.Name,
		Binary: path.Join(want.Directory, "happy"), BinarySHA256: want.BinarySHA256}, nil
}
