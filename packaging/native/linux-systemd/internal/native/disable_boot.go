package native

import (
	"context"
	"errors"
	"path"
)

// For this operation only, omit bootEnabled when the manager may have
// acted but its outcome has not been confirmed under custody.
type DisableBootResult struct {
	Outcome
	BootEnabled *bool `json:"bootEnabled,omitempty"`
}

// DisableAtBoot never requests stop. It uses the same stop transaction and
// LeaveStopped settlement as a managed stop that intentionally drops boot.
func DisableAtBoot(ctx context.Context, h ControllerHost) (DisableBootResult, error) {
	var result DisableBootResult
	out, err := disableAtBoot(ctx, h, &result)
	result.Outcome = out
	return result, err
}

func disableAtBoot(ctx context.Context, h ControllerHost, result *DisableBootResult) (out Outcome, err error) {
	const operation = "disable-at-boot"
	out = outcome(operation, "refused", "stopped_managed_service_required")
	defer func() { markPartial(&out, &err) }()
	if h == nil {
		return out, ErrUnavailable
	}
	c, s, receipt, gate, release, e := openEstablished(ctx, h)
	if e != nil {
		return out, e
	}
	defer closeOperation(c, &out, &err)
	if e = validateStoppedObservation(s); e != nil {
		return out, e
	}
	var ownership OwnershipRecord
	if e = readRecord(c, "ownership.json", &ownership); e != nil {
		return out, e
	}
	if ownership.Owner != receipt.Owner || ownership.InstallID != receipt.InstallID {
		return out, errors.New("ownership_changed")
	}
	var prior Transaction
	if e = readRecord(c, path.Join("transactions", gate.TransactionID+".json"), &prior); e != nil {
		return out, e
	}
	if e = validateEstablishedActivation(receipt, gate, prior); e != nil {
		return out, e
	}
	enabled := s.Unit.UnitFileState == "enabled"
	if prior.DesiredBoot != enabled || enabled && !archivedBootLinkAuthorized(gate, receipt, prior) {
		return out, errors.New("boot_intent_not_established")
	}
	check := func(now HostSnapshot, expected string) error {
		if e := validateStoppedObservation(now); e != nil {
			return e
		}
		if e := validateOwnedUnit(now.Unit); e != nil {
			return e
		}
		if now.BootID != s.BootID || now.Arch != s.Arch || now.OS != s.OS || now.SystemdVersion != s.SystemdVersion || now.Unit.UnitFileState != expected || validateAccount(receipt.Owner, now.Account) != nil {
			return errors.New("stopped_owner_or_boot_changed")
		}
		return verifySelectedUnit(c, release, receipt.Owner, receipt.UnitSHA256)
	}
	unchanged := func() error {
		if e := noPending(c); e != nil {
			return e
		}
		now, a, _, e := established(c, receipt.Owner)
		if e != nil {
			return e
		}
		if now != receipt || a != gate {
			return errors.New("selection_changed")
		}
		return nil
	}
	if !enabled {
		// Fresh installs may not have an application lock yet. No mutation,
		// lock creation or enrollment is needed to confirm existing disablement.
		now, e := h.Observe(ctx)
		if e != nil {
			return out, e
		}
		if e = check(now, "disabled"); e != nil {
			return out, e
		}
		if e = unchanged(); e != nil {
			return out, e
		}
		result.BootEnabled = &enabled
		return outcome(operation, "boot_already_disabled", ""), nil
	}
	lease, locked, e := lockStopped(ctx, h, c)
	if e != nil {
		return out, e
	}
	defer func() { err = errors.Join(err, uncertainOutcome(lease.Close())) }()
	if e = check(locked, "enabled"); e != nil {
		return out, e
	}
	if e = unchanged(); e != nil {
		return out, e
	}
	tx, e := newTransaction("stop", receipt, locked)
	if e != nil {
		return out, e
	}
	tx.Phase, tx.GateState, tx.CandidateMayHaveRun = "stop_intent", gate.State, gate.CandidateMayHaveRun
	if e = validateOrdinaryStopIntent(tx, gate, receipt, prior, locked.Unit); e != nil {
		return out, e
	}
	if e = recordAttempt(&tx, LeaveStopped, "settle-stopped"); e != nil {
		return out, e
	}
	result.BootEnabled = &enabled
	if e = writeRecord(c, "transaction.json", tx); e != nil {
		// A lost directory-sync result can leave a visible but unconfirmed
		// record. Report its ID only if these exact bytes are observable.
		if raw, readErr := c.ReadRecord("transaction.json"); readErr == nil && sameRaw(raw, mustJSON(tx)) {
			return transactionOutcome(operation, tx), uncertainOutcome(e)
		}
		return out, e
	}
	out = transactionOutcome(operation, tx)
	// Keep the original boot-link provenance until ManagerDisable has been
	// observed. Recheck the current gate, release and owner on both sides.
	verify := func(snapshot HostSnapshot, expected string) error {
		if e := check(snapshot, expected); e != nil {
			return e
		}
		observed, e := observeTransaction(ctx, h, c, tx.ID)
		if e != nil {
			return e
		}
		if observed.terminal || !sameRaw(mustJSON(observed.tx), mustJSON(tx)) || observed.receipt != receipt ||
			observed.gate != activationFor(tx, receipt.InstallID, s.BootID, "blocked") {
			return errors.New("disable_selection_changed")
		}
		if e := check(observed.snapshot, expected); e != nil {
			return e
		}
		if expected == "enabled" {
			// The next step issues ManagerDisable. Never carry a stale
			// pre-action value across an uncertain command result.
			result.BootEnabled = nil
		} else {
			disabled := false
			result.BootEnabled = &disabled
		}
		return nil
	}
	ob := transactionObservation{ownership: ownership, snapshot: locked}
	return settleStopped(ctx, h, c, ob, tx, LeaveStopped, out, verify)
}
