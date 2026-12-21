package native

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"slices"
)

// After the exact exchange has been verified and ownership rebound, restore
// the reviewed predecessor unit under the blocked gate. Return its prepared
// receipt, but do not publish a new selection or authorize a start.
func restoreVerifiedForwardUnit(ctx context.Context, h ControllerHost, c *ownedCustody,
	tx Transaction, intent forwardCutoverIntent) (_ InstallationReceipt, err error) {
	var none InstallationReceipt
	bad := errors.New("forward_recovery_original_unit_unverified")
	if c == nil || h == nil || ctx.Err() != nil {
		return none, ErrUnavailable
	}
	if err := c.cold(); err != nil {
		return none, err
	}
	current, archived, err := readTransaction(c, tx.ID)
	if err != nil || archived || !reflect.DeepEqual(current, tx) {
		return none, errors.Join(bad, err)
	}
	intentRaw, err := c.ReadRecord(forwardCutoverIntentName(tx.ID))
	if err != nil || !bytes.Equal(intentRaw, mustJSON(intent)) {
		return none, errors.Join(bad, err)
	}
	var gate Activation
	var receipt InstallationReceipt
	if readRecord(c, "activation.json", &gate) != nil || readRecord(c, "receipt.json", &receipt) != nil ||
		receipt.Release != tx.NewRelease || receipt.UnitSHA256 != tx.NewUnitSHA256 ||
		receipt.InstallID != c.ownership.InstallID || receipt.Owner != tx.Owner || receipt.RetainedData {
		return none, bad
	}
	snapshot, err := h.Observe(ctx)
	if err != nil {
		return none, err
	}
	if err := verifyForwardExchangeBlocked(intent, c.ownership, tx, gate, snapshot); err != nil {
		return none, err
	}
	active, err := c.fs.Stat(c.paths.Data)
	if err != nil || !sameObject(active, intent.PreparedDataIdentity) {
		return none, errors.Join(bad, err)
	}
	owned, err := intent.rebindRestoredDataClaim(c.ownership, active, intent.FailedDataIdentity)
	if err != nil || !reflect.DeepEqual(owned, c.ownership) {
		return none, errors.Join(bad, err)
	}
	live, err := c.InventoryData()
	if err != nil || live.SHA256 != intent.PreparedInventorySHA256 {
		return none, errors.Join(bad, err)
	}
	old, err := c.VerifyRelease(tx.OldRelease)
	if err != nil {
		return none, err
	}
	if err := verifyPendingForwardRelation(c, tx, old); err != nil {
		return none, err
	}
	unit, err := RenderUnit(old, tx.Owner)
	if err != nil || digest(unit) != tx.OldUnitSHA256 {
		return none, errors.Join(bad, err)
	}
	currentUnit, err := c.ReadUnit()
	if err != nil || (digest(currentUnit) != tx.OldUnitSHA256 && digest(currentUnit) != tx.NewUnitSHA256) {
		return none, errors.Join(bad, err)
	}
	inspected, err := h.InspectAsService(ctx, old, tx.Owner)
	if err != nil {
		return none, err
	}
	if err := AdmitReleaseInspection(old, inspected, forwardUpgradeAdmission); err != nil {
		return none, err
	}
	fresh, err := c.InventoryData()
	if err != nil || !sameInventory(fresh, live) || ctx.Err() != nil {
		return none, errors.Join(bad, err, ctx.Err())
	}
	defer func() { err = changesApplied(err) }()
	if digest(currentUnit) != tx.OldUnitSHA256 {
		// The generic InstallUnit path must continue to refuse an old unit
		// once a candidate may have run. Only this distinct, already-exchanged
		// application recovery may install the verified predecessor's unit,
		// and the blocked gate prevents either program from being launched.
		if err := c.unitMutation(); err != nil {
			return none, err
		}
		var currentGate Activation
		ownedUnit, err := c.ReadUnit()
		if err != nil || !bytes.Equal(ownedUnit, currentUnit) ||
			readRecord(c, "activation.json", &currentGate) != nil || currentGate != gate {
			return none, errors.Join(bad, err)
		}
		if err := atomicBytes(c.fs, c.paths.Unit, unit, 0644, true); err != nil {
			return none, err
		}
	}
	if _, err := h.Manager(ctx, ManagerReload); err != nil {
		return none, err
	}
	final, err := h.Observe(ctx)
	if err != nil {
		return none, uncertainOutcome(err)
	}
	if err := verifyForwardExchangeBlocked(intent, c.ownership, tx, gate, final); err != nil {
		return none, err
	}
	if err := validateOwnedUnit(final.Unit); err != nil {
		return none, err
	}
	if err := verifySelectedUnit(c, old, tx.Owner, tx.OldUnitSHA256); err != nil {
		return none, err
	}
	activeAgain, err := c.InventoryData()
	var gateAgain Activation
	if err != nil || !sameInventory(activeAgain, live) ||
		readRecord(c, "activation.json", &gateAgain) != nil || gateAgain != gate || ctx.Err() != nil {
		return none, errors.Join(bad, err, ctx.Err())
	}
	receipt.Release, receipt.UnitSHA256 = tx.OldRelease, tx.OldUnitSHA256
	return receipt, nil
}

const forwardRecoveryHandedOff = "forward_recovery_handed_off"

// Keep the failed upgrade's irreversible execution history. The restored
// predecessor gets a separate ordinary stopped selection, never by rewriting
// the original transaction to imply that the failed candidate did not run.
func buildForwardRecoveryHandoff(ownership OwnershipRecord, tx Transaction, intent forwardCutoverIntent,
	receipt InstallationReceipt, snapshot HostSnapshot) (history, selected Transaction, activation Activation, err error) {
	if e := intent.bind(ownership, tx, intent.Stage); e != nil {
		return history, selected, activation, e
	}
	if tx.Phase != forwardRecoveryExchangePhase || tx.GateState != "blocked" ||
		receipt.Release != tx.OldRelease || receipt.UnitSHA256 != tx.OldUnitSHA256 || receipt.Owner != tx.Owner ||
		receipt.InstallID != ownership.InstallID || receipt.RetainedData ||
		snapshot.Unit.UnitFileState != "disabled" || validateStoppedObservation(snapshot) != nil ||
		validateOwnedUnit(snapshot.Unit) != nil || snapshot.BootID == "" {
		return history, selected, activation, errors.New("forward_recovery_selection_handoff_unverified")
	}

	history = tx
	history.Attempts = slices.Clone(tx.Attempts)
	history.Phase = "completed"
	history.TerminalStatus = forwardRecoveryHandedOff
	history.DesiredBoot, history.DesiredRunning = false, false

	id := digest(append([]byte("happy-forward-recovery-selection-v1\x00"), mustJSON(intent)...))[:32]
	if id == tx.ID {
		return Transaction{}, Transaction{}, Activation{}, ErrUnavailable
	}
	attemptID := digest([]byte("happy-forward-recovery-selection-attempt-v1\x00" + id))[:32]
	selected = Transaction{Format: "happy-transaction-v1", ID: id, Operation: "start", Phase: "completed",
		OldRelease: tx.OldRelease, NewRelease: tx.OldRelease, SelectedRelease: tx.OldRelease,
		OldUnitSHA256: tx.OldUnitSHA256, NewUnitSHA256: tx.OldUnitSHA256, Owner: tx.Owner,
		GateState: "selected", TerminalStatus: "installed_stopped",
		Attempts: []Attempt{{ID: attemptID, Action: LeaveStopped, Intent: "forward-recovery-selected",
			ObservedOutcome: "installed_stopped"}}}
	activation = activationFor(selected, ownership.InstallID, snapshot.BootID, "selected")
	if validateRecord("transaction.json", mustJSON(history)) != nil ||
		validateRecord("transaction.json", mustJSON(selected)) != nil ||
		validateRecord("activation.json", mustJSON(activation)) != nil ||
		validateEstablishedActivation(receipt, activation, selected) != nil {
		return Transaction{}, Transaction{}, Activation{}, ErrUnavailable
	}
	return history, selected, activation, nil
}
