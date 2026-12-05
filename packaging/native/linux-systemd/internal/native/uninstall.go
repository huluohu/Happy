package native

import (
	"context"
	"errors"
	"io"
	"os"
)

func Uninstall(ctx context.Context, h ControllerHost) (out Outcome, err error) {
	out = outcome("uninstall", "refused", "uninstall_preconditions_not_met")
	defer func() { markPartial(&out, &err) }()
	c, s, receipt, a, _, e := openEstablished(ctx, h)
	if e != nil {
		return out, e
	}
	defer closeOperation(c, &out, &err)
	tx, e := newTransaction("uninstall", receipt, s)
	if e != nil {
		return out, e
	}
	tx.Phase = "uninstall_intent"
	tx.CandidateMayHaveRun = a.CandidateMayHaveRun
	if a.State == "selected" && !a.CandidateMayHaveRun {
		var prior Transaction
		if e = readRecord(c, "transactions/"+a.TransactionID+".json", &prior); e != nil {
			return out, e
		}
		if prior.Operation == "install" && prior.OldRelease == (ReleaseIdentity{}) && prior.TerminalStatus == "installed_initialization_required" {
			if e = recordAttempt(&tx, FinishUninstall, uninitializedIntentPrefix+a.TransactionID); e != nil {
				return out, e
			}
			if e = recordAttempt(&tx, FinishUninstall, "remove-release"); e != nil {
				return out, e
			}
		}
	}
	if e = writeRecord(c, "transaction.json", tx); e != nil {
		return out, e
	}
	out = transactionOutcome("uninstall", tx)
	if e = finishRemoval(ctx, h, c, &tx, receipt.InstallID, s.BootID); e != nil {
		return out, e
	}
	return completedOutcome("uninstall", tx, false), nil
}
func finishRemoval(ctx context.Context, h ControllerHost, c Custody, tx *Transaction, installID, bootID string) (err error) {
	if !removalTransaction(*tx) {
		return errors.New("removal_transaction_required")
	}
	if _, _, e := c.VerifyRemoval(tx.SelectedRelease, tx.ID); e != nil {
		return e
	}
	raw, ue := c.ReadUnit()
	if ue == nil && digest(raw) != selectedUnitHash(*tx) {
		return errors.New("unit_changed")
	}
	if ue != nil && !errors.Is(ue, os.ErrNotExist) {
		return ue
	}
	if e := setGate(c, tx, installID, bootID, "blocked"); e != nil {
		return e
	}
	tx.Phase = "stop_intent"
	if e := writeRecord(c, "transaction.json", tx); e != nil {
		return e
	}
	s, e := h.Observe(ctx)
	if e != nil {
		return e
	}
	if s.Unit.Job != "" {
		return errors.New("manager_job_pending")
	}
	if s.Unit.UnitFileState == "enabled" {
		if _, e = h.Manager(ctx, ManagerDisable); e != nil {
			return e
		}
	}
	s, e = h.Observe(ctx)
	if e != nil {
		return uncertainOutcome(e)
	}
	if validateStoppedObservation(s) != nil {
		if _, e = h.Manager(ctx, ManagerStop); e != nil {
			return e
		}
	}
	var lease io.Closer
	lease, s, e = lockStopped(ctx, h, c)
	if errors.Is(e, ErrStateLockMissing) {
		e = c.VerifyUninitializedRemoval(*tx)
	}
	if e != nil {
		return e
	}
	if lease != nil {
		defer func() { err = errors.Join(err, uncertainOutcome(lease.Close())) }()
	}
	if s.Unit.UnitFileState != "disabled" && s.Unit.UnitFileState != "" {
		return errors.New("boot_disable_unconfirmed")
	}
	tx.DesiredBoot = false
	tx.DesiredRunning = false
	tx.Phase = "remove_release_intent"
	if e = writeRecord(c, "transaction.json", tx); e != nil {
		return e
	}
	release, _, e := c.VerifyRemoval(tx.SelectedRelease, tx.ID)
	if e != nil {
		return e
	}
	if e = c.RemoveRelease(release, tx.ID); e != nil {
		return e
	}
	tx.Phase = "remove_unit_intent"
	if e = writeRecord(c, "transaction.json", tx); e != nil {
		return e
	}
	if e = c.RemoveUnit(selectedUnitHash(*tx)); e != nil {
		return e
	}
	tx.Phase = "removal_reload_intent"
	if e = writeRecord(c, "transaction.json", tx); e != nil {
		return e
	}
	if _, e = h.Manager(ctx, ManagerReload); e != nil {
		return e
	}
	s, e = h.Observe(ctx)
	if e != nil {
		return uncertainOutcome(e)
	}
	if e = verifyRemoved(ctx, h, c, *tx, installID, s); e != nil {
		return e
	}
	raw, e = c.ReadRecord(removalIntentName(tx.ID, tx.SelectedRelease.ManifestSHA256))
	if e != nil {
		return e
	}
	tomb := RetainedRecord{Format: "happy-retained-v1", InstallID: installID, Owner: tx.Owner, DataPath: ProductionPaths().Data, Release: tx.SelectedRelease, UnitSHA256: selectedUnitHash(*tx), RemovalTransactionID: tx.ID, RemovalIntent: removalIntentName(tx.ID, tx.SelectedRelease.ManifestSHA256), RemovalIntentSHA256: digest(raw)}
	if e = writeRecord(c, retainedName(tx.ID), tomb); e != nil {
		return e
	}
	receipt := InstallationReceipt{Format: "happy-installation-v1", InstallID: installID, Owner: tx.Owner, Release: tx.SelectedRelease, UnitSHA256: selectedUnitHash(*tx), RetainedData: true}
	if e = writeRecord(c, "receipt.json", receipt); e != nil {
		return e
	}
	return finishTransaction(c, tx, "removed_data_retained")
}
func validateRemovedSnapshot(s HostSnapshot) error {
	if e := validateStoppedObservation(s); e != nil {
		return e
	}
	u := s.Unit
	if u.LoadState != "not-found" || u.FragmentPath != "" || u.UnitFileState != "" || len(u.DropInPaths) > 0 || len(u.Triggers) > 0 || len(u.TriggeredBy) > 0 {
		return errors.New("removed_unit_still_registered")
	}
	return nil
}
func verifyRemoved(ctx context.Context, h ControllerHost, v OwnedReader, tx Transaction, installID string, s HostSnapshot) error {
	if !removalTransaction(tx) || tx.Owner != (Owner{Name: s.Account.Name, UID: s.Account.UID, GID: s.Account.GID}) || tx.DesiredBoot || tx.DesiredRunning {
		return errors.New("removed_transaction_mismatch")
	}
	var a Activation
	if e := readRecord(v, "activation.json", &a); e != nil {
		return e
	}
	if a.State != "blocked" || !matchingActivation(a, tx, installID) {
		return errors.New("removed_gate_mismatch")
	}
	if _, e := v.ReadUnit(); !errors.Is(e, os.ErrNotExist) {
		return errors.New("unit_removal_incomplete")
	}
	_, complete, e := v.VerifyRemoval(tx.SelectedRelease, tx.ID)
	if e != nil {
		return e
	}
	if !complete {
		return errors.New("release_removal_incomplete")
	}
	return validateRemovedSnapshot(s)
}
func verifyRemovalTerminal(ctx context.Context, h ControllerHost, v OwnedReader, ob transactionObservation) error {
	tx := ob.tx
	if tx.TerminalStatus != "removed_data_retained" || tx.Phase != "completed" || !ob.receipt.RetainedData || ob.receipt.Release != tx.SelectedRelease || ob.receipt.UnitSHA256 != selectedUnitHash(tx) {
		return errors.New("retained_terminal_mismatch")
	}
	if e := verifyRemoved(ctx, h, v, tx, ob.ownership.InstallID, ob.snapshot); e != nil {
		return e
	}
	// Before ArchiveTerminal succeeds the pending terminal bytes are the exact
	// terminal proof; the same immutable tombstone and intent are still required.
	var r RetainedRecord
	if e := readRecord(v, retainedName(tx.ID), &r); e != nil {
		return e
	}
	if r.InstallID != ob.ownership.InstallID || r.Owner != tx.Owner || r.Release != tx.SelectedRelease || r.UnitSHA256 != selectedUnitHash(tx) || r.RemovalTransactionID != tx.ID {
		return errors.New("retained_terminal_mismatch")
	}
	raw, e := v.ReadRecord(r.RemovalIntent)
	if e != nil {
		return e
	}
	if digest(raw) != r.RemovalIntentSHA256 {
		return errors.New("retained_intent_changed")
	}
	return nil
}
func settleUninstall(ctx context.Context, h ControllerHost, req SettleRequest) (out Outcome, err error) {
	out = outcome("settle", "refused", "manual_recovery_required")
	defer func() { markPartial(&out, &err) }()
	if req.Bundle != nil {
		return out, errors.New("unexpected_settlement_bundle")
	}
	_, owner, e := observeOwned(ctx, h)
	if e != nil {
		return out, e
	}
	c, e := h.OpenOwned(ctx, ProductionPaths(), owner, ExistingInstall)
	if e != nil {
		return out, e
	}
	defer closeOperation(c, &out, &err)
	tx, archived, e := readTransaction(c, req.TransactionID)
	if e != nil {
		return out, e
	}
	if e = validateTransaction(tx, owner); e != nil {
		return out, e
	}
	var own OwnershipRecord
	if e = readRecord(c, "ownership.json", &own); e != nil {
		return out, e
	}
	if tx.TerminalStatus != "" {
		if terminalAction(tx) != FinishUninstall {
			return out, errors.New("terminal_action_mismatch")
		}
		ob, e := observeTransaction(ctx, h, c, tx.ID)
		if e != nil {
			return out, e
		}
		if e = verifyRemovalTerminal(ctx, h, c, ob); e != nil {
			return out, e
		}
		out = transactionOutcome("settle", tx)
		if !archived {
			if e = c.ArchiveTerminal(tx); e != nil {
				return out, e
			}
		}
		return completedOutcome("settle", tx, false), nil
	}
	if tx.Operation != "uninstall" && (tx.Operation != "install" || tx.OldRelease != (ReleaseIdentity{}) || tx.CandidateMayHaveRun) {
		return out, errors.New("removal_transaction_required")
	}
	if tx.Operation == "install" && !removalTransaction(tx) {
		if _, e = c.VerifyRelease(tx.SelectedRelease); e != nil {
			return out, errors.New("initial_manifest_required_finish_install_first")
		}
	}
	if e = recordAttempt(&tx, FinishUninstall, "remove-release"); e != nil {
		return out, e
	}
	if e = writeRecord(c, "transaction.json", tx); e != nil {
		return out, e
	}
	out = transactionOutcome("settle", tx)
	s, e := h.Observe(ctx)
	if e != nil {
		return out, e
	}
	if e = finishRemoval(ctx, h, c, &tx, own.InstallID, s.BootID); e != nil {
		return out, e
	}
	return completedOutcome("settle", tx, false), nil
}
func verifyRemovalReload(v OwnedReader, tx Transaction, installID string, s HostSnapshot) error {
	if !removalTransaction(tx) || tx.TerminalStatus != "" || tx.Phase != "removal_reload_intent" || tx.GateState != "blocked" || tx.DesiredBoot || tx.DesiredRunning {
		return errors.New("removal_reload_scope")
	}
	if e := validateStoppedObservation(s); e != nil {
		return e
	}
	if s.Unit.UnitFileState != "disabled" && s.Unit.UnitFileState != "" {
		return errors.New("removal_reload_boot_enabled")
	}
	if len(s.Unit.DropInPaths) > 0 || len(s.Unit.Triggers) > 0 || len(s.Unit.TriggeredBy) > 0 {
		return errors.New("removal_reload_relationship")
	}
	if s.Unit.LoadState != "not-found" && s.Unit.FragmentPath != ProductionPaths().Unit {
		return errors.New("removal_reload_foreign_unit")
	}
	var a Activation
	if e := readRecord(v, "activation.json", &a); e != nil {
		return e
	}
	if a.State != "blocked" || !matchingActivation(a, tx, installID) {
		return errors.New("removal_reload_gate")
	}
	if _, e := v.ReadUnit(); !errors.Is(e, os.ErrNotExist) {
		return errors.New("removal_reload_unit_present")
	}
	_, complete, e := v.VerifyRemoval(tx.SelectedRelease, tx.ID)
	if e != nil {
		return e
	}
	if !complete {
		return errors.New("removal_reload_release_present")
	}
	return nil
}
