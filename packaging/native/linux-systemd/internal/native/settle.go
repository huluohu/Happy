package native

import (
	"context"
	"errors"
	"io"
	"os"
	"path"
)

func Settle(ctx context.Context, h ControllerHost, req SettleRequest) (out Outcome, err error) {
	out = outcome("settle", "refused", "settlement_preconditions_not_met")
	defer func() { markPartial(&out, &err) }()
	if !validID(req.TransactionID) || !validSettlement(req.Action) {
		return out, errors.New("invalid_settlement_request")
	}
	if req.Action == FinishUninstall {
		return settleUninstall(ctx, h, req)
	}
	if req.Action == RestoreVerifiedApplication {
		if req.Bundle != nil {
			return out, errors.New("unexpected_settlement_bundle")
		}
		return settleForwardRecovery(ctx, h, req.TransactionID)
	}
	if req.Action != FinishInstall && req.Bundle != nil {
		return out, errors.New("unexpected_settlement_bundle")
	}
	if req.Bundle != nil {
		if e := req.Bundle.validateLifecycleIdentity(); errors.Is(e, errNativeMCPOffContentOnlyCandidate) {
			out.Code = errNativeMCPOffContentOnlyCandidate.Error()
			return out, e
		}
	}
	_, owner, e := observeOwned(ctx, h)
	if e != nil {
		return out, e
	}
	view, e := h.ReadOwned(ctx, ProductionPaths(), owner)
	if e != nil {
		return out, e
	}
	before, archived, e := readTransaction(view, req.TransactionID)
	if e != nil {
		return out, e
	}
	if e = validateTransaction(before, owner); e != nil {
		return out, e
	}
	if before.Phase == forwardRecoveryExchangePhase {
		return out, errors.New("explicit_forward_recovery_required")
	}
	if archived || before.TerminalStatus != "" {
		if terminalAction(before) != req.Action {
			return out, errors.New("terminal_action_mismatch")
		}

	}
	if req.Action == FinishInstall {
		if before.Operation != "install" || before.CandidateMayHaveRun {
			return out, errors.New("finish_install_transaction_required")
		}
		if req.Bundle != nil {
			if e = req.Bundle.validateLifecycleIdentity(); e != nil {
				return out, e
			}
			if releaseIdentity(bundleRelease(req.Bundle)) != before.NewRelease {
				return out, errors.New("initial_bundle_mismatch")
			}
		} else if before.TerminalStatus == "" {
			if _, e = view.VerifyRelease(before.NewRelease); e != nil {
				return out, errors.Join(errors.New("same_pinned_bundle_required"), e)
			}
		}

	}
	var c Custody
	if req.Action == FinishInstall && before.TerminalStatus == "" && !reuseInstall(before) {
		c, e = h.OpenInstallSettlement(ctx, ProductionPaths(), owner, req.TransactionID)
	} else {
		c, e = h.OpenOwned(ctx, ProductionPaths(), owner, ExistingInstall)
	}
	if e != nil {
		return out, e
	}
	defer closeOperation(c, &out, &err)
	// Re-read everything under the operation lock; the previous view authorizes
	// no mutation and is never trusted as a cached settlement plan.
	ob, e := observeTransaction(ctx, h, c, req.TransactionID)
	if e != nil {
		return out, e
	}
	tx := ob.tx
	if tx.Phase == forwardRecoveryExchangePhase {
		return out, errors.New("explicit_forward_recovery_required")
	}
	if tx.TerminalStatus != "" {
		if terminalAction(tx) != req.Action {
			return out, errors.New("terminal_action_mismatch")
		}
		if e = verifyTerminal(ctx, h, c, ob); e != nil {
			return out, e
		}
		out = transactionOutcome("settle", tx)
		if !ob.terminal {
			if e = c.ArchiveTerminal(tx); e != nil {
				return out, e
			}
		}
		return completedOutcome("settle", tx, tx.DesiredBoot), nil
	}
	if len(tx.Attempts) >= 16 {
		return out, errors.New("settlement_attempt_limit")
	}
	if req.Action == FinishInstall {
		if !sameRaw(mustJSON(tx), mustJSON(before)) {
			return out, errors.New("transaction_changed")
		}
		if e = recordAttempt(&tx, req.Action, "finish-install"); e != nil {
			return out, e
		}
		if e = writeRecord(c, "transaction.json", tx); e != nil {
			return out, e
		}
		out = transactionOutcome("settle", tx)
		if reuseInstall(tx) {
			e = finishRetainedInstall(ctx, h, c, &tx, ob.ownership.InstallID, ob.snapshot.BootID, req.Bundle, false)
		} else {
			e = finishInitialInstall(ctx, h, c, &tx, ob.ownership.InstallID, ob.snapshot.BootID, req.Bundle)
		}
		if e != nil {
			return out, e
		}
		return completedOutcome("settle", tx, false), nil
	}
	if tx.Operation == "install" || tx.Operation == "uninstall" {
		return out, errors.New("settlement_action_not_applicable")
	}
	if tx.Operation == "upgrade" && ob.release.Manifest.AdapterABI == 2 && req.Action != RestoreOldSelection {
		old, e := c.VerifyRelease(tx.OldRelease)
		if e != nil {
			return out, e
		}
		if e := verifyPendingForwardRelation(c, tx, old); e != nil {
			return out, e
		}
	}
	if req.Action == RestoreOldSelection {
		if !ob.selectedReceiptMatches() {
			if e = verifySelectionReceiptGap(c, ob); e != nil {
				return out, e
			}
		}
		return restoreOldSelection(ctx, h, c, ob, out)
	}
	if e = verifySelectedUnit(c, ob.release, owner, selectedUnitHash(tx)); e != nil {
		return out, e
	}
	if !ob.selectedReceiptMatches() {
		return out, errors.New("selected_receipt_mismatch")
	}
	if req.Action == CompleteReady {
		if !tx.CandidateMayHaveRun && !(tx.Operation == "upgrade" && tx.SelectedRelease == tx.OldRelease) {
			return out, errors.New("never_authorized_selection")
		}
		ready, e := observeManagementReady(ctx, h, ob.release, owner, ob.snapshot.Unit)
		if e != nil {
			return out, e
		}
		if e = recordAttempt(&tx, req.Action, "record-observed-ready"); e != nil {
			return out, e
		}
		tx.CandidateMayHaveRun = true
		if e = writeRecord(c, "transaction.json", tx); e != nil {
			return out, e
		}
		out = transactionOutcome("settle", tx)
		if e = completeReady(ctx, h, c, &tx, ob.ownership.InstallID, ob.release, ob.snapshot, ready); e != nil {
			return out, e
		}
		return completedOutcome("settle", tx, tx.DesiredBoot), nil
	}
	if req.Action != StartSelected && req.Action != LeaveStopped && req.Action != StopSelected {
		return out, errors.New("settlement_action_not_applicable")
	}
	if ob.snapshot.Unit.Job != "" {
		return out, errors.New("manager_job_pending")
	}
	var lease io.Closer
	if req.Action != StopSelected {
		lease, _, e = lockStopped(ctx, h, c)
		if e != nil {
			return out, e
		}
		defer func() { err = errors.Join(err, uncertainOutcome(lease.Close())) }()
		if req.Action == StartSelected {
			inspection, e := h.InspectAsService(ctx, ob.release, owner)
			if e != nil {
				return out, e
			}
			if e = AdmitReleaseInspection(ob.release, inspection, RestartAdmission); e != nil {
				return out, e
			}
		}
	}
	intent := "settle-stopped"
	if req.Action == StartSelected {
		intent = "start"
	}
	if e = recordAttempt(&tx, req.Action, intent); e != nil {
		return out, e
	}
	if e = writeRecord(c, "transaction.json", tx); e != nil {
		return out, e
	}
	out = transactionOutcome("settle", tx)
	if req.Action == StartSelected {
		if e = authorizeAndStart(ctx, h, c, &tx, ob.ownership.InstallID, ob.release, ob.snapshot.BootID, lease); e != nil {
			return out, e
		}
		return completedOutcome("settle", tx, tx.DesiredBoot), nil
	}
	return settleStopped(ctx, h, c, ob, tx, req.Action, out, nil)
}

// Both settlement and explicit boot disablement hold operation custody and,
// for LeaveStopped, the existing state lock until the terminal record is durable.
func settleStopped(ctx context.Context, h ControllerHost, c Custody, ob transactionObservation, tx Transaction, action SettlementAction, out Outcome, guard func(HostSnapshot, string) error) (result Outcome, err error) {
	var e error
	var lease io.Closer
	if e = setGate(c, &tx, ob.ownership.InstallID, ob.snapshot.BootID, "blocked"); e != nil {
		return out, e
	}
	if guard != nil {
		if e = guard(ob.snapshot, "enabled"); e != nil {
			return out, e
		}
	}
	if ob.snapshot.Unit.UnitFileState == "enabled" {
		if _, e = h.Manager(ctx, ManagerDisable); e != nil {
			return out, e
		}
	}
	if action == StopSelected {
		current, e := h.Observe(ctx)
		if e != nil {
			return out, uncertainOutcome(e)
		}
		if validateStoppedObservation(current) != nil {
			if current.Unit.Job != "" {
				return out, errors.New("manager_job_pending")
			}
			if _, e = h.Manager(ctx, ManagerStop); e != nil {
				return out, e
			}
		}
		lease, _, e = lockStopped(ctx, h, c)
		if e != nil {
			return out, e
		}
		defer func() { err = errors.Join(err, uncertainOutcome(lease.Close())) }()
	}
	stopped, e := h.Observe(ctx)
	if e != nil {
		return out, uncertainOutcome(e)
	}
	if e = validateStoppedObservation(stopped); e != nil {
		return out, e
	}
	if stopped.Unit.UnitFileState != "disabled" {
		return out, errors.New("boot_disable_unconfirmed")
	}
	if guard != nil {
		if e = guard(stopped, "disabled"); e != nil {
			return out, uncertainOutcome(e)
		}
	}
	status := "stopped_same_release"
	if action == LeaveStopped {
		if e = setGate(c, &tx, ob.ownership.InstallID, stopped.BootID, "selected"); e != nil {
			return out, e
		}
		status = "installed_stopped"
	}
	tx.DesiredBoot = false
	tx.DesiredRunning = false
	if e = finishTransaction(c, &tx, status); e != nil {
		return out, e
	}
	return completedOutcome(out.Operation, tx, false), nil
}
func restoreOldSelection(ctx context.Context, h ControllerHost, c Custody, ob transactionObservation, out Outcome) (result Outcome, err error) {
	tx := ob.tx
	if tx.Operation != "upgrade" || tx.CandidateMayHaveRun || tx.StoppedInventorySHA256 == "" || ob.gate.State == "start-authorized" || ob.gate.State == "ready" {
		return out, errors.New("old_selection_forbidden")
	}
	lease, s, e := lockStopped(ctx, h, c)
	if e != nil {
		return out, e
	}
	defer func() { err = errors.Join(err, uncertainOutcome(lease.Close())) }()
	inv, e := c.InventoryData()
	if e != nil {
		return out, e
	}
	if inv.SHA256 != tx.StoppedInventorySHA256 {
		return out, errors.New("stopped_inventory_changed")
	}
	expectedBackup := path.Join("backups", tx.ID, "verified.json")
	if tx.BackupReceipt != "" && tx.BackupReceipt != expectedBackup {
		return out, errors.New("backup_transaction_mismatch")
	}
	// Backup publishes this deterministic completion receipt before the journal
	// reference. An empty reference cannot hide an already completed backup.
	var backup BackupReceipt
	backupErr := readRecord(c, expectedBackup, &backup)
	if backupErr == nil {
		if backup.ID != tx.ID {
			return out, errors.New("backup_transaction_mismatch")
		}
		if e = c.VerifyBackup(backup, inv); e != nil {
			return out, e
		}
		tx.BackupReceipt = expectedBackup
	} else if !errors.Is(backupErr, os.ErrNotExist) || tx.BackupReceipt != "" {
		return out, backupErr
	}

	old, e := c.VerifyRelease(tx.OldRelease)
	if e != nil {
		return out, e
	}
	if old.Manifest.AdapterABI == 2 {
		if e := verifyForwardRecoveryRelation(c, tx, old); e != nil {
			return out, e
		}
	}
	raw, e := c.ReadUnit()
	if e != nil {
		return out, e
	}
	if digest(raw) != tx.OldUnitSHA256 && digest(raw) != tx.NewUnitSHA256 {
		return out, errors.New("unit_not_transaction_bound")
	}
	unit, e := RenderUnit(old, tx.Owner)
	if e != nil || digest(unit) != tx.OldUnitSHA256 {
		return out, errors.New("old_unit_mismatch")
	}
	inspection, e := h.InspectAsService(ctx, old, tx.Owner)
	if e != nil {
		return out, e
	}
	if e = AdmitReleaseInspection(old, inspection, RestartAdmission); e != nil {
		return out, e
	}
	// Inspection itself is not assumed harmless: recheck the complete held tree.
	after, e := c.InventoryData()
	if e != nil {
		return out, e
	}
	if after.SHA256 != inv.SHA256 {
		return out, errors.New("inspection_changed_data")
	}
	if e = recordAttempt(&tx, RestoreOldSelection, "restore-old-selection"); e != nil {
		return out, e
	}
	tx.SelectedRelease = tx.OldRelease
	tx.Phase = "restore_selection_intent"
	if e = writeRecord(c, "transaction.json", tx); e != nil {
		return out, e
	}
	out = transactionOutcome("settle", tx)
	if e = setGate(c, &tx, ob.ownership.InstallID, s.BootID, "blocked"); e != nil {
		return out, e
	}
	if s.Unit.UnitFileState == "enabled" {
		if _, e = h.Manager(ctx, ManagerDisable); e != nil {
			return out, e
		}
	}
	if digest(raw) != tx.OldUnitSHA256 {
		if e = c.InstallUnit(unit); e != nil {
			return out, e
		}
	}
	if _, e = h.Manager(ctx, ManagerReload); e != nil {
		return out, e
	}
	s, e = h.Observe(ctx)
	if e != nil {
		return out, uncertainOutcome(e)
	}
	if e = validateStoppedObservation(s); e != nil {
		return out, e
	}
	if s.Unit.UnitFileState != "disabled" {
		return out, errors.New("boot_disable_unconfirmed")
	}
	if e = verifySelectedUnit(c, old, tx.Owner, tx.OldUnitSHA256); e != nil {
		return out, e
	}
	// Reload can block while another maintenance process touches the stopped
	// application tree. Unit bytes may already be replaced, but do not publish
	// the selection or clear the blocked gate without rechecking the data.
	final, e := c.InventoryData()
	if e != nil {
		out.Code = "restore_stopped_inventory_unverified"
		return out, errors.Join(errors.New(out.Code), e)
	}
	if final.SHA256 != inv.SHA256 {
		out.Code = "restore_stopped_inventory_changed"
		return out, errors.New(out.Code)
	}
	if e = ctx.Err(); e != nil {
		return out, e
	}
	receipt := ob.receipt
	receipt.Release = tx.OldRelease
	receipt.UnitSHA256 = tx.OldUnitSHA256
	if e = writeRecord(c, "receipt.json", receipt); e != nil {
		return out, e
	}
	if e = setGate(c, &tx, ob.ownership.InstallID, s.BootID, "selected"); e != nil {
		return out, e
	}
	tx.DesiredBoot = false
	tx.DesiredRunning = false
	if e = finishTransaction(c, &tx, "aborted_before_candidate"); e != nil {
		return out, e
	}
	return completedOutcome("settle", tx, false), nil
}
