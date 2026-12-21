package native

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path"
	"reflect"
)

type transactionObservation struct {
	tx        Transaction
	ownership OwnershipRecord
	receipt   InstallationReceipt
	gate      Activation
	release   Release
	snapshot  HostSnapshot
	terminal  bool
}

func (ob transactionObservation) selectedReceiptMatches() bool {
	return ob.receipt.Release == ob.tx.SelectedRelease && ob.receipt.UnitSHA256 == selectedUnitHash(ob.tx)
}

// A write of the new receipt can precede the selection journal. Conversely,
// a manual restore journals the old selection before replacing the new receipt.
// Neither gap authorizes normal settlement. Accept only the transaction's
// exact new receipt with the old selection and a stopped, nonexecuting gate.
// The controller still has to lock and verify the complete cold backup.
func verifySelectionReceiptGap(v OwnedReader, ob transactionObservation) error {
	tx, r, gate := ob.tx, ob.receipt, ob.gate
	bad := errors.New("unverified_selection_receipt_gap")
	if tx.Operation != "upgrade" || tx.CandidateMayHaveRun || tx.SelectedRelease != tx.OldRelease ||
		r.Release != tx.NewRelease || r.UnitSHA256 != tx.NewUnitSHA256 ||
		gate.TransactionID != tx.ID || gate.CandidateMayHaveRun || !oneOf(gate.State, "blocked", "selected") ||
		validateStoppedObservation(ob.snapshot) != nil || len(tx.Attempts) >= 16 ||
		!hashPattern.MatchString(tx.StoppedInventorySHA256) || tx.BackupReceipt != path.Join("backups", tx.ID, "verified.json") {
		return bad
	}
	if ob.release.Manifest.AdapterABI == 2 && verifyForwardRecoveryRelation(v, tx, ob.release) != nil {
		return bad
	}
	raw, err := v.ReadUnit()
	if err != nil {
		return err
	}
	sum := digest(raw)
	switch tx.Phase {
	case "selection_intent":
		if sum != tx.NewUnitSHA256 {
			return bad
		}
	case "restore_selection_intent":
		if len(tx.Attempts) == 0 || (sum != tx.NewUnitSHA256 && sum != tx.OldUnitSHA256) {
			return bad
		}
		last := tx.Attempts[len(tx.Attempts)-1]
		if last.Action != RestoreOldSelection || last.Intent != "restore-old-selection" {
			return bad
		}
	default:
		return bad
	}
	var backup BackupReceipt
	if err := readRecord(v, tx.BackupReceipt, &backup); err != nil || backup.ID != tx.ID || backup.InventorySHA256 != tx.StoppedInventorySHA256 {
		return bad
	}
	return nil
}

func readTransaction(v OwnedReader, id string) (Transaction, bool, error) {
	var tx Transaction
	raw, e := v.ReadRecord("transaction.json")
	if errors.Is(e, os.ErrNotExist) {
		raw, e = v.ReadRecord(path.Join("transactions", id+".json"))
		if e != nil {
			return tx, false, e
		}
		if e = decodeClosed(raw, transactionLimit, &tx); e != nil {
			return tx, false, e
		}
		if tx.ID != id || tx.TerminalStatus == "" || tx.Phase != "completed" {
			return tx, false, errors.New("terminal_transaction_mismatch")
		}
		return tx, true, nil
	}
	if e != nil {
		return tx, false, e
	}
	if e = decodeClosed(raw, transactionLimit, &tx); e != nil {
		return tx, false, e
	}
	if tx.ID != id {
		return tx, false, errors.New("transaction_id_mismatch")
	}
	return tx, false, nil
}
func observeTransaction(ctx context.Context, h ControllerHost, v OwnedReader, id string) (transactionObservation, error) {
	var ob transactionObservation
	var e error
	ob.tx, ob.terminal, e = readTransaction(v, id)
	if e != nil {
		return ob, e
	}
	s, o, e := observeOwned(ctx, h)
	ob.snapshot = s
	if e != nil {
		return ob, e
	}
	if e = validateTransaction(ob.tx, o); e != nil {
		return ob, e
	}
	if e = readRecord(v, "ownership.json", &ob.ownership); e != nil {
		return ob, e
	}
	if ob.ownership.Owner != o {
		return ob, errors.New("transaction_owner_mismatch")
	}
	e = readRecord(v, "receipt.json", &ob.receipt)
	if e != nil && !(ob.tx.Operation == "install" && errors.Is(e, os.ErrNotExist)) {
		return ob, e
	}
	if e == nil && (ob.receipt.InstallID != ob.ownership.InstallID || ob.receipt.Owner != o || ob.receipt.RetainedData && !removalTransaction(ob.tx) && !reuseInstall(ob.tx)) {
		return ob, errors.New("receipt_owner_mismatch")
	}
	e = readRecord(v, "activation.json", &ob.gate)
	if e != nil && !(ob.tx.Operation == "install" && errors.Is(e, os.ErrNotExist)) {
		return ob, e
	}
	if e == nil && (ob.gate.InstallID != ob.ownership.InstallID || ob.gate.UID != o.UID || ob.gate.GID != o.GID) {
		return ob, errors.New("activation_owner_mismatch")
	}
	if ob.gate.Format != "" {
		if reuseInstall(ob.tx) {
			e = verifyReuseProgress(v, ob.tx)
		} else {
			e = verifyObservedGate(v, ob.tx, ob.receipt, ob.gate, ob.ownership.InstallID)
		}
		if e != nil {
			return ob, e
		}
	}
	if removalTransaction(ob.tx) {
		ob.release, _, e = v.VerifyRemoval(ob.tx.SelectedRelease, ob.tx.ID)
	} else {
		ob.release, e = v.VerifyRelease(ob.tx.SelectedRelease)
	}
	if e != nil && !(ob.tx.Operation == "install" && errors.Is(e, os.ErrNotExist)) {
		return ob, e
	}
	return ob, nil
}

// A stopped start-intent may be diagnosed after a different boot. Exposing
// the explicit action is advice only; settlement still acquires stopped
// custody and verifies the application backup's complete bytes before writing.
func forwardRecoveryAdviceReceipt(tx Transaction) string {
	if tx.Operation != "upgrade" || tx.Phase != "start_intent" || tx.TerminalStatus != "" ||
		!tx.CandidateMayHaveRun || tx.SelectedRelease != tx.NewRelease ||
		tx.BackupReceipt != path.Join("backups", tx.ID, "verified.json") ||
		!hashPattern.MatchString(tx.StoppedInventorySHA256) {
		return ""
	}
	return tx.BackupReceipt
}

func forwardRecoveryAdviceAvailable(h ControllerHost, ob transactionObservation, first map[string][]byte) bool {
	name := forwardRecoveryAdviceReceipt(ob.tx)
	_, supported := h.(managedForwardRecoveryBackend)
	if name == "" || !supported || ob.release.Manifest.Format != restartForwardManifestV2 ||
		ob.snapshot.Unit.UnitFileState != "disabled" || validateOwnedUnit(ob.snapshot.Unit) != nil ||
		validateStoppedObservation(ob.snapshot) != nil ||
		!matchingActivation(ob.gate, ob.tx, ob.ownership.InstallID) {
		return false
	}
	var backup BackupReceipt
	raw := first[name]
	return decodeClosed(raw, transactionLimit, &backup) == nil &&
		bytes.Equal(raw, mustJSON(backup)) && validateBackupReceipt(backup) == nil &&
		backup.ID == ob.tx.ID && backup.InventorySHA256 == ob.tx.StoppedInventorySHA256
}

func snapshotRecords(v OwnedReader, id string) (map[string][]byte, error) {
	raw := map[string][]byte{}
	for _, n := range []string{"ownership.json", "transaction.json", "receipt.json", "activation.json", retainedName(id), path.Join("transactions", id+".json")} {
		b, e := v.ReadRecord(n)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			return nil, e
		}
		raw[n] = b
	}
	tx, _, e := readTransaction(v, id)
	if e != nil {
		return nil, e
	}
	backupReceipt := forwardRecoveryAdviceReceipt(tx)
	if tx.Operation == "upgrade" && oneOf(tx.Phase, "selection_intent", "restore_selection_intent") {
		backupReceipt = path.Join("backups", tx.ID, "verified.json")
	}
	if name := backupReceipt; name != "" {
		b, err := v.ReadRecord(name)
		if err == nil {
			raw[name] = b
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	if tx.Phase == forwardRecoveryExchangePhase {
		name := forwardCutoverIntentName(tx.ID)
		pin, err := v.ReadRecord(name)
		if err != nil {
			return nil, err
		}
		raw[name] = pin
	}
	removalID := ""
	if removalTransaction(tx) {
		removalID = tx.ID
	}
	if reuseInstall(tx) {
		removalID, e = reuseRemovalID(tx)
		if e != nil {
			return nil, e
		}
	}
	if removalID != "" {
		old := tx.SelectedRelease
		if reuseInstall(tx) {
			old = tx.OldRelease
		}
		for _, n := range []string{retainedName(removalID), removalIntentName(removalID, old.ManifestSHA256), path.Join("transactions", removalID+".json")} {
			b, e := v.ReadRecord(n)
			if errors.Is(e, os.ErrNotExist) {
				continue
			}
			if e != nil {
				return nil, e
			}
			raw[n] = b
		}
	}
	b, e := v.ReadUnit()
	if e == nil {
		raw["unit"] = b
	} else if !errors.Is(e, os.ErrNotExist) {
		return nil, e
	}
	return raw, nil
}
func Reconcile(ctx context.Context, h ControllerHost, id string) (out Outcome, err error) {
	out = outcome("reconcile", "refused", "manual_recovery_required")
	defer func() {
		classifyUnknownOutcome(&out, err)
		if errors.Is(err, ErrOutcomeUnknown) {
			out.AllowedActions = []SettlementAction{}
			out.ManagementReady = false
		}
	}()
	if !validID(id) {
		return out, errors.New("transaction_id_required")
	}
	before, o, e := observeOwned(ctx, h)
	if e != nil {
		return out, e
	}
	v, e := h.ReadOwned(ctx, ProductionPaths(), o)
	if e != nil {
		probe, supported := h.(interface {
			verifyExchangedRecoveryForReconcile(context.Context, Owner, string) error
		})
		if !supported || !errors.Is(e, errOwnedDataReplaced) {
			return out, e
		}
		if e := probe.verifyExchangedRecoveryForReconcile(ctx, o, id); e != nil {
			return out, uncertainOutcome(e)
		}
		final, e := h.Observe(ctx)
		if e != nil || !reflect.DeepEqual(before, final) {
			return out, uncertainOutcome(errors.Join(errors.New("observation_changed"), e))
		}
		out.TransactionID, out.Status, out.Code = id, "transaction_pending", "explicit_settlement_required"
		out.AllowedActions = []SettlementAction{RestoreVerifiedApplication}
		return out, nil
	}
	first, e := snapshotRecords(v, id)
	if e != nil {
		return out, e
	}
	ob, e := observeTransaction(ctx, h, v, id)
	if e != nil {
		return out, e
	}
	out.TransactionID = id
	out.Status = "transaction_pending"
	out.Code = "explicit_settlement_required"
	out.BootEnabled = ob.snapshot.Unit.UnitFileState == "enabled"
	if ob.tx.TerminalStatus == "" && ob.tx.Operation == "upgrade" && ob.release.Manifest.AdapterABI == 2 {
		old, e := v.VerifyRelease(ob.tx.OldRelease)
		if e != nil {
			return out, uncertainOutcome(e)
		}
		if e := verifyPendingForwardRelation(v, ob.tx, old); e != nil {
			return out, uncertainOutcome(e)
		}
	}
	var pendingReady ProcessTuple
	if ob.tx.TerminalStatus != "" {
		if e = verifyTerminal(ctx, h, v, ob); e != nil {
			return out, e
		}
		out = completedOutcome("reconcile", ob.tx, out.BootEnabled)
	} else if removalTransaction(ob.tx) {
		out.AllowedActions = []SettlementAction{FinishUninstall}
		out.RetainedData = true
	} else if ob.tx.Operation == "install" {
		out.AllowedActions = []SettlementAction{FinishInstall}
		out.RequiresInitialization = !reuseInstall(ob.tx)
		if initialCancellationEligible(ob) {
			out.AllowedActions = append(out.AllowedActions, FinishUninstall)
		}
	} else if ob.tx.Phase == forwardRecoveryExchangePhase {
		var intent forwardCutoverIntent
		if e = readRecord(v, forwardCutoverIntentName(ob.tx.ID), &intent); e != nil {
			return out, uncertainOutcome(e)
		}
		if e = verifyForwardExchangeBlocked(intent, ob.ownership, ob.tx, ob.gate, ob.snapshot); e != nil {
			return out, uncertainOutcome(e)
		}
		out.AllowedActions = []SettlementAction{RestoreVerifiedApplication}
	} else if !ob.selectedReceiptMatches() {
		if e = verifySelectionReceiptGap(v, ob); e != nil {
			return out, uncertainOutcome(e)
		}
		out.AllowedActions = []SettlementAction{RestoreOldSelection}
	} else {
		if e = verifySelectedUnit(v, ob.release, ob.tx.Owner, selectedUnitHash(ob.tx)); e != nil {
			out.Code = "manual_recovery_required"
			if ob.tx.Operation == "upgrade" && !ob.tx.CandidateMayHaveRun && ob.tx.StoppedInventorySHA256 != "" && validateStoppedObservation(ob.snapshot) == nil {
				if raw, re := v.ReadUnit(); re == nil && (digest(raw) == ob.tx.OldUnitSHA256 || digest(raw) == ob.tx.NewUnitSHA256) {
					out.AllowedActions = []SettlementAction{RestoreOldSelection}
					out.Code = "explicit_settlement_required"
				}
			}
		} else {
			stopped := validateStoppedObservation(ob.snapshot) == nil
			if stopped {
				out.AllowedActions = []SettlementAction{StartSelected, LeaveStopped, StopSelected}
			} else if ob.snapshot.Unit.Job == "" {
				out.AllowedActions = []SettlementAction{StopSelected}
			}
			if stopped && !ob.tx.CandidateMayHaveRun && ob.tx.Operation == "upgrade" && ob.tx.StoppedInventorySHA256 != "" {
				out.AllowedActions = append(out.AllowedActions, RestoreOldSelection)
			}
			if stopped && forwardRecoveryAdviceAvailable(h, ob, first) {
				out.AllowedActions = append(out.AllowedActions, RestoreVerifiedApplication)
			}
			if ob.tx.CandidateMayHaveRun || ob.tx.SelectedRelease == ob.tx.OldRelease {
				pendingReady, _ = observeManagementReady(ctx, h, ob.release, ob.tx.Owner, ob.snapshot.Unit)
			}
		}
	}
	var latest Release
	var ve error
	if removalTransaction(ob.tx) {
		latest, _, ve = v.VerifyRemoval(ob.tx.SelectedRelease, ob.tx.ID)
	} else {
		latest, ve = v.VerifyRelease(ob.tx.SelectedRelease)
	}
	if !(ob.release.ID == "" && errors.Is(ve, os.ErrNotExist)) && (ve != nil || releaseIdentity(latest) != releaseIdentity(ob.release)) {
		return out, uncertainOutcome(errors.Join(errors.New("observed_release_changed"), ve))
	}
	after, e := snapshotRecords(v, id)
	if e != nil {
		return out, uncertainOutcome(e)
	}
	final, e := h.Observe(ctx)
	if e != nil {
		return out, uncertainOutcome(e)
	}
	if !reflect.DeepEqual(before, final) || !reflect.DeepEqual(first, after) {
		out.AllowedActions = []SettlementAction{}
		return out, uncertainOutcome(errors.New("observation_changed"))
	}
	if pendingReady.PID != 0 {
		confirmed, e := observeManagementReady(ctx, h, latest, ob.tx.Owner, final.Unit)
		if e != nil || confirmed != pendingReady {
			return out, uncertainOutcome(errors.New("pending_management_identity_changed"))
		}
		out.AllowedActions = append(out.AllowedActions, CompleteReady)
		out.ManagementReady = true
	}
	// Publish the separate reuse identifier only after the archived removal,
	// custody, and repeated host observations were all verified. Terminal
	// bytes left in the active journal still need settlement, not reuse.
	if ob.terminal && removalTransaction(ob.tx) && out.Status == "removed_data_retained" {
		out.RetainedInstallID = ob.ownership.InstallID
	}
	return out, nil
}
func sameRaw(a, b []byte) bool { return bytes.Equal(a, b) }
func terminalAction(tx Transaction) SettlementAction {
	if len(tx.Attempts) > 0 {
		return tx.Attempts[len(tx.Attempts)-1].Action
	}
	if removalTransaction(tx) {
		return FinishUninstall
	}
	if tx.Operation == "install" {
		return FinishInstall
	}
	if tx.TerminalStatus == "installed_stopped" {
		return LeaveStopped
	}
	return ""
}
func verifyTerminal(ctx context.Context, h ControllerHost, v OwnedReader, ob transactionObservation) error {
	tx := ob.tx
	if reuseInstall(tx) {
		if e := verifyReuseProgress(v, tx); e != nil {
			return e
		}
	}
	if removalTransaction(tx) && tx.TerminalStatus == "removed_data_retained" {
		return verifyRemovalTerminal(ctx, h, v, ob)
	}
	if tx.Phase != "completed" || tx.TerminalStatus == "" {
		return errors.New("terminal_receipt_required")
	}
	if tx.Operation == "stop" && len(tx.Attempts) == 0 {
		var prior Transaction
		if e := readRecord(v, path.Join("transactions", ob.gate.TransactionID+".json"), &prior); e != nil {
			return e
		}
		if e := validateEstablishedActivation(ob.receipt, ob.gate, prior); e != nil {
			return e
		}
		if tx.SelectedRelease != ob.receipt.Release || tx.GateState != ob.gate.State || tx.CandidateMayHaveRun != ob.gate.CandidateMayHaveRun || tx.TerminalStatus != "stopped_same_release" || (ob.snapshot.Unit.UnitFileState == "enabled") != tx.DesiredBoot {
			return errors.New("terminal_stop_drifted")
		}
		if e := verifySelectedUnit(v, ob.release, tx.Owner, selectedUnitHash(tx)); e != nil {
			return e
		}
		return validateStoppedObservation(ob.snapshot)
	}
	if ob.receipt.Release != tx.SelectedRelease || ob.receipt.UnitSHA256 != selectedUnitHash(tx) || !matchingActivation(ob.gate, tx, ob.ownership.InstallID) || ob.gate.State != tx.GateState {
		return errors.New("terminal_objects_drifted")
	}
	if e := verifySelectedUnit(v, ob.release, tx.Owner, selectedUnitHash(tx)); e != nil {
		return e
	}
	if e := validateOwnedUnit(ob.snapshot.Unit); e != nil {
		return e
	}
	if (ob.snapshot.Unit.UnitFileState == "enabled") != tx.DesiredBoot {
		return errors.New("terminal_boot_drifted")
	}
	if tx.GateState == "ready" {
		return verifyManagementReady(ctx, h, ob.release, tx.Owner, ob.snapshot.Unit)
	}
	return validateStoppedObservation(ob.snapshot)
}

func verifyObservedGate(v OwnedReader, tx Transaction, r InstallationReceipt, a Activation, installID string) error {
	if a.TransactionID != tx.ID {
		if tx.Operation == "install" {
			return errors.New("initial_gate_transaction_mismatch")
		}
		var prior Transaction
		if e := readRecord(v, path.Join("transactions", a.TransactionID+".json"), &prior); e != nil {
			return e
		}
		if e := validateEstablishedActivation(r, a, prior); e != nil {
			return e
		}
		if r.Release != tx.SelectedRelease && !(tx.Operation == "upgrade" && r.Release == tx.OldRelease && !tx.CandidateMayHaveRun) {
			return errors.New("gate_previous_selection_mismatch")
		}
		return nil
	}
	selected := tx.SelectedRelease
	if a.State == "ready" || a.State == "start-authorized" {
		if !tx.CandidateMayHaveRun || !matchingActivation(a, tx, installID) {
			return errors.New("executable_gate_transaction_mismatch")
		}
		return nil
	}
	for _, release := range []ReleaseIdentity{tx.OldRelease, tx.NewRelease} {
		if release == (ReleaseIdentity{}) {
			continue
		}
		tx.SelectedRelease = release
		want := activationFor(tx, installID, a.BootID, a.State)
		want.CandidateMayHaveRun = a.CandidateMayHaveRun
		if a == want && (!a.CandidateMayHaveRun || tx.CandidateMayHaveRun && release == selected) {
			return nil
		}
	}
	return errors.New("gate_transaction_mismatch")
}

// A suggestion from read-only ownership and publication evidence, not removal
// authority. Settlement still rechecks stopped/empty data and lock custody.
func initialCancellationEligible(ob transactionObservation) bool {
	tx := ob.tx
	if tx.Operation != "install" || tx.TerminalStatus != "" || tx.OldRelease != (ReleaseIdentity{}) || tx.CandidateMayHaveRun || tx.DesiredRunning || tx.DesiredBoot || tx.GateState != "blocked" || tx.SelectedRelease != tx.NewRelease || releaseIdentity(ob.release) != tx.NewRelease {
		return false
	}
	resources := initialResources(ProductionPaths(), tx.Owner)
	if len(ob.ownership.Resources) != len(resources)+1 {
		return false
	}
	for i, claim := range ob.ownership.Resources {
		name := ProductionPaths().Control
		if i > 0 {
			name = resources[i-1].name
		}
		if claim.Path != name || !claim.Intent || !claim.Observed {
			return false
		}
	}
	return true
}
