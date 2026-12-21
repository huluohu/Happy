package native

import (
	"context"
	"errors"
	"path"
	"reflect"
)

func Upgrade(ctx context.Context, h ControllerHost, b *VerifiedBundle) (out Outcome, err error) {
	out = outcome("upgrade", "refused", "")
	defer func() { markPartial(&out, &err) }()
	if b == nil {
		return out, errors.New("verified_bundle_required")
	}
	if e := b.validateLifecycleIdentity(); e != nil {
		if errors.Is(e, errNativeMCPOffContentOnlyCandidate) {
			out.Code = errNativeMCPOffContentOnlyCandidate.Error()
		}
		return out, e
	}
	c, s, receipt, _, old, e := openEstablished(ctx, h)
	if e != nil {
		return out, e
	}
	defer closeOperation(c, &out, &err)
	if e = CheckUpgradeRelation(old.Manifest, b); e != nil {
		return out, e
	}
	next := bundleRelease(b)
	if releaseIdentity(next) == releaseIdentity(old) {
		out.Status = "already_installed"
		out.BootEnabled = s.Unit.UnitFileState == "enabled"
		return out, nil
	}
	if e = requireUpgradeSchemaObservation(ctx, h, old, next, receipt.Owner); e != nil {
		out.Code = upgradeSchemaObservationCode(e)
		return out, e
	}
	unit, e := RenderUnit(next, receipt.Owner)
	if e != nil {
		return out, e
	}
	tx, e := newTransaction("upgrade", receipt, s)
	if e != nil {
		return out, e
	}
	tx.NewRelease = releaseIdentity(next)
	tx.NewUnitSHA256 = digest(unit)
	// Preparing and validating inputs does not authorize work after the
	// request was cancelled. This is the last check before the first write.
	if e = ctx.Err(); e != nil {
		out.Code = errUpgradeSchemaObservationUnknown.Error()
		return out, e
	}
	if e = writeRecord(c, "transaction.json", tx); e != nil {
		return out, e
	}
	out = transactionOutcome("upgrade", tx)
	out.BootEnabled = s.Unit.UnitFileState == "enabled"
	staged, e := c.Stage(b)
	if e != nil {
		return out, e
	}
	if releaseIdentity(staged) != tx.NewRelease {
		return out, errors.New("staged_release_mismatch")
	}
	tx.Phase = "quiesce_intent"
	if e = writeRecord(c, "transaction.json", tx); e != nil {
		return out, e
	}
	if e = setGate(c, &tx, receipt.InstallID, s.BootID, "blocked"); e != nil {
		return out, e
	}
	if s.Unit.UnitFileState == "enabled" {
		if _, e = h.Manager(ctx, ManagerDisable); e != nil {
			return out, e
		}
	}
	current, e := h.Observe(ctx)
	if e != nil {
		return out, uncertainOutcome(e)
	}
	out.BootEnabled = current.Unit.UnitFileState == "enabled"
	if e = validateOwnedUnit(current.Unit); e != nil {
		return out, e
	}
	if current.Unit.UnitFileState != "disabled" {
		return out, errors.New("maintenance_not_disabled")
	}
	stoppedByUpgrade := false
	if e = validateStoppedObservation(current); e != nil {
		if current.Unit.Job != "" {
			return out, errors.New("manager_job_pending")
		}
		if _, e = h.Manager(ctx, ManagerStop); e != nil {
			return out, e
		}
		stoppedByUpgrade = s.Unit.MainPID != 0 && current.Unit.MainPID == s.Unit.MainPID
	}
	lease, current, e := lockStopped(ctx, h, c)
	if e != nil {
		return out, e
	}
	defer func() { err = errors.Join(err, uncertainOutcome(lease.Close())) }()
	inv, e := c.InventoryData()
	if e != nil {
		return out, e
	}
	tx.Phase = "stopped"
	tx.StoppedInventorySHA256 = inv.SHA256
	// Preserve the whole-tree proof before either read-only product inspection.
	if e = writeRecord(c, "transaction.json", tx); e != nil {
		return out, e
	}
	mode := UpgradeAdmission
	if next.Manifest.Format == restartForwardManifestV2 {
		mode = forwardUpgradeAdmission
	}
	var previousInspection Inspection
	for i, r := range []Release{old, next} {
		inspected, e := h.InspectAsService(ctx, r, tx.Owner)
		if e != nil {
			return out, e
		}
		if e = AdmitReleaseInspection(r, inspected, mode); e != nil {
			if errors.Is(e, errNativeStateSchemaUnqualified) {
				out.Code = errNativeStateSchemaUnqualified.Error()
			}
			if errors.Is(e, errUpgradeUnresolvedJobs) {
				out.Code = "upgrade_unresolved_jobs"
				// Report this upgrade's stop only from a fresh, exact owned
				// observation while the operation and state are still locked.
				if stoppedByUpgrade {
					fresh, owner, observed := observeOwned(ctx, h)
					var gate Activation
					if observed == nil && owner == tx.Owner && fresh.BootID == current.BootID &&
						fresh.Arch == current.Arch && fresh.Unit.UnitFileState == "disabled" &&
						validateOwnedUnit(fresh.Unit) == nil && validateStoppedObservation(fresh) == nil &&
						verifySelectedUnit(c, old, owner, tx.OldUnitSHA256) == nil &&
						readRecord(c, "activation.json", &gate) == nil &&
						gate == activationFor(tx, receipt.InstallID, fresh.BootID, "blocked") {
						out.StopStatus = "verified_stopped"
					}
				}
			}
			return out, e
		}
		if mode == forwardUpgradeAdmission {
			// Use the binding for admission, not for comparing reads from
			// two intentionally different verified descriptors.
			inspected.restartBinding = ""
			if i > 0 && !reflect.DeepEqual(previousInspection, inspected) {
				out.Code = "native_forward_cold_inspection_mismatch"
				return out, errors.New(out.Code)
			}
			previousInspection = inspected
		}
	}
	mediaRefused := func(err error) {
		out.Code = errUpgradeUserMediaUnavailable.Error()
		if errors.Is(err, errUpgradeUserMediaUnverified) {
			out.Code = errUpgradeUserMediaUnverified.Error()
		}
	}
	registration, e := upgradeRegistrationIdentity(c, lease, inv)
	if e != nil {
		mediaRefused(e)
		return out, e
	}
	mediaReceipt, e := h.InspectUpgradeUserMediaAsService(ctx, next, tx.Owner)
	if e != nil {
		mediaRefused(e)
		return out, e
	}
	backup, e := c.Backup(tx.ID, inv)
	if e != nil {
		return out, e
	}
	tx.BackupReceipt = path.Join("backups", backup.ID, "verified.json")
	tx.Phase = "backup_verified"
	if e = writeRecord(c, "transaction.json", tx); e != nil {
		return out, e
	}
	finalMediaReceipt, e := h.InspectUpgradeUserMediaAsService(ctx, next, tx.Owner)
	if e == nil && finalMediaReceipt != mediaReceipt {
		e = errUpgradeUserMediaUnverified
	}
	if e != nil {
		mediaRefused(e)
		return out, e
	}
	// Absence of an external registration is also a decision. Keep the
	// previous release selected until that decision survives manager reload.
	tx.Phase = "selection_intent"
	if e = writeRecord(c, "transaction.json", tx); e != nil {
		return out, e
	}
	if e = c.InstallUnit(unit); e != nil {
		return out, e
	}
	if _, e = h.Manager(ctx, ManagerReload); e != nil {
		return out, e
	}
	current, e = h.Observe(ctx)
	if e != nil {
		return out, uncertainOutcome(e)
	}
	if e = validateStoppedObservation(current); e != nil {
		return out, e
	}
	if e = validateOwnedUnit(current.Unit); e != nil {
		return out, e
	}
	if current.Unit.UnitFileState != "disabled" {
		return out, errors.New("selected_unit_enabled")
	}
	if e = verifySelectedUnit(c, next, tx.Owner, tx.NewUnitSHA256); e != nil {
		return out, e
	}
	// Even an app-only installation can acquire an external registration
	// during reload. A new, missing or changed receipt is not the plan we
	// checked on both sides of the verified application backup.
	reloadedMediaReceipt, e := h.InspectUpgradeUserMediaAsService(ctx, next, tx.Owner)
	if e == nil && reloadedMediaReceipt != mediaReceipt {
		e = errUpgradeUserMediaUnverified
	}
	if e == nil {
		var final ObjectIdentity
		final, e = upgradeRegistrationIdentity(c, lease, inv)
		if e == nil && final != registration {
			e = errUpgradeUserMediaUnverified
		}
	}
	if e != nil {
		mediaRefused(e)
		return out, e
	}
	// Matching the registration alone does not prove the still-stopped
	// application tree is the one copied and verified before manager reload.
	finalInventory, e := c.InventoryData()
	if e == nil {
		e = ctx.Err()
	}
	if e != nil {
		out.Code = "upgrade_stopped_inventory_unverified"
		return out, errors.Join(errors.New(out.Code), e)
	}
	if !sameInventory(finalInventory, inv) {
		out.Code = "upgrade_stopped_inventory_changed"
		return out, errors.New(out.Code)
	}
	tx.SelectedRelease = tx.NewRelease
	receipt.Release = tx.NewRelease
	receipt.UnitSHA256 = tx.NewUnitSHA256
	if e = writeRecord(c, "receipt.json", receipt); e != nil {
		return out, e
	}
	if e = setGate(c, &tx, receipt.InstallID, current.BootID, "selected"); e != nil {
		return out, e
	}
	tx.Phase = "selected"
	if e = writeRecord(c, "transaction.json", tx); e != nil {
		return out, e
	}
	if !tx.DesiredRunning {
		if tx.DesiredBoot {
			tx.Phase = "boot_restore_pending"
			if e = writeRecord(c, "transaction.json", tx); e != nil {
				return out, e
			}
			out.Status = "boot_restore_pending"
			out.Code = "explicit_start_or_leave_stopped_required"
			out.AllowedActions = []SettlementAction{StartSelected, LeaveStopped}
			return out, nil
		}
		if e = finishTransaction(c, &tx, "installed_stopped"); e != nil {
			return out, e
		}
		return completedOutcome("upgrade", tx, false), nil
	}
	if e = recordAttempt(&tx, StartSelected, "start"); e != nil {
		return out, e
	}
	if e = authorizeAndStart(ctx, h, c, &tx, receipt.InstallID, next, current.BootID, lease); e != nil {
		return out, e
	}
	return completedOutcome("upgrade", tx, tx.DesiredBoot), nil
}

func preflightUpgrade(ctx context.Context, h ControllerHost, req InstallRequest) (Outcome, error) {
	out := outcome("preflight", "refused", "")
	if h == nil {
		return out, ErrUnavailable
	}
	if req.Bundle == nil {
		return out, errors.New("verified_bundle_required")
	}
	if e := req.Bundle.validateLifecycleIdentity(); e != nil {
		if errors.Is(e, errNativeMCPOffContentOnlyCandidate) {
			out.Code = errNativeMCPOffContentOnlyCandidate.Error()
		}
		return out, e
	}
	before, o, e := observeOwned(ctx, h)
	if e != nil {
		return out, e
	}
	if req.ServiceUser != "" && req.ServiceUser != o.Name {
		return out, errors.New("service_user_mismatch")
	}
	v, e := h.ReadOwned(ctx, ProductionPaths(), o)
	if e != nil {
		return out, e
	}
	if e = noPending(v); e != nil {
		return out, e
	}
	receipt, gate, old, e := established(v, o)
	if e != nil {
		return out, e
	}
	if e = CheckUpgradeRelation(old.Manifest, req.Bundle); e != nil {
		return out, e
	}
	next := bundleRelease(req.Bundle)
	if releaseIdentity(next) != releaseIdentity(old) {
		var running ProcessTuple
		if validateStoppedObservation(before) != nil {
			running, e = observeManagementReady(ctx, h, old, o, before.Unit)
			if e != nil {
				out.Code = errUpgradeSchemaObservationUnknown.Error()
				return out, errUpgradeSchemaObservationUnknown
			}
		}
		if e = requireUpgradeSchemaObservation(ctx, h, old, next, o); e != nil {
			out.Code = upgradeSchemaObservationCode(e)
			return out, e
		}
		final, finalOwner, observeErr := observeOwned(ctx, h)
		lastReceipt, lastGate, lastRelease, recordErr := established(v, o)
		if observeErr != nil || recordErr != nil || !reflect.DeepEqual(before, final) ||
			finalOwner != o || lastReceipt != receipt || lastGate != gate ||
			releaseIdentity(lastRelease) != releaseIdentity(old) || noPending(v) != nil || ctx.Err() != nil {
			out.Code = errUpgradeSchemaObservationUnknown.Error()
			return out, errUpgradeSchemaObservationUnknown
		}
		if running.PID != 0 {
			last, err := observeManagementReady(ctx, h, old, o, final.Unit)
			if err != nil || last != running {
				out.Code = errUpgradeSchemaObservationUnknown.Error()
				return out, errUpgradeSchemaObservationUnknown
			}
		}
	}
	out.Status = "preflight_passed"
	out.Code = "cold_inspection_still_required"
	return out, nil
}

var errUpgradeSchemaObservationUnknown = errors.New("upgrade_schema_observation_unknown")

func upgradeSchemaObservationCode(err error) string {
	if errors.Is(err, errNativeStateSchemaUnqualified) {
		return errNativeStateSchemaUnqualified.Error()
	}
	if errors.Is(err, errUpgradeUnresolvedJobs) {
		return errUpgradeUnresolvedJobs.Error()
	}
	return errUpgradeSchemaObservationUnknown.Error()
}

// Only executes the verified installed old binary. Its report can reject an
// unreadable schema for either artifact; it cannot authorize the candidate.
// No candidate execution, journal, stop or cold upgrade proof occurs here.
func requireUpgradeSchemaObservation(ctx context.Context, h ControllerHost, old, next Release, o Owner) error {
	if err := ctx.Err(); err != nil {
		return errors.Join(errUpgradeSchemaObservationUnknown, err)
	}
	seen, err := h.InspectAsService(ctx, old, o)
	if cancelled := ctx.Err(); cancelled != nil {
		return errors.Join(errUpgradeSchemaObservationUnknown, cancelled)
	}
	if err != nil {
		return errUpgradeSchemaObservationUnknown
	}
	mode := RestartAdmission
	if next.Manifest.Format == restartForwardManifestV2 {
		mode = forwardUpgradeAdmission
	}
	err = AdmitReleaseInspection(old, seen, mode)
	if err == nil {
		// The running release's descriptor is the only pre-stop observation.
		// Check the candidate's declared ceiling and reader set, but do not
		// treat an old observation as proof from the candidate's executable.
		// Upgrade still obtains separate, release-bound reports while stopped.
		if old.Manifest.CLIProfile == restartCLIV2 && next.Manifest.CLIProfile == restartCLIV2 {
			err = admitNativeRestartCandidateSchema(next, seen.Source.Schema)
		} else {
			err = AdmitReleaseInspection(next, seen, RestartAdmission)
		}
	}
	if errors.Is(err, errNativeStateSchemaUnqualified) || errors.Is(err, errUpgradeUnresolvedJobs) {
		return err
	}
	if err != nil {
		return errUpgradeSchemaObservationUnknown
	}
	return nil
}

func admitNativeRestartCandidateSchema(next Release, schema int) error {
	if err := validateRelease(next); err != nil {
		return err
	}
	if next.Manifest.AdapterABI != 2 || next.Manifest.CLIProfile != restartCLIV2 ||
		schema > next.Manifest.StateWriteCeiling {
		return errNativeStateSchemaUnqualified
	}
	for _, known := range next.Manifest.StateReadSchemas {
		if schema == known {
			return nil
		}
	}
	return errNativeStateSchemaUnqualified
}
