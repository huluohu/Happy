package native

import (
	"context"
	"errors"
	"io"
)

func Start(ctx context.Context, h ControllerHost, enable bool) (out Outcome, err error) {
	out = outcome("start", "refused", "")
	defer func() { markPartial(&out, &err) }()
	if h == nil {
		return out, ErrUnavailable
	}
	c, s, receipt, a, r, e := openEstablished(ctx, h)
	if e != nil {
		return out, e
	}
	defer closeOperation(c, &out, &err)
	if s.Unit.MainPID != 0 {
		if a.State != "ready" || enable && s.Unit.UnitFileState != "enabled" {
			return out, errors.New("running_start_requires_settlement_or_stop")
		}
		ready, e := observeManagementReady(ctx, h, r, receipt.Owner, s.Unit)
		if e != nil {
			return out, e
		}
		if e = confirmBootAfterReadiness(ctx, h, s, ready); e != nil {
			return out, e
		}
		out.Status = "running_management_ready"
		out.ManagementReady = true
		out.BootEnabled = s.Unit.UnitFileState == "enabled"
		return out, nil
	}
	lease, s, e := lockStopped(ctx, h, c)
	if e != nil {
		return out, e
	}
	defer func() { err = errors.Join(err, uncertainOutcome(lease.Close())) }()
	inspected, e := h.InspectAsService(ctx, r, receipt.Owner)
	if e != nil {
		return out, e
	}
	if e = AdmitReleaseInspection(r, inspected, RestartAdmission); e != nil {
		if errors.Is(e, errNativeStateSchemaUnqualified) {
			out.Code = errNativeStateSchemaUnqualified.Error()
		}
		return out, e
	}
	tx, e := newTransaction("start", receipt, s)
	if e != nil {
		return out, e
	}
	tx.DesiredRunning = true
	tx.DesiredBoot = enable || tx.DesiredBoot
	if e = recordAttempt(&tx, StartSelected, "start"); e != nil {
		return out, e
	}
	if e = writeRecord(c, "transaction.json", tx); e != nil {
		return out, e
	}
	out = transactionOutcome("start", tx)
	out.BootEnabled = s.Unit.UnitFileState == "enabled"
	if e = authorizeAndStart(ctx, h, c, &tx, receipt.InstallID, r, s.BootID, lease); e != nil {
		return out, e
	}
	return completedOutcome("start", tx, tx.DesiredBoot), nil
}
func setGate(c Custody, tx *Transaction, installID, boot, state string) error {
	a := activationFor(*tx, installID, boot, state)
	if e := writeRecord(c, "activation.json", a); e != nil {
		return e
	}
	tx.GateState = state
	return nil
}
func dispatchStartIntent(c Custody, tx *Transaction, installID, boot string, lease io.Closer) error {
	// The private bit is irreversible, including the public-gate-before-command gap.
	tx.CandidateMayHaveRun = true
	tx.Phase = "candidate_may_have_run"
	if e := writeRecord(c, "transaction.json", tx); e != nil {
		return e
	}
	if e := setGate(c, tx, installID, boot, "start-authorized"); e != nil {
		return e
	}
	tx.Phase = "start_intent"
	tx.Attempts[len(tx.Attempts)-1].ObservedOutcome = "issued-unknown"
	if e := writeRecord(c, "transaction.json", tx); e != nil {
		return e
	}
	if e := lease.Close(); e != nil {
		return uncertainOutcome(e)
	}
	return nil
}

func authorizeAndStart(ctx context.Context, h ControllerHost, c Custody, tx *Transaction, installID string, r Release, boot string, lease io.Closer) error {
	if e := dispatchStartIntent(c, tx, installID, boot, lease); e != nil {
		return e
	}
	if _, e := h.Manager(ctx, ManagerStart); e != nil {
		return e
	}
	s, e := h.Observe(ctx)
	if e != nil {
		return uncertainOutcome(e)
	}
	ready, e := observeManagementReady(ctx, h, r, tx.Owner, s.Unit)
	if e != nil {
		return cleanupFailedHealth(ctx, h, c, tx, installID, boot, e)
	}
	return completeReady(ctx, h, c, tx, installID, r, s, ready)
}
func verifyManagementReady(ctx context.Context, h ControllerHost, r Release, o Owner, u UnitSnapshot) error {
	_, err := observeManagementReady(ctx, h, r, o, u)
	return err
}

func observeManagementReady(ctx context.Context, h ControllerHost, r Release, o Owner, u UnitSnapshot) (ProcessTuple, error) {
	return observeManagementReadyWith(ctx, r, o, u, validateOwnedUnit, h.HealthAndOwnership)
}

func observeManagementReadyWith(ctx context.Context, r Release, o Owner, u UnitSnapshot, unit func(UnitSnapshot) error, healthProbe func(context.Context, Release, Owner) (ProcessHealth, error)) (ProcessTuple, error) {
	if e := unit(u); e != nil {
		return ProcessTuple{}, e
	}
	if u.MainPID == 0 || u.ActiveState != "active" || u.SubState != "running" || u.Job != "" {
		return ProcessTuple{}, errors.New("management_not_ready")
	}
	health, e := healthProbe(ctx, r, o)
	if e != nil {
		return ProcessTuple{}, e
	}
	v := ProcessTuple{PID: health.PID, StartTime: health.StartTime, ExeInode: health.ExeInode, ExeSHA256: health.ExeSHA256, UID: health.UID, GID: health.GID, ControlGroup: health.ControlGroup, DataPath: health.DataPath, NetNamespaceInode: health.NetNamespaceInode, ListenAddress: health.ListenAddress, ListenSocketInode: health.ListenSocketInode, OwnedByMainPID: health.OwnedByMainPID}
	if !health.Ready || !validTuple(v, r, o) || v != health.Before || v != health.After || v.PID != u.MainPID {
		return ProcessTuple{}, errors.New("management_identity_mismatch")
	}
	return v, nil
}

// The health probe identifies the process and listener, not the boot links.
func confirmBootAfterReadiness(ctx context.Context, h ControllerHost, before HostSnapshot, ready ProcessTuple) error {
	final, e := h.Observe(ctx)
	if e != nil {
		return uncertainOutcome(e)
	}
	if e = validateOwnedUnit(final.Unit); e != nil {
		return uncertainOutcome(e)
	}
	if final.BootID != before.BootID || final.Unit.MainPID != ready.PID ||
		final.Unit.ControlGroup != before.Unit.ControlGroup ||
		final.Unit.ActiveState != "active" || final.Unit.SubState != "running" || final.Unit.Job != "" {
		return uncertainOutcome(errors.New("management_identity_changed"))
	}
	if final.Unit.UnitFileState != before.Unit.UnitFileState {
		return uncertainOutcome(errors.New("boot_intent_changed_during_readiness"))
	}
	return nil
}

func completeReady(ctx context.Context, h ControllerHost, c Custody, tx *Transaction, installID string, r Release, s HostSnapshot, ready ProcessTuple) error {
	if !tx.CandidateMayHaveRun {
		return errors.New("private_authorization_required")
	}
	tx.Phase = "management_ready"
	if e := writeRecord(c, "transaction.json", tx); e != nil {
		return e
	}
	var a Activation
	if e := readRecord(c, "activation.json", &a); e != nil {
		return e
	}
	if a.State != "ready" || !matchingActivation(a, *tx, installID) {
		if e := setGate(c, tx, installID, s.BootID, "ready"); e != nil {
			return e
		}
	} else {
		tx.GateState = "ready"
	}
	// Re-observe instead of repeating an enable whose response was lost.
	now, e := h.Observe(ctx)
	if e != nil {
		return uncertainOutcome(e)
	}
	if e = validateOwnedUnit(now.Unit); e != nil {
		return e
	}
	if now.BootID != s.BootID || now.Unit.MainPID != ready.PID {
		return uncertainOutcome(errors.New("management_identity_changed"))
	}
	if tx.DesiredBoot && now.Unit.UnitFileState != "enabled" {
		if _, e = h.Manager(ctx, ManagerEnable); e != nil {
			return e
		}
	}
	now, e = h.Observe(ctx)
	if e != nil {
		return uncertainOutcome(e)
	}
	if (now.Unit.UnitFileState == "enabled") != tx.DesiredBoot {
		return errors.New("boot_intent_not_observed")
	}
	if e = verifySelectedUnit(c, r, tx.Owner, selectedUnitHash(*tx)); e != nil {
		return e
	}
	confirmed, e := observeManagementReady(ctx, h, r, tx.Owner, now.Unit)
	if e != nil {
		return e
	}
	// Do not certify the first observation using a different process or
	// listener. Leave the transaction unsettled; enabling may have succeeded.
	if now.BootID != s.BootID || confirmed != ready {
		return uncertainOutcome(errors.New("management_identity_changed"))
	}
	if e = confirmBootAfterReadiness(ctx, h, now, confirmed); e != nil {
		return e
	}
	status := "running_management_ready"
	if tx.Operation == "upgrade" && tx.SelectedRelease == tx.OldRelease {
		status = "aborted_before_candidate"
	}
	return finishTransaction(c, tx, status)
}

// The stop observation is separate from the failed management probe. Neither
// success nor uncertainty in this bounded cleanup authorizes old data or code.
type healthFailure struct {
	StopStatus string
	Cause      error
}

func (e *healthFailure) Error() string { return "management_readiness_failed" }
func (e *healthFailure) Unwrap() error { return e.Cause }
func cleanupFailedHealth(ctx context.Context, h ControllerHost, c Custody, tx *Transaction, installID, boot string, cause error) error {
	fail := func(status string, e error) error {
		return &healthFailure{StopStatus: status, Cause: errors.Join(cause, e)}
	}
	if e := setGate(c, tx, installID, boot, "blocked"); e != nil {
		return fail("not_attempted", e)
	}
	if _, e := h.Manager(ctx, ManagerDisable); e != nil {
		return fail("not_attempted", e)
	}
	if _, e := h.Manager(ctx, ManagerStop); e != nil {
		if errors.Is(e, ErrOutcomeUnknown) {
			return fail("unknown", e)
		}
		return fail("not_verified", e)
	}
	lease, _, e := lockStopped(ctx, h, c)
	if e != nil {
		return fail("not_verified", e)
	}
	if e = lease.Close(); e != nil {
		return fail("unknown", uncertainOutcome(e))
	}
	tx.Phase = "health_failed"
	tx.Attempts[len(tx.Attempts)-1].ObservedOutcome = "health_failed_stop_verified"
	if e = writeRecord(c, "transaction.json", tx); e != nil {
		return fail("verified_stopped", e)
	}
	return fail("verified_stopped", nil)
}
