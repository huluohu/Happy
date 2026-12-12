package native

import (
	"context"
	"errors"
	"os"
	"reflect"
)

// Diagnose never opens mutation custody, takes a lock, reads product data, runs
// recovery inspection, or gathers journal/environment payloads. Even offline,
// product state is not assessed because no consistent read has been authorized.
func Diagnose(ctx context.Context, h ControllerHost) (out Outcome, err error) {
	out = outcome("diagnose", "refused", "manual_recovery_required")
	defer func() {
		if err != nil {
			out.ManagementReady = false
			out.AllowedActions = []SettlementAction{}
			if errors.Is(err, ErrOutcomeUnknown) {
				out.Status = "diagnose_unknown"
				out.Code = "outcome_unknown"
				err = uncertainOutcome(errors.New("diagnostic_observation_uncertain"))
			} else {
				err = errors.New("diagnostic_observation_refused")
			}
		}
	}()
	before, owner, e := observeOwned(ctx, h)
	if e != nil {
		return out, e
	}
	v, e := h.ReadOwned(ctx, ProductionPaths(), owner)
	if e != nil {
		return out, e
	}
	var tx Transaction
	e = readRecord(v, "transaction.json", &tx)
	if e == nil {
		out, e = Reconcile(ctx, h, tx.ID)
		out.Operation = "diagnose"
		if e == nil {
			out.Code = "not_assessed"
		}
		return out, e
	}
	if !errors.Is(e, os.ErrNotExist) {
		return out, e
	}
	var a Activation
	if e = readRecord(v, "activation.json", &a); e != nil {
		return out, e
	}
	var receipt InstallationReceipt
	if e = readRecord(v, "receipt.json", &receipt); e != nil {
		return out, e
	}
	if receipt.RetainedData {
		out, e = Reconcile(ctx, h, a.TransactionID)
		out.Operation = "diagnose"
		if e == nil {
			out.Code = "not_assessed"
		}
		return out, e
	}
	first, e := snapshotRecords(v, a.TransactionID)
	if e != nil {
		return out, e
	}
	receipt, a, release, e := established(v, owner)
	if e != nil {
		return out, e
	}
	if e = validateOwnedUnit(before.Unit); e != nil {
		return out, e
	}
	out.TransactionID = a.TransactionID
	out.BootEnabled = before.Unit.UnitFileState == "enabled"
	// A failed management sample does not establish a stopped service.
	// Keep the refusal until the observations agree on a positive result.
	stopped := validateStoppedObservation(before) == nil
	var ready ProcessTuple
	if !stopped {
		ready, e = observeManagementReady(ctx, h, release, owner, before.Unit)
		if e != nil {
			return out, e
		}
	}
	latest, e := v.VerifyRelease(receipt.Release)
	if e != nil || releaseIdentity(latest) != releaseIdentity(release) {
		return out, uncertainOutcome(errors.New("diagnostic_release_changed"))
	}
	after, e := snapshotRecords(v, a.TransactionID)
	if e != nil {
		return out, uncertainOutcome(e)
	}
	final, e := h.Observe(ctx)
	if e != nil {
		return out, uncertainOutcome(e)
	}
	if !reflect.DeepEqual(before, final) || !reflect.DeepEqual(first, after) {
		return out, uncertainOutcome(errors.New("diagnostic_observation_changed"))
	}
	if stopped {
		out.Status = "stopped_same_release"
	} else {
		confirmed, e := observeManagementReady(ctx, h, latest, owner, final.Unit)
		if e != nil || confirmed != ready {
			return out, uncertainOutcome(errors.New("diagnostic_management_identity_changed"))
		}
		out.ManagementReady = true
		out.Status = "running_management_ready"
	}
	out.Code = "not_assessed"
	return out, nil
}
