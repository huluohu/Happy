package native

import (
	"context"
	"errors"
	"os"
	"path"
	"strings"
)

const reuseIntentPrefix = "reuse-retained:"

func reuseInstall(tx Transaction) bool {
	return tx.Operation == "install" && tx.OldRelease != (ReleaseIdentity{})
}
func reuseRemovalID(tx Transaction) (string, error) {
	if !reuseInstall(tx) || tx.OldUnitSHA256 == "" || len(tx.Attempts) < 2 || tx.CandidateMayHaveRun || tx.SelectedRelease != tx.NewRelease || tx.DesiredBoot || tx.DesiredRunning {
		return "", errors.New("reuse_transaction_shape")
	}
	a := tx.Attempts[0]
	id := strings.TrimPrefix(a.Intent, reuseIntentPrefix)
	if a.Action != FinishInstall || a.ObservedOutcome != "not-observed" || !strings.HasPrefix(a.Intent, reuseIntentPrefix) || !validID(id) {
		return "", errors.New("reuse_origin_required")
	}
	for _, a := range tx.Attempts[1:] {
		if strings.HasPrefix(a.Intent, reuseIntentPrefix) || a.Action != FinishInstall || a.Intent != "finish-install" {
			return "", errors.New("reuse_origin_position")
		}
	}
	return id, nil
}
func validateReuseShape(tx Transaction) error {
	if reuseInstall(tx) {
		_, e := reuseRemovalID(tx)
		return e
	}
	for _, a := range tx.Attempts {
		if strings.HasPrefix(a.Intent, reuseIntentPrefix) {
			return errors.New("unexpected_reuse_origin")
		}
	}
	return nil
}
func reuseSource(v OwnedReader, tx Transaction) (RetainedRecord, Release, error) {
	id, e := reuseRemovalID(tx)
	if e != nil {
		return RetainedRecord{}, Release{}, e
	}
	var own OwnershipRecord
	if e = readRecord(v, "ownership.json", &own); e != nil {
		return RetainedRecord{}, Release{}, e
	}
	r, release, e := retainedProvenance(v, id, own)
	if e != nil {
		return r, release, e
	}
	if r.Owner != tx.Owner || r.Release != tx.OldRelease || r.UnitSHA256 != tx.OldUnitSHA256 {
		return r, release, errors.New("reuse_source_mismatch")
	}
	return r, release, nil
}
func verifyReuseProgress(v OwnedReader, tx Transaction) error {
	source, _, e := reuseSource(v, tx)
	if e != nil {
		return e
	}
	var receipt InstallationReceipt
	if e = readRecord(v, "receipt.json", &receipt); e != nil {
		return e
	}
	if receipt.InstallID != source.InstallID || receipt.Owner != source.Owner {
		return errors.New("reuse_receipt_owner")
	}
	old := receipt.RetainedData && receipt.Release == tx.OldRelease && receipt.UnitSHA256 == tx.OldUnitSHA256
	next := !receipt.RetainedData && receipt.Release == tx.NewRelease && receipt.UnitSHA256 == tx.NewUnitSHA256
	if !old && !next {
		return errors.New("reuse_receipt_mismatch")
	}
	var a Activation
	if e = readRecord(v, "activation.json", &a); e != nil {
		return e
	}
	if a.TransactionID == tx.ID {
		if !matchingActivation(a, tx, source.InstallID) || !oneOf(a.State, "blocked", "selected") {
			return errors.New("reuse_gate_mismatch")
		}
	} else {
		var removal Transaction
		if e = readRecord(v, path.Join("transactions", source.RemovalTransactionID+".json"), &removal); e != nil {
			return e
		}
		if !old || a.State != "blocked" || !matchingActivation(a, removal, source.InstallID) {
			return errors.New("reuse_prior_gate_mismatch")
		}
	}
	return nil
}
func retainedAdmission(ctx context.Context, h ControllerHost, v OwnedReader, s HostSnapshot, req InstallRequest) (RetainedRecord, Release, error) {
	var zero RetainedRecord
	if req.Bundle == nil || !validID(req.ReuseRetainedID) {
		return zero, Release{}, errors.New("retained_request_invalid")
	}
	if e := req.Bundle.ValidateIdentity(); e != nil {
		return zero, Release{}, e
	}
	if req.ServiceUser != s.Account.Name || req.Bundle.Manifest.Arch != s.Arch {
		return zero, Release{}, errors.New("retained_owner_arch_mismatch")
	}
	if e := validateRemovedSnapshot(s); e != nil {
		return zero, Release{}, e
	}
	if e := noPending(v); e != nil {
		return zero, Release{}, e
	}
	var own OwnershipRecord
	if e := readRecord(v, "ownership.json", &own); e != nil {
		return zero, Release{}, e
	}
	if own.InstallID != req.ReuseRetainedID || own.Owner != (Owner{Name: s.Account.Name, UID: s.Account.UID, GID: s.Account.GID}) {
		return zero, Release{}, errors.New("retained_owner_mismatch")
	}
	var a Activation
	if e := readRecord(v, "activation.json", &a); e != nil {
		return zero, Release{}, e
	}
	record, old, e := retainedProvenance(v, a.TransactionID, own)
	if e != nil {
		return zero, old, e
	}
	ob, e := observeTransaction(ctx, h, v, a.TransactionID)
	if e != nil {
		return zero, old, e
	}
	if e = verifyRemovalTerminal(ctx, h, v, ob); e != nil {
		return zero, old, e
	}
	if e = CheckUpgradeRelation(old.Manifest, req.Bundle); e != nil {
		return zero, old, e
	}
	return record, old, nil
}
func preflightRetained(ctx context.Context, h ControllerHost, req InstallRequest) (Outcome, error) {
	out := outcome("preflight", "refused", "retained_reuse_refused")
	if selectHost, ok := h.(interface {
		selectServiceUser(context.Context, string) error
	}); ok {
		if e := selectHost.selectServiceUser(ctx, req.ServiceUser); e != nil {
			return out, e
		}
	}
	s, o, e := observeOwned(ctx, h)
	if e != nil {
		return out, e
	}
	v, e := h.ReadOwned(ctx, ProductionPaths(), o)
	if e != nil {
		return out, e
	}
	if _, _, e = retainedAdmission(ctx, h, v, s, req); e != nil {
		return out, e
	}
	out.Status = "preflight_passed"
	out.Code = ""
	out.RetainedData = true
	return out, nil
}
func installRetained(ctx context.Context, h ControllerHost, req InstallRequest) (out Outcome, err error) {
	out = outcome("install", "refused", "retained_reuse_refused")
	defer func() { markPartial(&out, &err) }()
	if _, e := preflightRetained(ctx, h, req); e != nil {
		return out, e
	}
	s, o, e := observeOwned(ctx, h)
	if e != nil {
		return out, e
	}
	c, e := h.OpenOwned(ctx, ProductionPaths(), o, RetainedReuse)
	if e != nil {
		return out, e
	}
	defer closeOperation(c, &out, &err)
	s, _, e = observeOwned(ctx, h)
	if e != nil {
		return out, e
	}
	source, _, e := retainedAdmission(ctx, h, c, s, req)
	if e != nil {
		return out, e
	}
	lease, s, e := lockStopped(ctx, h, c)
	if e != nil {
		return out, e
	}
	defer func() { err = errors.Join(err, uncertainOutcome(lease.Close())) }()
	candidate := bundleRelease(req.Bundle)
	unit, e := RenderUnit(candidate, o)
	if e != nil {
		return out, e
	}
	id, e := randomID()
	if e != nil {
		return out, e
	}
	origin, e := randomID()
	if e != nil {
		return out, e
	}
	tx := Transaction{Format: "happy-transaction-v1", ID: id, Operation: "install", Phase: "stage_intent", OldRelease: source.Release, OldUnitSHA256: source.UnitSHA256, NewRelease: releaseIdentity(candidate), NewUnitSHA256: digest(unit), Owner: o, SelectedRelease: releaseIdentity(candidate), GateState: "blocked", Attempts: []Attempt{{ID: origin, Action: FinishInstall, Intent: reuseIntentPrefix + source.RemovalTransactionID, ObservedOutcome: "not-observed"}}}
	if e = recordAttempt(&tx, FinishInstall, "finish-install"); e != nil {
		return out, e
	}
	if e = writeRecord(c, "transaction.json", tx); e != nil {
		return out, e
	}
	out = transactionOutcome("install", tx)
	if e = finishRetainedInstall(ctx, h, c, &tx, source.InstallID, s.BootID, req.Bundle, true); e != nil {
		return out, e
	}
	return completedOutcome("install", tx, false), nil
}
func finishRetainedInstall(ctx context.Context, h ControllerHost, c Custody, tx *Transaction, installID, bootID string, bundle *VerifiedBundle, locked bool) (err error) {
	if e := verifyReuseProgress(c, *tx); e != nil {
		return e
	}
	_, old, e := reuseSource(c, *tx)
	if e != nil {
		return e
	}
	if bundle != nil {
		if e = bundle.ValidateIdentity(); e != nil {
			return e
		}
		if releaseIdentity(bundleRelease(bundle)) != tx.NewRelease {
			return errors.New("reuse_candidate_mismatch")
		}
		if e = CheckUpgradeRelation(old.Manifest, bundle); e != nil {
			return e
		}
	}
	if !locked {
		lease, _, e := lockStopped(ctx, h, c)
		if e != nil {
			return e
		}
		defer func() { err = errors.Join(err, uncertainOutcome(lease.Close())) }()
	}
	if e = setGate(c, tx, installID, bootID, "blocked"); e != nil {
		return e
	}
	r, e := c.VerifyRelease(tx.NewRelease)
	if errors.Is(e, os.ErrNotExist) && bundle != nil {
		r, e = c.Stage(bundle)
	}
	if e != nil {
		return e
	}
	unit, e := RenderUnit(r, tx.Owner)
	if e != nil || digest(unit) != tx.NewUnitSHA256 {
		return errors.New("reuse_candidate_unit")
	}
	tx.Phase = "unit_intent"
	if e = writeRecord(c, "transaction.json", tx); e != nil {
		return e
	}
	raw, ue := c.ReadUnit()
	if ue == nil && digest(raw) != tx.NewUnitSHA256 {
		return errors.New("reuse_unit_changed")
	}
	if ue != nil && !errors.Is(ue, os.ErrNotExist) {
		return ue
	}
	if ue != nil {
		if e = c.InstallUnit(unit); e != nil {
			return e
		}
	}
	if e = c.EstablishInstallDurability(r, tx.NewUnitSHA256); e != nil {
		return e
	}
	tx.Phase = "reload_intent"
	if e = writeRecord(c, "transaction.json", tx); e != nil {
		return e
	}
	if _, e = h.Manager(ctx, ManagerReload); e != nil {
		return e
	}
	s, e := h.Observe(ctx)
	if e != nil {
		return uncertainOutcome(e)
	}
	if e = validateStoppedObservation(s); e != nil {
		return e
	}
	if e = validateOwnedUnit(s.Unit); e != nil {
		return e
	}
	if s.Unit.UnitFileState != "disabled" {
		return errors.New("reuse_boot_enabled")
	}
	receipt := InstallationReceipt{Format: "happy-installation-v1", InstallID: installID, Owner: tx.Owner, Release: tx.NewRelease, UnitSHA256: tx.NewUnitSHA256}
	if e = writeRecord(c, "receipt.json", receipt); e != nil {
		return e
	}
	if e = setGate(c, tx, installID, bootID, "selected"); e != nil {
		return e
	}
	return finishTransaction(c, tx, "installed_stopped")
}
