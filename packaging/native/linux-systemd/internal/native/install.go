package native

import (
	"context"
	"encoding/json"
	"errors"
	"os"
)

func writeRecord(c Custody, name string, v any) error {
	raw, e := json.Marshal(v)
	if e != nil {
		return e
	}
	return c.WriteRecord(name, raw)
}
func readRecord(c interface{ ReadRecord(string) ([]byte, error) }, name string, v any) error {
	raw, e := c.ReadRecord(name)
	if e != nil {
		return e
	}
	limit, _, e := recordSpec(name)
	if e != nil {
		return e
	}
	return decodeClosed(raw, limit, v)
}
func noPending(c interface{ ReadRecord(string) ([]byte, error) }) error {
	_, e := c.ReadRecord("transaction.json")
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	return errors.New("pending_transaction_requires_settlement")
}
func outcome(operation, status, code string) Outcome {
	return Outcome{Operation: operation, Status: status, Code: code, AllowedActions: []SettlementAction{}}
}

func preflightSnapshot(ctx context.Context, h ControllerHost, req InstallRequest) (HostSnapshot, error) {
	if req.Bundle == nil {
		return HostSnapshot{}, errors.New("verified_bundle_required")
	}
	if e := req.Bundle.ValidateIdentity(); e != nil {
		return HostSnapshot{}, e
	}
	if !accountName.MatchString(req.ServiceUser) {
		return HostSnapshot{}, errors.New("service_user_required")
	}
	// This is a private production-host preparation method, not a runtime fake
	// transport or a change to the frozen ControllerHost interface.
	if p, ok := h.(interface {
		selectServiceUser(context.Context, string) error
	}); ok {
		if e := p.selectServiceUser(ctx, req.ServiceUser); e != nil {
			return HostSnapshot{}, e
		}
	}
	s, e := h.Observe(ctx)
	if e != nil {
		return s, e
	}
	if s.OS != "linux" || !oneOf(s.Arch, "amd64", "arm64") || s.Arch != req.Bundle.Manifest.Arch || s.SystemdVersion < 255 || s.BootID == "" {
		return s, errors.New("host_scope_not_supported")
	}
	o := Owner{Name: req.ServiceUser, UID: s.Account.UID, GID: s.Account.GID}
	if e = validateAccount(o, s.Account); e != nil {
		return s, e
	}
	if e = validateStoppedObservation(s); e != nil {
		return s, e
	}
	if s.Unit.LoadState != "not-found" || s.Unit.FragmentPath != "" || len(s.Unit.DropInPaths) > 0 || len(s.Unit.Triggers) > 0 || len(s.Unit.TriggeredBy) > 0 || s.Unit.UnitFileState != "" {
		return s, errors.New("preexisting_unit_refused")
	}
	if h, ok := h.(interface{ installationPortAvailable(context.Context) error }); ok {
		if e = h.installationPortAvailable(ctx); e != nil {
			return s, e
		}
	}
	for _, p := range s.Paths {
		if p.Exists {
			return s, errors.New("preexisting_path_unowned")
		}
	}
	return s, nil
}

// Only the audited, fixed policy refusal is part of the CLI contract. Never
// expose raw NSS directives, account values or filesystem observation details.
func installPreflightCode(err error, fallback string) string {
	if errors.Is(err, errAccountSourceNotExclusivelyLocal) {
		return errAccountSourceNotExclusivelyLocal.Error()
	}
	return fallback
}

func Preflight(ctx context.Context, h ControllerHost, operation string, req InstallRequest) (Outcome, error) {
	o := outcome("preflight", "refused", "")
	if operation == "upgrade" {
		return preflightUpgrade(ctx, h, req)
	}
	if operation != "install" {
		return o, errors.New("invalid_preflight_operation")
	}
	if req.Bundle != nil {
		if req.Bundle.Manifest.Format == restartForwardManifestV2 {
			o.Code = "native_forward_requires_upgrade"
			return o, errors.New(o.Code)
		}
		if e := req.Bundle.validateLifecycleIdentity(); errors.Is(e, errNativeMCPOffContentOnlyCandidate) {
			o.Code = errNativeMCPOffContentOnlyCandidate.Error()
			return o, e
		}
	}
	if req.ReuseRetainedID != "" {
		return preflightRetained(ctx, h, req)
	}
	if _, e := preflightSnapshot(ctx, h, req); e != nil {
		o.Code = installPreflightCode(e, "preflight_refused")
		return o, e
	}
	o.Status = "preflight_passed"
	return o, nil
}
func Install(ctx context.Context, h ControllerHost, req InstallRequest) (out Outcome, err error) {
	out = outcome("install", "refused", "")
	defer func() { markPartial(&out, &err) }()
	if req.Bundle == nil {
		if req.ReuseRetainedID != "" {
			return installRetained(ctx, h, req)
		}
		return out, errors.New("verified_bundle_required")
	}
	if req.Bundle.Manifest.Format == restartForwardManifestV2 {
		out.Code = "native_forward_requires_upgrade"
		return out, errors.New(out.Code)
	}
	if e := req.Bundle.validateLifecycleIdentity(); e != nil {
		if errors.Is(e, errNativeMCPOffContentOnlyCandidate) {
			out.Code = errNativeMCPOffContentOnlyCandidate.Error()
		}
		return out, e
	}
	if req.ReuseRetainedID != "" {
		return installRetained(ctx, h, req)
	}
	if p, ok := h.(interface {
		selectServiceUser(context.Context, string) error
	}); ok {
		if e := p.selectServiceUser(ctx, req.ServiceUser); e != nil {
			out.Code = installPreflightCode(e, "")
			return out, e
		}
	}
	observed, e := h.Observe(ctx)
	if e != nil {
		out.Code = installPreflightCode(e, "")
		return out, e
	}
	if observed.Unit.LoadState == "loaded" && observed.Unit.FragmentPath == ProductionPaths().Unit {
		c, _, receipt, _, r, e := openEstablished(ctx, h)
		if e != nil {
			return out, e
		}
		defer func() { err = errors.Join(err, uncertainOutcome(c.Close())) }()
		if receipt.Owner.Name != req.ServiceUser || releaseIdentity(bundleRelease(req.Bundle)) != releaseIdentity(r) {
			return out, errors.New("different_installed_artifact")
		}
		if e = CheckUpgradeRelation(r.Manifest, req.Bundle); e != nil {
			return out, e
		}
		out.Status = "already_installed"
		out.BootEnabled = observed.Unit.UnitFileState == "enabled"
		return out, nil
	}
	s, e := preflightSnapshot(ctx, h, req)
	if e != nil {
		out.Code = installPreflightCode(e, "preflight_refused")
		return out, e
	}
	owner := Owner{Name: req.ServiceUser, UID: s.Account.UID, GID: s.Account.GID}
	r := bundleRelease(req.Bundle)
	unit, e := RenderUnit(r, owner)
	if e != nil {
		return out, e
	}
	id, e := randomID()
	if e != nil {
		return out, e
	}
	tx := Transaction{Format: "happy-transaction-v1", ID: id, Operation: "install", Phase: "stage_intent", NewRelease: releaseIdentity(r), NewUnitSHA256: digest(unit), Owner: owner, SelectedRelease: releaseIdentity(r), GateState: "blocked", Attempts: []Attempt{}}
	c, e := h.BeginInstall(ctx, ProductionPaths(), owner, tx)
	if e != nil {
		if errors.Is(e, ErrChangesApplied) {
			out.Status = "install_partial"
		}
		var pending *durableInstallError
		if errors.As(e, &pending) {
			out.TransactionID = pending.ID
			out.AllowedActions = []SettlementAction{FinishInstall}
			out.Code = "initial_ownership_incomplete"
		}
		return out, e
	}
	defer closeOperation(c, &out, &err)
	out = transactionOutcome("install", tx)
	var ownership OwnershipRecord
	if e = readRecord(c, "ownership.json", &ownership); e != nil {
		return out, e
	}
	if e = finishInitialInstall(ctx, h, c, &tx, ownership.InstallID, s.BootID, req.Bundle); e != nil {
		return out, e
	}
	return completedOutcome("install", tx, false), nil
}
func finishInitialInstall(ctx context.Context, h ControllerHost, c Custody, transaction *Transaction, installID, bootID string, bundle *VerifiedBundle) error {
	tx := *transaction
	var r Release
	var e error
	if bundle != nil {
		r = bundleRelease(bundle)
	} else {
		r, e = c.VerifyRelease(tx.NewRelease)
		if e != nil {
			return e
		}
	}
	owner := tx.Owner
	if releaseIdentity(r) != tx.NewRelease || tx.Operation != "install" || tx.CandidateMayHaveRun {
		return errors.New("initial_transaction_mismatch")
	}
	unit, e := RenderUnit(r, owner)
	if e != nil || digest(unit) != tx.NewUnitSHA256 {
		return errors.New("initial_unit_mismatch")
	}
	ownership := OwnershipRecord{InstallID: installID}
	s := HostSnapshot{BootID: bootID}
	id := tx.ID
	a := Activation{Format: "happy-activation-v1", InstallID: ownership.InstallID, ReleaseID: r.ID, BinarySHA256: r.BinarySHA256, HelperSHA256: r.HelperSHA256, ManifestSHA256: r.ManifestSHA256, UnitSHA256: digest(unit), UID: owner.UID, GID: owner.GID, TransactionID: id, BootID: s.BootID, State: "blocked"}
	if e = writeRecord(c, "activation.json", a); e != nil {
		return e
	}
	staged, e := c.VerifyRelease(tx.NewRelease)
	if errors.Is(e, os.ErrNotExist) && bundle != nil {
		staged, e = c.Stage(bundle)
	}
	if e != nil {
		return e
	}
	if releaseIdentity(staged) != releaseIdentity(r) {
		return errors.New("staged_release_mismatch")
	}
	tx.Phase = "unit_intent"
	if e = writeRecord(c, "transaction.json", tx); e != nil {
		return e
	}
	existing, ue := c.ReadUnit()
	if ue != nil && !errors.Is(ue, os.ErrNotExist) {
		return ue
	}
	if ue == nil && digest(existing) != tx.NewUnitSHA256 {
		return errors.New("initial_unit_changed")
	}
	if ue != nil {
		if e = c.InstallUnit(unit); e != nil {
			return e
		}
	}
	if e = c.EstablishInstallDurability(staged, tx.NewUnitSHA256); e != nil {
		return e
	}
	tx.Phase = "reload_intent"
	if e = writeRecord(c, "transaction.json", tx); e != nil {
		return e
	}
	loaded, e := h.Manager(ctx, ManagerReload)
	if e != nil {
		return e
	}
	if e = validateOwnedUnit(loaded); e != nil {
		return e
	}
	if loaded.UnitFileState != "disabled" || loaded.MainPID != 0 || loaded.ActiveState != "inactive" || loaded.SubState != "dead" || loaded.Job != "" {
		return errors.New("installed_unit_not_stopped_disabled")
	}
	observed, e := h.Observe(ctx)
	if e != nil {
		return uncertainOutcome(e)
	}
	if e = validateStoppedObservation(observed); e != nil {
		return e
	}
	if e = validateOwnedUnit(observed.Unit); e != nil {
		return e
	}
	if observed.Unit.UnitFileState != "disabled" {
		return errors.New("installed_unit_boot_enabled")
	}
	receipt := InstallationReceipt{Format: "happy-installation-v1", InstallID: ownership.InstallID, Owner: owner, Release: releaseIdentity(r), UnitSHA256: digest(unit)}
	if e = writeRecord(c, "receipt.json", receipt); e != nil {
		return e
	}
	a.State = "selected"
	if e = writeRecord(c, "activation.json", a); e != nil {
		return e
	}
	tx.Phase = "completed"
	tx.GateState = "selected"
	tx.TerminalStatus = "installed_initialization_required"
	if e = writeRecord(c, "transaction.json", tx); e != nil {
		return e
	}
	if e = c.ArchiveTerminal(tx); e != nil {
		return e
	}
	*transaction = tx
	return nil
}
