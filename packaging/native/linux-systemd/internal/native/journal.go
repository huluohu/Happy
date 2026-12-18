package native

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"path"
)

func bundleRelease(b *VerifiedBundle) Release {
	r := manifestRelease(b.Manifest, b.ManifestSHA256, "")
	r.Directory = path.Join(ProductionPaths().Releases, r.ID+"-"+r.BinarySHA256[:16])
	return r
}
func (c *ownedCustody) VerifyRelease(w ReleaseIdentity) (Release, error) {
	if e := c.guard(); e != nil {
		return Release{}, e
	}
	return c.verifyReleaseIdentity(w)
}
func (c *ownedCustody) ReadUnit() ([]byte, error) {
	if e := c.guard(); e != nil {
		return nil, e
	}
	return readBounded(c.fs, c.paths.Unit, 64<<10)
}
func selectedUnitHash(tx Transaction) string {
	if tx.SelectedRelease == tx.NewRelease {
		return tx.NewUnitSHA256
	}
	if tx.SelectedRelease == tx.OldRelease {
		return tx.OldUnitSHA256
	}
	return ""
}
func activationFor(tx Transaction, installID, bootID, state string) Activation {
	r := tx.SelectedRelease
	return Activation{Format: "happy-activation-v1", InstallID: installID, ReleaseID: r.ID, BinarySHA256: r.BinarySHA256, HelperSHA256: r.HelperSHA256, ManifestSHA256: r.ManifestSHA256, UnitSHA256: selectedUnitHash(tx), UID: tx.Owner.UID, GID: tx.Owner.GID, TransactionID: tx.ID, BootID: bootID, State: state, CandidateMayHaveRun: tx.CandidateMayHaveRun}
}
func matchingActivation(a Activation, tx Transaction, installID string) bool {
	return a == activationFor(tx, installID, a.BootID, a.State)
}
func observeOwned(ctx context.Context, h ControllerHost) (HostSnapshot, Owner, error) {
	s, e := h.Observe(ctx)
	if e != nil {
		return s, Owner{}, e
	}
	o := Owner{Name: s.Account.Name, UID: s.Account.UID, GID: s.Account.GID}
	if e = validateAccount(o, s.Account); e != nil {
		return s, o, e
	}
	if s.OS != "linux" || !oneOf(s.Arch, "amd64", "arm64") || s.SystemdVersion < 255 || s.BootID == "" {
		return s, o, errors.New("host_scope_not_supported")
	}
	return s, o, nil
}
func established(v OwnedReader, o Owner) (InstallationReceipt, Activation, Release, error) {
	return establishedWith(v, o, verifySelectedUnit)
}
func establishedWith(v OwnedReader, o Owner, verify func(OwnedReader, Release, Owner, string) error) (InstallationReceipt, Activation, Release, error) {
	var r InstallationReceipt
	var a Activation
	var tx Transaction
	var release Release
	if e := readRecord(v, "receipt.json", &r); e != nil {
		return r, a, release, e
	}
	if r.Owner != o || r.RetainedData {
		return r, a, release, errors.New("receipt_owner_mismatch")
	}
	if e := readRecord(v, "activation.json", &a); e != nil {
		return r, a, release, e
	}
	if e := readRecord(v, path.Join("transactions", a.TransactionID+".json"), &tx); e != nil {
		return r, a, release, e
	}
	if e := validateEstablishedActivation(r, a, tx); e != nil {
		return r, a, release, e
	}
	release, e := v.VerifyRelease(r.Release)
	if e != nil {
		return r, a, release, e
	}
	if e = verify(v, release, o, r.UnitSHA256); e != nil {
		return r, a, release, e
	}
	return r, a, release, nil
}
func verifySelectedUnit(v OwnedReader, r Release, o Owner, hash string) error {
	want, e := RenderUnit(r, o)
	if e != nil || digest(want) != hash {
		return errors.New("selected_unit_mismatch")
	}
	raw, e := v.ReadUnit()
	if e != nil {
		return e
	}
	if digest(raw) != hash {
		return errors.New("selected_unit_mismatch")
	}
	return nil
}
func openEstablished(ctx context.Context, h ControllerHost) (Custody, HostSnapshot, InstallationReceipt, Activation, Release, error) {
	return openEstablishedWith(ctx, h, validateOwnedUnit, verifySelectedUnit)
}
func openEstablishedWith(ctx context.Context, h ControllerHost, validUnit func(UnitSnapshot) error, verify func(OwnedReader, Release, Owner, string) error) (Custody, HostSnapshot, InstallationReceipt, Activation, Release, error) {
	var receipt InstallationReceipt
	var a Activation
	var r Release
	s, o, e := observeOwned(ctx, h)
	if e != nil {
		return nil, s, receipt, a, r, e
	}
	if e = validUnit(s.Unit); e != nil {
		return nil, s, receipt, a, r, e
	}
	c, e := h.OpenOwned(ctx, ProductionPaths(), o, ExistingInstall)
	if e != nil {
		return nil, s, receipt, a, r, e
	}
	fail := func(e error) (Custody, HostSnapshot, InstallationReceipt, Activation, Release, error) {
		return nil, s, receipt, a, r, errors.Join(e, uncertainOutcome(c.Close()))
	}
	if e = noPending(c); e != nil {
		return fail(e)
	}
	s, o2, e := observeOwned(ctx, h)
	if e != nil {
		return fail(e)
	}
	if o2 != o {
		return fail(errors.New("owner_changed"))
	}
	if e = validUnit(s.Unit); e != nil {
		return fail(e)
	}
	receipt, a, r, e = establishedWith(c, o, verify)
	if e != nil {
		return fail(e)
	}
	if s.Arch != r.Manifest.Arch {
		return fail(errors.New("host_arch_mismatch"))
	}
	if s.Unit.UnitFileState == "enabled" && a.State != "ready" {
		return fail(errors.New("boot_intent_not_established"))
	}
	return c, s, receipt, a, r, nil
}
func newTransaction(operation string, r InstallationReceipt, s HostSnapshot) (Transaction, error) {
	id, e := randomID()
	if e != nil {
		return Transaction{}, e
	}
	return Transaction{Format: "happy-transaction-v1", ID: id, Operation: operation, Phase: "validated", OldRelease: r.Release, NewRelease: r.Release, OldUnitSHA256: r.UnitSHA256, NewUnitSHA256: r.UnitSHA256, Owner: r.Owner, DesiredRunning: s.Unit.MainPID != 0, DesiredBoot: s.Unit.UnitFileState == "enabled", SelectedRelease: r.Release, GateState: "blocked", Attempts: []Attempt{}}, nil
}
func recordAttempt(tx *Transaction, a SettlementAction, intent string) error {
	if len(tx.Attempts) >= 16 {
		return errors.New("settlement_attempt_limit")
	}
	id, e := randomID()
	if e != nil {
		return e
	}
	tx.Attempts = append(tx.Attempts, Attempt{ID: id, Action: a, Intent: intent, ObservedOutcome: "not-observed"})
	return nil
}
func finishTransaction(c Custody, tx *Transaction, status string) error {
	tx.Phase = "completed"
	tx.TerminalStatus = status
	if len(tx.Attempts) > 0 {
		tx.Attempts[len(tx.Attempts)-1].ObservedOutcome = status
	}
	if e := writeRecord(c, "transaction.json", tx); e != nil {
		return e
	}
	return c.ArchiveTerminal(*tx)
}
func transactionOutcome(operation string, tx Transaction) Outcome {
	out := outcome(operation, operation+"_partial", "transaction_pending")
	out.TransactionID = tx.ID
	return out
}
func completedOutcome(operation string, tx Transaction, boot bool) Outcome {
	out := outcome(operation, tx.TerminalStatus, "")
	out.TransactionID = tx.ID
	out.BootEnabled = boot
	out.ManagementReady = tx.GateState == "ready" && !(tx.Operation == "stop" && len(tx.Attempts) == 0)
	out.RequiresInitialization = tx.TerminalStatus == "installed_initialization_required"
	out.RetainedData = tx.TerminalStatus == "removed_data_retained"
	return out
}
func closeOperation(c Custody, out *Outcome, err *error) {
	if e := c.Close(); e != nil {
		*err = errors.Join(*err, uncertainOutcome(e))
		out.Code = "custody_close_failed"
	}
}
func markPartial(out *Outcome, err *error) {
	var health *healthFailure
	if errors.As(*err, &health) {
		out.StopStatus = health.StopStatus
	}
	if *err != nil && out.TransactionID != "" {
		*err = changesApplied(*err)
	}
	classifyUnknownOutcome(out, *err)
}
func lockStopped(ctx context.Context, h ControllerHost, c Custody) (io.Closer, HostSnapshot, error) {
	s, e := h.Observe(ctx)
	if e != nil {
		return nil, s, e
	}
	if e = validateStoppedObservation(s); e != nil {
		return nil, s, e
	}
	l, e := c.LockExistingState()
	if e != nil {
		return nil, s, e
	}
	s, e = h.Observe(ctx)
	if e == nil {
		e = validateStoppedObservation(s)
	}
	if e != nil {
		return nil, s, errors.Join(e, l.Close())
	}
	return l, s, nil
}
func validateTransaction(tx Transaction, o Owner) error {
	raw, e := json.Marshal(tx)
	if e != nil {
		return e
	}
	if e = validateRecord("transaction.json", raw); e != nil {
		return e
	}
	if tx.Owner != o || !oneOf(tx.Operation, "install", "start", "upgrade", "stop", "uninstall") || selectedUnitHash(tx) == "" {
		return errors.New("transaction_binding_invalid")
	}
	return nil
}
