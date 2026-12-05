package native

import (
	"context"
	"errors"
	"path"
)

func Stop(ctx context.Context, h ControllerHost) (out Outcome, err error) {
	out = outcome("stop", "refused", "")
	defer func() { classifyUnknownOutcome(&out, err) }()
	s, e := h.Observe(ctx)
	if e != nil {
		return out, e
	}
	if e = validateOwnedUnit(s.Unit); e != nil {
		return out, e
	}
	owner := Owner{Name: s.Account.Name, UID: s.Account.UID, GID: s.Account.GID}
	if e = validateAccount(owner, s.Account); e != nil {
		return out, e
	}
	c, e := h.OpenOwned(ctx, ProductionPaths(), owner, ExistingInstall)
	if e != nil {
		return out, e
	}
	defer func() {
		if e := c.Close(); e != nil {
			err = errors.Join(err, uncertainOutcome(e))
			out.Status = "stop_partial"
			out.Code = "custody_close_failed"
		}
	}()
	if e = noPending(c); e != nil {
		return out, e
	}
	s, e = h.Observe(ctx)
	if e != nil {
		return out, e
	}
	if e = validateOwnedUnit(s.Unit); e != nil {
		return out, e
	}
	if e = validateAccount(owner, s.Account); e != nil {
		return out, e
	}
	var receipt InstallationReceipt
	var a Activation
	if e = readRecord(c, "receipt.json", &receipt); e != nil {
		return out, e
	}
	if e = readRecord(c, "activation.json", &a); e != nil {
		return out, e
	}
	if receipt.Owner != owner || receipt.RetainedData || receipt.InstallID != a.InstallID || receipt.UnitSHA256 != a.UnitSHA256 || receipt.Release.ID != a.ReleaseID || receipt.Release.BinarySHA256 != a.BinarySHA256 || receipt.Release.HelperSHA256 != a.HelperSHA256 || receipt.Release.ManifestSHA256 != a.ManifestSHA256 || a.UID != owner.UID || a.GID != owner.GID {
		return out, errors.New("selected_receipt_mismatch")
	}
	var prior Transaction
	if e = readRecord(c, path.Join("transactions", a.TransactionID+".json"), &prior); e != nil {
		return out, e
	}
	if e = validateEstablishedActivation(receipt, a, prior); e != nil {
		return out, e
	}
	if s.Unit.UnitFileState == "enabled" && (a.State != "ready" || !prior.DesiredBoot) {
		return out, errors.New("boot_intent_not_established")
	}
	verifier, ok := c.(interface {
		verifyReleaseIdentity(ReleaseIdentity) (Release, error)
	})
	if !ok {
		return out, errors.New("release_verification_unavailable")
	}
	r, e := verifier.verifyReleaseIdentity(receipt.Release)
	if e != nil {
		return out, e
	}
	raw, e := RenderUnit(r, owner)
	if e != nil || digest(raw) != a.UnitSHA256 {
		return out, errors.New("selected_unit_mismatch")
	}
	id, e := randomID()
	if e != nil {
		return out, e
	}
	tx := Transaction{Format: "happy-transaction-v1", ID: id, Operation: "stop", Phase: "stop_intent", OldRelease: receipt.Release, NewRelease: receipt.Release, OldUnitSHA256: receipt.UnitSHA256, NewUnitSHA256: receipt.UnitSHA256, Owner: owner, DesiredRunning: s.Unit.MainPID != 0, DesiredBoot: s.Unit.UnitFileState == "enabled", SelectedRelease: receipt.Release, CandidateMayHaveRun: a.CandidateMayHaveRun, GateState: a.State, Attempts: []Attempt{}}
	out.BootEnabled = tx.DesiredBoot
	if e = writeRecord(c, "transaction.json", tx); e != nil {
		out.Code = "stop_intent_not_written"
		if errors.Is(e, ErrChangesApplied) {
			out.Status = "stop_partial"
			out.Code = "stop_intent_incomplete"
		}
		// Failed publication, including uncertain directory sync, does not establish
		// a durable transaction or authorize settlement of a stray pending file.
		return out, e
	}
	out.TransactionID = id
	out.Status = "stop_partial"
	out.Code = "stop_not_verified"
	out.AllowedActions = []SettlementAction{StopSelected, LeaveStopped}
	// Ordinary stop does not change boot links or the existing activation bytes.
	// The previous terminal transaction remains the ready/selected provenance.
	if e = validateOrdinaryStopIntent(tx, a, receipt, prior, s.Unit); e != nil {
		return out, e
	}
	// Never replay an unknown stop and never escalate to SIGKILL.
	if _, e = h.Manager(ctx, ManagerStop); e != nil {
		return out, e
	}
	stopped, e := h.Observe(ctx)
	if e != nil {
		return out, uncertainOutcome(e)
	}
	if e = validateStoppedObservation(stopped); e != nil {
		return out, e
	}
	if e = validateOwnedUnit(stopped.Unit); e != nil {
		return out, e
	}
	if (stopped.Unit.UnitFileState == "enabled") != tx.DesiredBoot {
		return out, errors.New("boot_intent_changed_during_stop")
	}
	lease, e := c.LockExistingState()
	if e != nil {
		return out, e
	}
	defer func() {
		if e := lease.Close(); e != nil {
			err = errors.Join(err, uncertainOutcome(e))
			out.Status = "stop_partial"
			out.Code = "state_lock_close_failed"
		}
	}()
	stopped, e = h.Observe(ctx)
	if e != nil {
		return out, uncertainOutcome(e)
	}
	if e = validateStoppedObservation(stopped); e != nil {
		return out, e
	}
	if e = validateOwnedUnit(stopped.Unit); e != nil {
		return out, e
	}
	if (stopped.Unit.UnitFileState == "enabled") != tx.DesiredBoot {
		return out, errors.New("boot_intent_changed_during_stop")
	}
	var unchanged Activation
	if e = readRecord(c, "activation.json", &unchanged); e != nil {
		return out, e
	}
	if unchanged != a {
		return out, errors.New("activation_changed_during_stop")
	}
	tx.Phase = "completed"
	tx.TerminalStatus = "stopped_same_release"
	if e = writeRecord(c, "transaction.json", tx); e != nil {
		return out, e
	}
	if e = c.ArchiveTerminal(tx); e != nil {
		return out, e
	}
	out.Status = "stopped_same_release"
	out.Code = ""
	out.AllowedActions = []SettlementAction{}
	return out, nil
}

// Ordinary stop preserves an already established selected/ready authorization;
// it cannot create a ready gate or repurpose a pending startup transaction.
func validateEstablishedActivation(r InstallationReceipt, a Activation, prior Transaction) error {
	if r.RetainedData || r.InstallID != a.InstallID || r.Owner.UID != a.UID || r.Owner.GID != a.GID || r.Release.ID != a.ReleaseID || r.Release.BinarySHA256 != a.BinarySHA256 || r.Release.HelperSHA256 != a.HelperSHA256 || r.Release.ManifestSHA256 != a.ManifestSHA256 || r.UnitSHA256 != a.UnitSHA256 || prior.ID != a.TransactionID || prior.Owner != r.Owner || prior.SelectedRelease != r.Release || prior.GateState != a.State || prior.CandidateMayHaveRun != a.CandidateMayHaveRun || prior.Phase != "completed" {
		return errors.New("activation_provenance_mismatch")
	}
	unitHash := ""
	if prior.SelectedRelease == prior.NewRelease {
		unitHash = prior.NewUnitSHA256
	} else if prior.SelectedRelease == prior.OldRelease {
		unitHash = prior.OldUnitSHA256
	}
	if unitHash != a.UnitSHA256 {
		return errors.New("activation_provenance_unit_mismatch")
	}
	switch a.State {
	case "ready":
		if !a.CandidateMayHaveRun || !oneOf(prior.TerminalStatus, "running_management_ready", "aborted_before_candidate") {
			return errors.New("ready_provenance_required")
		}
	case "blocked":
		if prior.TerminalStatus != "stopped_same_release" || terminalAction(prior) != StopSelected || prior.DesiredBoot {
			return errors.New("blocked_terminal_stop_required")
		}
	case "selected":
		if !oneOf(prior.TerminalStatus, "installed_initialization_required", "installed_stopped", "stopped_same_release", "aborted_before_candidate") {
			return errors.New("selected_provenance_required")
		}
	default:
		return errors.New("ordinary_stop_requires_established_activation")
	}
	return nil
}
func validateOrdinaryStopIntent(tx Transaction, a Activation, r InstallationReceipt, prior Transaction, u UnitSnapshot) error {
	if e := validateEstablishedActivation(r, a, prior); e != nil {
		return e
	}
	if e := validateOwnedUnit(u); e != nil {
		return e
	}
	if tx.Operation != "stop" || tx.Phase != "stop_intent" || tx.TerminalStatus != "" || !validID(tx.ID) || tx.ID == a.TransactionID || tx.Owner != r.Owner || tx.SelectedRelease != r.Release || tx.OldRelease != r.Release || tx.NewRelease != r.Release || tx.OldUnitSHA256 != r.UnitSHA256 || tx.NewUnitSHA256 != r.UnitSHA256 || tx.CandidateMayHaveRun != a.CandidateMayHaveRun || tx.GateState != a.State || tx.DesiredBoot != (u.UnitFileState == "enabled") {
		return errors.New("ordinary_stop_intent_mismatch")
	}
	if tx.DesiredBoot && (a.State != "ready" || !prior.DesiredBoot) {
		return errors.New("boot_intent_not_established")
	}
	return nil
}
