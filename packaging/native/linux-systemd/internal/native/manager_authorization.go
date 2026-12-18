package native

import "errors"

// These pure checks are shared by real Linux manager execution and boundary
// tests. Passing them never substitutes for descriptor durability or live health.
func validateExecutableManager(action ManagerAction, tx Transaction, a Activation, r InstallationReceipt, s HostSnapshot) error {
	return validateExecutableManagerWithUnit(action, tx, a, r, s, validateOwnedUnit)
}

func validateExecutableManagerWithUnit(action ManagerAction, tx Transaction, a Activation, r InstallationReceipt, s HostSnapshot, validateUnit func(UnitSnapshot) error) error {
	if e := validateTransaction(tx, r.Owner); e != nil {
		return e
	}
	if tx.TerminalStatus != "" || !tx.CandidateMayHaveRun || r.RetainedData || r.Release != tx.SelectedRelease || r.UnitSHA256 != selectedUnitHash(tx) || !matchingActivation(a, tx, r.InstallID) {
		return errors.New("manager_executable_binding_required")
	}
	if e := validateUnit(s.Unit); e != nil {
		return e
	}
	if len(tx.Attempts) == 0 {
		return errors.New("manager_attempt_required")
	}
	switch action {
	case ManagerStart:
		last := tx.Attempts[len(tx.Attempts)-1]
		if a.State != "start-authorized" || a.BootID != s.BootID || tx.Phase != "start_intent" || last.Action != StartSelected || last.Intent != "start" || last.ObservedOutcome != "issued-unknown" {
			return errors.New("manager_start_authorization_required")
		}
		return validateStoppedObservation(s)
	case ManagerEnable:
		if a.State != "ready" || !tx.DesiredBoot || tx.Phase != "management_ready" || s.Unit.Job != "" || s.Unit.MainPID == 0 || s.Unit.ActiveState != "active" || s.Unit.SubState != "running" {
			return errors.New("manager_enable_ready_required")
		}
	default:
		return errors.New("manager_executable_action_invalid")
	}
	return nil
}
