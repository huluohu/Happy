package native

import (
	"errors"
	"os"
	"path"
	"strings"
)

const uninitializedIntentPrefix = "remove-uninitialized:"

func uninitializedRemovalID(tx Transaction) (string, error) {
	if tx.Operation != "uninstall" || tx.CandidateMayHaveRun || len(tx.Attempts) < 2 || tx.OldRelease != tx.SelectedRelease || tx.NewRelease != tx.SelectedRelease || tx.OldUnitSHA256 != tx.NewUnitSHA256 || tx.DesiredBoot || tx.DesiredRunning {
		return "", errors.New("uninitialized_removal_shape")
	}
	a := tx.Attempts[0]
	id := strings.TrimPrefix(a.Intent, uninitializedIntentPrefix)
	if !strings.HasPrefix(a.Intent, uninitializedIntentPrefix) || !validID(id) || a.Action != FinishUninstall || a.ObservedOutcome != "not-observed" {
		return "", errors.New("uninitialized_removal_origin")
	}
	for _, a := range tx.Attempts[1:] {
		if a.Action != FinishUninstall || a.Intent != "remove-release" {
			return "", errors.New("uninitialized_removal_attempt")
		}
	}
	return id, nil
}
func hasUninitializedOrigin(tx Transaction) bool {
	return len(tx.Attempts) > 0 && strings.HasPrefix(tx.Attempts[0].Intent, uninitializedIntentPrefix)
}
func validateUninitializedShape(tx Transaction) error {
	if hasUninitializedOrigin(tx) {
		_, e := uninitializedRemovalID(tx)
		return e
	}
	for _, a := range tx.Attempts {
		if strings.HasPrefix(a.Intent, uninitializedIntentPrefix) {
			return errors.New("uninitialized_origin_position")
		}
	}
	return nil
}
func uninitializedSource(v OwnedReader, tx Transaction, own OwnershipRecord) (Transaction, error) {
	id, e := uninitializedRemovalID(tx)
	if e != nil {
		return Transaction{}, e
	}
	var initial Transaction
	if e = readRecord(v, path.Join("transactions", id+".json"), &initial); e != nil {
		return initial, e
	}
	if e = validateTransaction(initial, own.Owner); e != nil {
		return initial, e
	}
	if initial.ID != id || initial.Operation != "install" || initial.OldRelease != (ReleaseIdentity{}) || initial.TerminalStatus != "installed_initialization_required" || initial.Phase != "completed" || initial.GateState != "selected" || initial.CandidateMayHaveRun || initial.DesiredRunning || initial.DesiredBoot || initial.SelectedRelease != tx.SelectedRelease || selectedUnitHash(initial) != selectedUnitHash(tx) {
		return initial, errors.New("uninitialized_source_mismatch")
	}
	return initial, nil
}
func (c *ownedCustody) VerifyUninitializedRemoval(tx Transaction) error {
	if e := c.guard(); e != nil {
		return e
	}
	if e := validateTransaction(tx, c.owner); e != nil {
		return e
	}
	current, e := c.ReadRecord("transaction.json")
	if e != nil {
		return e
	}
	if !sameRaw(current, mustJSON(tx)) || tx.TerminalStatus != "" || tx.CandidateMayHaveRun {
		return errors.New("uninitialized_transaction_mismatch")
	}
	if tx.Operation == "install" {
		if e = c.initialRemovalScope(tx); e != nil {
			return e
		}
	} else {
		if _, e = uninitializedSource(c, tx, c.ownership); e != nil {
			return e
		}
	}
	if len(c.ownership.Resources) != len(initialResources(c.paths, c.owner))+1 {
		return errors.New("initial_ownership_incomplete")
	}
	if _, e = readOwnedFS(c.fs, c.paths, c.owner); e != nil {
		return e
	}
	if _, e = c.fs.Stat(path.Join(c.paths.Data, "state.json.lock")); !errors.Is(e, os.ErrNotExist) {
		return errors.New("uninitialized_lock_not_absent")
	}
	names, e := c.fs.Names(c.paths.Data)
	if e != nil {
		return e
	}
	if len(names) != 0 {
		return errors.New("uninitialized_data_not_empty")
	}
	if c.observe == nil {
		return ErrUnavailable
	}
	s, e := c.observe()
	if e != nil {
		return e
	}
	return validateStoppedObservation(s)
}
