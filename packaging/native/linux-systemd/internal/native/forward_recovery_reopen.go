package native

import (
	"bytes"
	"errors"
	"path"
)

// Reopen only the already-exchanged layout of an explicit pending recovery.
// Normal ownership opening must continue refusing an unexplained application
// directory replacement. Every other resource keeps its original identity.
func openExchangedForwardRecoveryFS(files fsAccess, paths Paths, owner Owner, id string,
	observe func() (HostSnapshot, error), retained func() (ObjectIdentity, TreeInventory, error)) (*ownedCustody, error) {
	return inspectExchangedForwardRecoveryFS(files, paths, owner, id, observe, retained, true)
}

// Reconciliation checks the same two verified trees without rebinding data
// ownership or making any persistent changes.
func inspectExchangedForwardRecoveryFS(files fsAccess, paths Paths, owner Owner, id string,
	observe func() (HostSnapshot, error), retained func() (ObjectIdentity, TreeInventory, error),
	repair bool) (_ *ownedCustody, err error) {
	var bad = errors.New("forward_recovery_reopen_unverified")
	if paths != ProductionPaths() || !validID(id) || observe == nil || retained == nil {
		return nil, bad
	}
	ownershipFile := path.Join(paths.Control, "ownership.json")
	raw, err := readBounded(files, ownershipFile, ownershipLimit)
	if err != nil || validateRecord("ownership.json", raw) != nil {
		return nil, bad
	}
	c := &ownedCustody{fs: files, paths: paths, owner: owner, observe: observe}
	if err := decodeClosed(raw, ownershipLimit, &c.ownership); err != nil || c.ownership.Owner != owner ||
		c.ownership.Paths != paths {
		return nil, bad
	}
	op := path.Join(paths.Control, "operation.lock")
	allowed := map[string]bool{paths.Control: true, path.Dir(paths.Releases): true, paths.Releases: true,
		paths.Data: true, path.Join(paths.Control, "backups"): true, path.Join(paths.Control, "transactions"): true, op: true}
	if len(c.ownership.Resources) != len(allowed) {
		return nil, bad
	}
	var lockClaim ObjectIdentity
	for _, claim := range c.ownership.Resources {
		if !allowed[claim.Path] || !claim.Observed {
			return nil, bad
		}
		if claim.Path == paths.Data {
			continue
		}
		actual, err := files.Stat(claim.Path)
		if err != nil || !sameObject(actual, claim.Identity) {
			return nil, bad
		}
		if claim.Path == op {
			lockClaim = actual
		}
		files.Anchor(claim.Path, actual)
	}
	f, lockID, err := files.Open(op)
	if err != nil {
		return nil, err
	}
	if !sameObject(lockClaim, lockID) || validateObject(lockID, 0, 0, 0600, "file", lockClaim.Device, false) != nil {
		_ = f.Close()
		return nil, bad
	}
	lock, err := files.Lock(f)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	c.operation = &fileLockLease{lock: lock, file: f}
	defer func() {
		if err != nil {
			err = errors.Join(err, uncertainOutcome(c.Close()))
		}
	}()
	if after, e := c.ReadRecord("ownership.json"); e != nil || !bytes.Equal(after, raw) {
		return nil, errors.Join(bad, e)
	}
	tx, archived, err := readTransaction(c, id)
	if err != nil || archived {
		return nil, errors.Join(bad, err)
	}
	var intent forwardCutoverIntent
	var gate Activation
	var receipt InstallationReceipt
	if readRecord(c, forwardCutoverIntentName(id), &intent) != nil ||
		readRecord(c, "activation.json", &gate) != nil || readRecord(c, "receipt.json", &receipt) != nil ||
		receipt.InstallID != c.ownership.InstallID || receipt.Owner != owner || receipt.RetainedData ||
		receipt.Release != tx.NewRelease || receipt.UnitSHA256 != tx.NewUnitSHA256 {
		return nil, bad
	}
	snapshot, err := observe()
	if err != nil {
		return nil, err
	}
	if err := verifyForwardExchangeBlocked(intent, c.ownership, tx, gate, snapshot); err != nil {
		return nil, err
	}
	unit, err := c.ReadUnit()
	if err != nil || (digest(unit) != tx.OldUnitSHA256 && digest(unit) != tx.NewUnitSHA256) ||
		validateOwnedUnit(snapshot.Unit) != nil {
		return nil, errors.Join(bad, err)
	}
	old, err := c.VerifyRelease(tx.OldRelease)
	if err != nil {
		return nil, err
	}
	if err := verifyPendingForwardRelation(c, tx, old); err != nil {
		return nil, err
	}
	active, err := files.Stat(paths.Data)
	if err != nil || !sameObject(active, intent.PreparedDataIdentity) {
		return nil, errors.Join(bad, err)
	}
	files.Anchor(paths.Data, active)
	if _, err := c.LockExistingState(); err != nil {
		return nil, err
	}
	live, err := c.InventoryData()
	if err != nil || live.SHA256 != intent.PreparedInventorySHA256 {
		return nil, errors.Join(bad, err)
	}
	failedID, failed, err := retained()
	if err != nil || failed.SHA256 != intent.FailedInventorySHA256 {
		return nil, errors.Join(bad, err)
	}
	rebound, err := intent.rebindRestoredDataClaim(c.ownership, active, failedID)
	if err != nil {
		return nil, err
	}
	fresh, err := observe()
	if err != nil {
		return nil, err
	}
	if err := verifyForwardExchangeBlocked(intent, c.ownership, tx, gate, fresh); err != nil {
		return nil, err
	}
	unitAfter, err := c.ReadUnit()
	if err != nil || !bytes.Equal(unitAfter, unit) || validateOwnedUnit(fresh.Unit) != nil {
		return nil, errors.Join(bad, err)
	}
	currentRaw, err := c.ReadRecord("ownership.json")
	if err != nil || !bytes.Equal(currentRaw, raw) {
		return nil, errors.Join(bad, err)
	}
	if !repair {
		if err := c.cold(); err != nil {
			return nil, err
		}
		return c, nil
	}
	// The only permitted repair is the Data entry for the exact exchanged
	// layout. No active data, retained data, unit, activation or release
	// receipt is modified by reopening after a lost exchange receipt.
	newRaw := mustJSON(rebound)
	if !bytes.Equal(newRaw, raw) {
		c.ownership = rebound
		if err := c.persistOwnership(true); err != nil {
			return nil, err
		}
	}
	if err := establishPrivateDurability(files, ownershipFile, newRaw); err != nil {
		return nil, uncertainOutcome(err)
	}
	if err := c.cold(); err != nil {
		return nil, err
	}
	return c, nil
}
