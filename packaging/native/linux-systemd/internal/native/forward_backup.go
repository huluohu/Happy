package native

import (
	"context"
	"errors"
	"path"
	"reflect"
)

// Read back only the original application backup for this still-pending,
// stopped forward upgrade. Candidate data can have changed since the backup,
// so never derive the original inventory from the current application tree.
// This verifies evidence, not permission to replace any data or selection.
func readForwardUpgradeBackup(ctx context.Context, c *ownedCustody, tx Transaction) (BackupReceipt, TreeInventory, error) {
	var noBackup BackupReceipt
	var noInventory TreeInventory
	bad := errors.New("forward_upgrade_backup_unverified")
	if err := ctx.Err(); err != nil {
		return noBackup, noInventory, err
	}
	if c == nil || tx.Operation != "upgrade" || !tx.CandidateMayHaveRun || tx.TerminalStatus != "" ||
		tx.SelectedRelease != tx.NewRelease || !validID(tx.ID) ||
		tx.BackupReceipt != path.Join("backups", tx.ID, "verified.json") ||
		!hashPattern.MatchString(tx.StoppedInventorySHA256) || validateTransaction(tx, c.owner) != nil {
		return noBackup, noInventory, bad
	}
	if err := c.cold(); err != nil {
		return noBackup, noInventory, err
	}
	before, err := c.observe()
	if err != nil || before.Unit.UnitFileState != "disabled" || validateStoppedObservation(before) != nil ||
		validateOwnedUnit(before.Unit) != nil {
		return noBackup, noInventory, bad
	}
	matchTransaction := func() bool {
		current, archived, err := readTransaction(c, tx.ID)
		return err == nil && !archived && reflect.DeepEqual(current, tx)
	}
	if !matchTransaction() {
		return noBackup, noInventory, bad
	}
	old, err := c.VerifyRelease(tx.OldRelease)
	if err != nil {
		return noBackup, noInventory, err
	}
	if err = verifyPendingForwardRelation(c, tx, old); err != nil {
		return noBackup, noInventory, err
	}
	selected, err := c.VerifyRelease(tx.NewRelease)
	if err != nil {
		return noBackup, noInventory, err
	}
	if err = verifySelectedUnit(c, selected, tx.Owner, tx.NewUnitSHA256); err != nil {
		return noBackup, noInventory, err
	}
	var installed InstallationReceipt
	if err = readRecord(c, "receipt.json", &installed); err != nil ||
		installed.Release != tx.NewRelease || installed.UnitSHA256 != tx.NewUnitSHA256 ||
		installed.Owner != tx.Owner || installed.InstallID != c.ownership.InstallID || installed.RetainedData {
		return noBackup, noInventory, bad
	}
	var backup BackupReceipt
	if err = readRecord(c, tx.BackupReceipt, &backup); err != nil || backup.ID != tx.ID ||
		backup.InventorySHA256 != tx.StoppedInventorySHA256 {
		return noBackup, noInventory, bad
	}
	dir := path.Join(c.paths.Control, "backups", tx.ID)
	parent, e := c.fs.Stat(path.Dir(dir))
	root, re := c.fs.Stat(dir)
	if e != nil || re != nil || validateObject(parent, 0, 0, 0700, "directory", parent.Device, false) != nil ||
		validateObject(root, 0, 0, 0700, "directory", parent.Device, false) != nil {
		return noBackup, noInventory, bad
	}
	inv, err := readAppBackupInventory(c.fs, dir, root.Device, backup, tx.Owner)
	if err != nil {
		return noBackup, noInventory, err
	}
	if err = c.VerifyBackup(backup, inv); err != nil {
		return noBackup, noInventory, err
	}
	after, e := c.observe()
	afterRoot, re := c.fs.Stat(dir)
	afterParent, pe := c.fs.Stat(path.Dir(dir))
	var afterBackup BackupReceipt
	var afterReceipt InstallationReceipt
	if e != nil || re != nil || pe != nil || !reflect.DeepEqual(before, after) || afterRoot != root || afterParent != parent ||
		!matchTransaction() || readRecord(c, tx.BackupReceipt, &afterBackup) != nil || afterBackup != backup ||
		readRecord(c, "receipt.json", &afterReceipt) != nil || afterReceipt != installed || ctx.Err() != nil {
		return noBackup, noInventory, bad
	}
	if err = c.cold(); err != nil {
		return noBackup, noInventory, err
	}
	return backup, inv, nil
}

// CheckForwardUpgradeBackup can diagnose a stopped pending upgrade in which
// the candidate may have run. It never chooses a release, restarts the unit,
// touches user media, or makes restore-old-selection available.
func CheckForwardUpgradeBackup(ctx context.Context, h ControllerHost, id string) (out Outcome, err error) {
	out = outcome("check-upgrade-backup", "refused", "forward_upgrade_backup_unverified")
	defer func() {
		if err != nil {
			out = outcome("check-upgrade-backup", "refused", "forward_upgrade_backup_unverified")
			classifyUnknownOutcome(&out, err)
		}
	}()
	if h == nil || !validID(id) {
		return out, ErrUnavailable
	}
	snapshot, owner, err := observeOwned(ctx, h)
	if err != nil {
		return out, err
	}
	if validateOwnedUnit(snapshot.Unit) != nil || snapshot.Unit.UnitFileState != "disabled" ||
		validateStoppedObservation(snapshot) != nil {
		return out, errors.New("forward_upgrade_backup_stopped_disabled_required")
	}
	c, err := h.OpenOwned(ctx, ProductionPaths(), owner, ExistingInstall)
	if err != nil {
		return out, err
	}
	defer func() { err = errors.Join(err, uncertainOutcome(c.Close())) }()
	owned, ok := c.(*ownedCustody)
	if !ok {
		return out, ErrUnavailable
	}
	lease, fresh, err := lockStopped(ctx, h, c)
	if err != nil {
		return out, err
	}
	defer func() { err = errors.Join(err, uncertainOutcome(lease.Close())) }()
	ob, err := observeTransaction(ctx, h, c, id)
	if err != nil {
		return out, err
	}
	if ob.terminal || !ob.selectedReceiptMatches() || !reflect.DeepEqual(snapshot, fresh) ||
		!reflect.DeepEqual(fresh, ob.snapshot) || ob.tx.Operation != "upgrade" ||
		!ob.tx.CandidateMayHaveRun || ob.release.Manifest.Format != restartForwardManifestV2 {
		return out, ErrUnavailable
	}
	if _, _, err = readForwardUpgradeBackup(ctx, owned, ob.tx); err != nil {
		return out, err
	}
	after, err := observeTransaction(ctx, h, c, id)
	if err != nil {
		return out, err
	}
	if !reflect.DeepEqual(ob, after) || ctx.Err() != nil {
		return out, ErrUnavailable
	}
	out.Status, out.Code, out.TransactionID = "verified_application_backup", "", id
	return out, nil
}
