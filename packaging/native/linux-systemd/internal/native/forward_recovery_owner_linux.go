//go:build linux

package native

import (
	"bytes"
	"context"
	"errors"
	"path"

	"golang.org/x/sys/unix"
)

func scopedForwardRecoveryFS(f *linuxFS, transaction string) (*linuxFS, error) {
	if f == nil || f.paths != ProductionPaths() || f.privateRecoveryTransfer != "" ||
		f.owner.UID == 0 || f.owner.GID == 0 || !validID(transaction) {
		return nil, ErrUnavailable
	}
	scoped := *f
	scoped.paths.Data = path.Join(f.paths.Control, "upgrade-recovery", transaction, "application")
	scoped.privateRecoveryTransfer = scoped.paths.Data
	return &scoped, nil
}

// This is a preparation step, never the cutover. It is intentionally not a
// command. It permits only the isolated stage for the verified pending
// transaction and refuses to tamper with live data on any failure.
func prepareForwardRecoveryStageOwnership(ctx context.Context, c *ownedCustody, tx Transaction) (
	forwardRecoveryStage, TreeInventory, error,
) {
	var noStage forwardRecoveryStage
	var noTree TreeInventory
	backup, original, err := readForwardUpgradeBackup(ctx, c, tx)
	if err != nil {
		return noStage, noTree, err
	}
	f, ok := c.fs.(*linuxFS)
	if !ok {
		return noStage, noTree, ErrUnavailable
	}
	scoped, err := scopedForwardRecoveryFS(f, tx.ID)
	if err != nil {
		return noStage, noTree, err
	}
	root := path.Dir(scoped.paths.Data)
	marker := path.Join(root, "verified.json")
	base, e := f.Stat(root)
	receiptID, re := f.Stat(marker)
	raw, err := readBounded(f, marker, 16<<10)
	var stage forwardRecoveryStage
	if e != nil || re != nil || err != nil || validateObject(base, 0, 0, 0700, "directory", base.Device, false) != nil ||
		validateObject(receiptID, 0, 0, 0600, "file", base.Device, false) != nil ||
		decodeClosed(raw, 16<<10, &stage) != nil || !bytes.Equal(raw, mustJSON(stage)) ||
		!hashPattern.MatchString(stage.StagedInventorySHA256) ||
		stage != forwardRecoveryStageRecord(c, tx, backup, TreeInventory{SHA256: stage.StagedInventorySHA256}) {
		return noStage, noTree, errors.New("forward_recovery_owner_stage_receipt_invalid")
	}
	if seed, err := readBounded(f, path.Join(root, "copy-intent.json"), 16<<10); err != nil ||
		!bytes.Equal(seed, forwardRecoveryCopyIntent(c, tx, backup)) {
		return noStage, noTree, errors.New("forward_recovery_owner_copy_intent_invalid")
	}
	snapshot := func() (TreeInventory, error) {
		if err := c.cold(); err != nil {
			return noTree, err
		}
		current, e := f.Stat(root)
		currentReceipt, re := f.Stat(marker)
		if e != nil || re != nil || current != base || currentReceipt != receiptID {
			return noTree, errors.New("forward_recovery_owner_stage_replaced")
		}
		tree, err := inventoryWithPrivateOwnerTransfer(scoped, scoped.paths.Data, tx.Owner, true)
		if err != nil {
			return noTree, err
		}
		if !sameRecoveryContent(original, tree) {
			return noTree, errors.New("forward_recovery_owner_stage_content_changed")
		}
		return tree, nil
	}
	tree, err := transferRecoveryStageOwners(ctx, tx.Owner, stage.StagedInventorySHA256, snapshot,
		func(entry TreeEntry) error { return scoped.recoveryOwnerFile(entry, true) })
	if err != nil {
		return noStage, noTree, err
	}
	// Even an already converted tree may have lost an fsync receipt. Hold
	// the verified descriptors again in the same order and sync every node
	// before returning the inventory that the eventual cutover will pin.
	for i := len(tree.Entries) - 1; i >= 0; i-- {
		if err := ctx.Err(); err != nil {
			return noStage, noTree, err
		}
		if err := scoped.recoveryOwnerFile(tree.Entries[i], false); err != nil {
			return noStage, noTree, err
		}
	}
	after, err := snapshot()
	if err != nil {
		return noStage, noTree, err
	}
	if !sameInventory(tree, after) {
		return noStage, noTree, errors.New("forward_recovery_owner_stage_changed_after_sync")
	}
	return stage, after, nil
}

func (f *linuxFS) recoveryOwnerFile(entry TreeEntry, convert bool) error {
	if f.privateRecoveryTransfer == "" || (entry.Name != "" && !validReadbackInventoryName(entry.Name)) {
		return ErrUnavailable
	}
	name := path.Join(f.privateRecoveryTransfer, entry.Name)
	fd, actual, err := f.open(name)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if actual.Device != entry.Device || actual.Inode != entry.Inode || actual.Kind != entry.Kind ||
		actual.UID != entry.UID || actual.GID != entry.GID || actual.Mode != entry.Mode || actual.Size != entry.Size {
		return errors.New("forward_recovery_owner_descriptor_changed")
	}
	desired := actual
	if convert {
		if actual.UID != 0 || actual.GID != 0 {
			return errors.New("forward_recovery_owner_source_not_root")
		}
		if err := unix.Fchown(fd, int(f.owner.UID), int(f.owner.GID)); err != nil {
			return err
		}
		desired.UID, desired.GID = f.owner.UID, f.owner.GID
	}
	if after, e := linuxIdentity(fd); e != nil || !sameObject(after, desired) {
		return changesApplied(errors.Join(errors.New("forward_recovery_owner_descriptor_unverified"), e))
	}
	if err := unix.Fsync(fd); err != nil {
		return uncertainOutcome(err)
	}
	return nil
}
