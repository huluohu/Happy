package native

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"path"
	"slices"
)

type forwardRecoveryStage struct {
	Format                string `json:"format"`
	InstallID             string `json:"installID"`
	TransactionID         string `json:"transactionID"`
	BackupInventorySHA256 string `json:"backupInventorySHA256"`
	BackupMetadataSHA256  string `json:"backupMetadataSHA256"`
	StagedInventorySHA256 string `json:"stagedInventorySHA256"`
	OldReleaseManifestSHA string `json:"oldReleaseManifestSHA256"`
	NewReleaseManifestSHA string `json:"newReleaseManifestSHA256"`
}

// Materialize a root-private, application-only copy without replacing any
// live file. It is deliberately not a selected/restartable application tree.
// A partial stage remains private and is never inferred to be complete.
func stageForwardRecoveryApplication(ctx context.Context, c *ownedCustody, tx Transaction) (result forwardRecoveryStage, err error) {
	receipt, original, err := readForwardUpgradeBackup(ctx, c, tx)
	if err != nil {
		return result, err
	}
	control, err := c.fs.Stat(c.paths.Control)
	if err != nil || validateObject(control, 0, 0, 0700, "directory", control.Device, false) != nil {
		return result, ErrUnavailable
	}
	base := path.Join(c.paths.Control, "upgrade-recovery")
	root := path.Join(base, tx.ID)
	mutated := false
	defer func() {
		if err != nil {
			result = forwardRecoveryStage{}
			if mutated {
				err = changesApplied(err)
			}
		}
	}()
	for _, directory := range []string{base, root} {
		created, e := stagePrivateDirectory(c.fs, directory, control.Device)
		mutated = mutated || created
		if e != nil {
			return result, e
		}
	}
	complete := path.Join(root, "verified.json")
	if _, e := c.fs.Stat(complete); e == nil {
		return verifyForwardRecoveryStage(ctx, c, tx)
	} else if !errors.Is(e, fs.ErrNotExist) {
		return result, e
	}
	seedPath := path.Join(root, "copy-intent.json")
	seed := forwardRecoveryCopyIntent(c, tx, receipt)
	if raw, e := readBounded(c.fs, seedPath, 16<<10); e == nil {
		if !bytes.Equal(raw, seed) {
			return result, errors.New("forward_recovery_copy_intent_mismatch")
		}
	} else if !errors.Is(e, fs.ErrNotExist) {
		return result, e
	} else {
		names, e := c.fs.Names(root)
		if e != nil || len(names) != 0 {
			return result, errors.Join(errors.New("forward_recovery_copy_intent_missing"), e)
		}
		if err = atomicBytes(c.fs, seedPath, seed, 0600, false); err != nil {
			return result, err
		}
		mutated = true
	}
	if err = establishPrivateDurability(c.fs, seedPath, seed); err != nil {
		return result, err
	}
	app, scratch := path.Join(root, "application"), path.Join(root, "copying")
	for _, directory := range []string{app, scratch} {
		created, e := stagePrivateDirectory(c.fs, directory, control.Device)
		mutated = mutated || created
		if e != nil {
			return result, e
		}
	}
	dirs := []string{app}
	backupData := path.Join(c.paths.Control, "backups", tx.ID, "data")
	for _, entry := range original.Entries {
		if err = ctx.Err(); err != nil {
			return result, err
		}
		if entry.Name == "" {
			continue
		}
		if !validReadbackInventoryName(entry.Name) {
			return result, ErrUnavailable
		}
		target := path.Join(app, entry.Name)
		var created bool
		if entry.Kind == "directory" {
			created, err = stagePrivateDirectory(c.fs, target, control.Device)
			dirs = append(dirs, target)
		} else {
			created, err = stageRecoveryFile(c.fs, path.Join(backupData, entry.Name), target, scratch, entry, control.Device)
		}
		mutated = mutated || created
		if err != nil {
			return result, err
		}
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if err = c.fs.SyncDir(dirs[i]); err != nil {
			return result, err
		}
	}
	staged, err := inventory(c.fs, app, Owner{})
	if err != nil {
		return result, err
	}
	if !sameRecoveryContent(original, staged) {
		return result, errors.New("forward_recovery_copy_mismatch")
	}
	rechecked, freshOriginal, err := readForwardUpgradeBackup(ctx, c, tx)
	if err != nil {
		return result, err
	}
	if rechecked != receipt || !sameInventory(freshOriginal, original) {
		return result, errors.New("forward_recovery_source_changed")
	}
	after, err := inventory(c.fs, app, Owner{})
	if err != nil {
		return result, err
	}
	if !sameInventory(staged, after) || ctx.Err() != nil {
		return result, errors.New("forward_recovery_stage_changed")
	}
	result = forwardRecoveryStageRecord(c, tx, receipt, staged)
	if err = atomicBytes(c.fs, complete, mustJSON(result), 0600, false); err != nil {
		return result, err
	}
	return result, nil
}

func forwardRecoveryCopyIntent(c *ownedCustody, tx Transaction, receipt BackupReceipt) []byte {
	seed := forwardRecoveryStageRecord(c, tx, receipt, TreeInventory{})
	seed.Format = "happy-forward-recovery-copy-intent-v1"
	return mustJSON(seed)
}

func stagePrivateDirectory(fsAccess fsAccess, name string, device uint64) (created bool, err error) {
	current, err := fsAccess.Stat(name)
	if errors.Is(err, fs.ErrNotExist) {
		if err = fsAccess.Mkdir(name, 0700, Owner{}); err != nil {
			return false, err
		}
		created = true
		current, err = fsAccess.Stat(name)
	}
	if err != nil || validateObject(current, 0, 0, 0700, "directory", device, false) != nil {
		return created, ErrUnavailable
	}
	return created, fsAccess.SyncDir(path.Dir(name))
}

func stageRecoveryFile(files fsAccess, source, target, scratch string, entry TreeEntry, device uint64) (created bool, err error) {
	if retained, id, e := files.Open(target); e == nil {
		defer retained.Close()
		if validateObject(id, 0, 0, 0600, "file", device, false) != nil || id.Size != entry.Size {
			return false, errors.New("forward_recovery_stage_member_changed")
		}
		digest, e := hashFile(retained, id.Size)
		if e != nil || digest != entry.SHA256 {
			return false, errors.New("forward_recovery_stage_member_changed")
		}
		if e := files.SyncFile(retained); e != nil {
			return false, e
		}
		again, e := files.Stat(target)
		if e != nil || again != id {
			return false, errors.New("forward_recovery_stage_member_changed")
		}
		return false, files.SyncDir(path.Dir(target))
	} else if !errors.Is(e, fs.ErrNotExist) {
		return false, e
	}
	available, err := files.Available(scratch)
	if err != nil {
		return false, err
	}
	if err := backupBudget(entry.Size, 1, maxBackupDepth, 0, available); err != nil {
		return false, err
	}
	id, err := randomID()
	if err != nil {
		return false, err
	}
	temp := path.Join(scratch, "copy-"+id)
	// An interrupted copy remains in the private scratch directory, never
	// under an application file's final name. No retry overwrites anything.
	if err := copyVerified(files, source, temp, entry.Size, entry.SHA256, 0600); err != nil {
		return true, err
	}
	if err := files.Rename(temp, target, false); err != nil {
		return true, err
	}
	return true, errors.Join(files.SyncDir(scratch), files.SyncDir(path.Dir(target)))
}

func sameRecoveryContent(original, staged TreeInventory) bool {
	if original.Bytes != staged.Bytes || original.EntryCount != staged.EntryCount || len(original.Entries) != len(staged.Entries) {
		return false
	}
	for i, old := range original.Entries {
		next := staged.Entries[i]
		if old.Name != next.Name || old.Kind != next.Kind || old.Mode != next.Mode ||
			old.Kind == "file" && (old.Size != next.Size || old.SHA256 != next.SHA256) {
			return false
		}
	}
	return true
}

func forwardRecoveryStageRecord(c *ownedCustody, tx Transaction, backup BackupReceipt, staged TreeInventory) forwardRecoveryStage {
	return forwardRecoveryStage{Format: "happy-forward-recovery-stage-v1", InstallID: c.ownership.InstallID,
		TransactionID: tx.ID, BackupInventorySHA256: backup.InventorySHA256, BackupMetadataSHA256: backup.MetadataSHA256,
		StagedInventorySHA256: staged.SHA256, OldReleaseManifestSHA: tx.OldRelease.ManifestSHA256,
		NewReleaseManifestSHA: tx.NewRelease.ManifestSHA256}
}

// A stage is not considered usable merely because its files or receipt
// exist. Re-bind both trees to the locked pending transaction and compare
// bytes for every member before a future explicit recovery operation.
func verifyForwardRecoveryStage(ctx context.Context, c *ownedCustody, tx Transaction) (forwardRecoveryStage, error) {
	var none forwardRecoveryStage
	bad := errors.New("forward_recovery_stage_unverified")
	backup, source, err := readForwardUpgradeBackup(ctx, c, tx)
	if err != nil {
		return none, err
	}
	root := path.Join(c.paths.Control, "upgrade-recovery", tx.ID)
	file := path.Join(root, "verified.json")
	control, ce := c.fs.Stat(c.paths.Control)
	parent, pe := c.fs.Stat(path.Dir(root))
	dir, re := c.fs.Stat(root)
	record, fe := c.fs.Stat(file)
	names, ne := c.fs.Names(root)
	if ce != nil || pe != nil || re != nil || fe != nil || ne != nil ||
		validateObject(control, 0, 0, 0700, "directory", control.Device, false) != nil ||
		validateObject(parent, 0, 0, 0700, "directory", control.Device, false) != nil ||
		validateObject(dir, 0, 0, 0700, "directory", control.Device, false) != nil ||
		validateObject(record, 0, 0, 0600, "file", control.Device, false) != nil ||
		len(names) != 4 || !slices.Contains(names, "application") || !slices.Contains(names, "verified.json") ||
		!slices.Contains(names, "copying") || !slices.Contains(names, "copy-intent.json") {
		return none, bad
	}
	if seed, err := readBounded(c.fs, path.Join(root, "copy-intent.json"), 16<<10); err != nil ||
		!bytes.Equal(seed, forwardRecoveryCopyIntent(c, tx, backup)) {
		return none, bad
	}
	staged, err := inventory(c.fs, path.Join(root, "application"), Owner{})
	if err != nil {
		return none, err
	}
	want := forwardRecoveryStageRecord(c, tx, backup, staged)
	raw, err := readBounded(c.fs, file, 16<<10)
	afterFile, fe := c.fs.Stat(file)
	afterDir, re := c.fs.Stat(root)
	afterParent, pe := c.fs.Stat(path.Dir(root))
	if err != nil || fe != nil || re != nil || pe != nil || afterFile != record || afterDir != dir || afterParent != parent ||
		!bytes.Equal(raw, mustJSON(want)) || !sameRecoveryContent(source, staged) || ctx.Err() != nil {
		return none, bad
	}
	if err := c.cold(); err != nil {
		return none, err
	}
	return want, nil
}
