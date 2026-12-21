package native

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
)

// During a future descriptor-bound transfer, the detached tree may be
// entirely root-owned, entirely service-owned, or interrupted between those
// states. Normalize only that one authorized owner pair. Inode, mount device,
// mode, paths and bytes must still match the original private stage exactly.
func verifyRecoveryStageOwnerTransfer(observed TreeInventory, owner Owner, stagedSHA256 string) (complete bool, err error) {
	bad := errors.New("forward_recovery_owner_transfer_unverified")
	if owner.UID == 0 || owner.GID == 0 || !accountName.MatchString(owner.Name) ||
		!hashPattern.MatchString(stagedSHA256) || uint64(len(observed.Entries)) != observed.EntryCount ||
		observed.EntryCount == 0 || observed.EntryCount > maxBackupEntries ||
		observed.Bytes < 0 || observed.Bytes > maxBackupBytes {
		return false, bad
	}
	entries := slices.Clone(observed.Entries)
	if entries[0].Name != "" || entries[0].Kind != "directory" {
		return false, bad
	}
	allTransferred := true
	var total int64
	for i := range entries {
		v := &entries[i]
		if v.Device != entries[0].Device || v.Inode == 0 || v.Size < 0 {
			return false, bad
		}
		switch {
		case v.UID == owner.UID && v.GID == owner.GID:
			v.UID, v.GID = 0, 0
		case v.UID == 0 && v.GID == 0:
			allTransferred = false
		default:
			return false, bad
		}
		switch v.Kind {
		case "directory":
			if v.Mode != 0700 || v.SHA256 != "" {
				return false, bad
			}
		case "file":
			if v.Mode != 0600 || !hashPattern.MatchString(v.SHA256) || v.Size > observed.Bytes-total {
				return false, bad
			}
			total += v.Size
		default:
			return false, bad
		}
	}
	h := sha256.New()
	if total != observed.Bytes || writeEntries(h, entries) != nil ||
		hex.EncodeToString(h.Sum(nil)) != stagedSHA256 {
		return false, bad
	}
	return allTransferred, nil
}

// Transfer only the verified detached tree. The backend callbacks must be
// bound to its held descriptors, not to the live application path. Completion
// is inferred from a second complete content-and-identity read, not from
// how many ownership syscalls returned success.
func transferRecoveryStageOwners(ctx context.Context, owner Owner, pin string,
	snapshot func() (TreeInventory, error), convert func(TreeEntry) error) (verified TreeInventory, err error) {
	if err := ctx.Err(); err != nil {
		return TreeInventory{}, err
	}
	before, err := snapshot()
	if err != nil {
		return TreeInventory{}, err
	}
	all, err := verifyRecoveryStageOwnerTransfer(before, owner, pin)
	if err != nil {
		return TreeInventory{}, err
	}
	if all {
		return before, nil
	}
	changed := false
	defer func() {
		if err != nil && changed {
			err = changesApplied(err)
		}
	}()
	// The inventory is parent-first. Transfer the application root last; a
	// separately guarded root-owned parent is retained throughout.
	for i := len(before.Entries) - 1; i >= 0; i-- {
		if err = ctx.Err(); err != nil {
			return TreeInventory{}, err
		}
		entry := before.Entries[i]
		if entry.UID == owner.UID && entry.GID == owner.GID {
			continue
		}
		if err = convert(entry); err != nil {
			return TreeInventory{}, err
		}
		changed = true
	}
	if err = ctx.Err(); err != nil {
		return TreeInventory{}, err
	}
	after, err := snapshot()
	if err != nil {
		return TreeInventory{}, err
	}
	all, err = verifyRecoveryStageOwnerTransfer(after, owner, pin)
	if err != nil || !all {
		return TreeInventory{}, errors.Join(errors.New("forward_recovery_owner_transfer_incomplete"), err)
	}
	return after, nil
}
