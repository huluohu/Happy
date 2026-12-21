//go:build linux

package native

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"reflect"
)

// prepareManagedForwardRecovery composes the verified backup, crash-resumable
// detached copy and descriptor-bound owner transfer into the intent for one
// stopped pending transaction. It never exchanges or selects application
// data. A later explicit action must establish the blocked gate and use the
// durable intent before making any change to the live installation.
func prepareManagedForwardRecovery(ctx context.Context, c *ownedCustody, tx Transaction) (forwardCutoverIntent, error) {
	var none forwardCutoverIntent
	if c == nil {
		return none, ErrUnavailable
	}
	f, ok := c.fs.(*linuxFS)
	if !ok {
		return none, ErrUnavailable
	}
	if _, _, err := readForwardUpgradeBackup(ctx, c, tx); err != nil {
		return none, err
	}
	scoped, err := scopedForwardRecoveryFS(f, tx.ID)
	if err != nil {
		return none, err
	}
	marker := path.Join(path.Dir(scoped.paths.Data), "verified.json")
	if _, err := f.Stat(marker); errors.Is(err, fs.ErrNotExist) {
		if _, err = stageForwardRecoveryApplication(ctx, c, tx); err != nil {
			return none, err
		}
	} else if err != nil {
		return none, err
	}
	stage, prepared, err := prepareForwardRecoveryStageOwnership(ctx, c, tx)
	if err != nil {
		return none, err
	}
	live, err := c.InventoryData()
	if err != nil {
		return none, err
	}
	liveID, e1 := f.Stat(c.paths.Data)
	preparedID, e2 := scoped.Stat(scoped.paths.Data)
	if e1 != nil || e2 != nil {
		return none, errors.Join(e1, e2)
	}
	intent, err := newForwardCutoverIntent(c.ownership, tx, stage, liveID, preparedID, live, prepared)
	if err != nil {
		return none, err
	}
	if err := ctx.Err(); err != nil {
		return none, err
	}
	if err := persistForwardCutoverIntent(c, intent); err != nil {
		return none, err
	}
	if after, err := c.InventoryData(); err != nil || !sameInventory(live, after) {
		return none, errors.Join(errors.New("forward_recovery_failed_data_changed"), err)
	}
	if after, err := inventory(scoped, scoped.paths.Data, tx.Owner); err != nil || !sameInventory(prepared, after) {
		return none, errors.Join(errors.New("forward_recovery_prepared_data_changed"), err)
	}
	return intent, nil
}

// exchangeManagedForwardRecoveryData is the data-only portion of the future
// recovery action. The caller has already durably blocked the executable
// gate. This does not select or start a release, and retains the failed data
// at the exact same-stage counterpart. It accepts only the original layout;
// a separate, explicit reopen path is needed to reconcile after process loss.
func exchangeManagedForwardRecoveryData(ctx context.Context, c *ownedCustody, tx Transaction,
	intent forwardCutoverIntent) (err error) {
	if c == nil {
		return ErrUnavailable
	}
	f, ok := c.fs.(*linuxFS)
	if !ok {
		return ErrUnavailable
	}
	if err := c.cold(); err != nil {
		return err
	}
	ready, err := scopedForwardRecoveryFS(f, tx.ID)
	if err != nil {
		return err
	}
	before, err := c.InventoryData()
	if err != nil || before.SHA256 != intent.FailedInventorySHA256 {
		return errors.Join(errors.New("forward_recovery_failed_inventory_unverified"), err)
	}
	prepared, err := inventory(ready, ready.paths.Data, tx.Owner)
	if err != nil || prepared.SHA256 != intent.PreparedInventorySHA256 {
		return errors.Join(errors.New("forward_recovery_prepared_inventory_unverified"), err)
	}
	name := path.Join(ready.paths.Data, "state.json.lock")
	preparedFile, preparedLockID, err := ready.Open(name)
	if err != nil {
		return err
	}
	kept := false
	defer func() {
		if !kept {
			err = errors.Join(err, uncertainOutcome(preparedFile.Close()))
		}
	}()
	if err := validateExistingLock(preparedLockID, tx.Owner, intent.PreparedDataIdentity.Device); err != nil {
		return err
	}
	preparedLock, err := ready.Lock(preparedFile)
	if err != nil {
		return err
	}
	defer func() {
		if !kept {
			err = errors.Join(err, uncertainOutcome(preparedLock.Close()))
		}
	}()
	var gate Activation
	fresh, archived, err := readTransaction(c, tx.ID)
	if err != nil || archived || !reflect.DeepEqual(fresh, tx) {
		return errors.Join(errors.New("forward_recovery_transaction_changed"), err)
	}
	if err := readRecord(c, "activation.json", &gate); err != nil {
		return err
	}
	now, err := c.observe()
	if err != nil {
		return err
	}
	if err := verifyForwardExchangePermit(intent, c.ownership, tx, gate, now); err != nil {
		return err
	}
	raw, err := c.ReadRecord(forwardCutoverIntentName(tx.ID))
	if err != nil || !bytes.Equal(raw, mustJSON(intent)) {
		return errors.Join(errors.New("forward_recovery_cutover_intent_changed"), err)
	}
	if err := persistForwardCutoverIntent(c, intent); err != nil {
		return err
	}
	ownershipRaw, err := c.ReadRecord("ownership.json")
	if err != nil || !bytes.Equal(ownershipRaw, mustJSON(c.ownership)) {
		return errors.Join(errors.New("forward_recovery_ownership_changed"), err)
	}
	makeEndpoint := func(name string, id ObjectIdentity) (exchangeDirectoryEndpoint, error) {
		fd, leaf, err := f.parent(name)
		if err != nil {
			return exchangeDirectoryEndpoint{}, err
		}
		parent := os.NewFile(uintptr(fd), path.Dir(name))
		parentID, err := linuxIdentity(fd)
		if err != nil {
			_ = parent.Close()
			return exchangeDirectoryEndpoint{}, err
		}
		return exchangeDirectoryEndpoint{Parent: parent, Name: leaf, ParentID: parentID, DirectoryID: id}, nil
	}
	left, err := makeEndpoint(c.paths.Data, intent.FailedDataIdentity)
	if err != nil {
		return err
	}
	defer left.Parent.Close()
	right, err := makeEndpoint(ready.paths.Data, intent.PreparedDataIdentity)
	if err != nil {
		return err
	}
	defer right.Parent.Close()
	if got, err := ready.Stat(name); err != nil || got != preparedLockID {
		return errors.Join(errors.New("forward_recovery_prepared_lock_changed"), err)
	}
	if err := c.cold(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	result, err := exchangeRecoveryDirectories(left, right)
	if err != nil {
		return err
	}
	if result != recoveryExchangeApplied {
		return uncertainOutcome(errors.New("forward_recovery_alternate_custody_required"))
	}
	defer func() { err = changesApplied(err) }()
	previous := c.state
	f.Anchor(c.paths.Data, intent.PreparedDataIdentity)
	c.state = &stateLease{lock: preparedLock, file: preparedFile, custody: c, identity: preparedLockID}
	kept = true
	if err := previous.Close(); err != nil {
		return uncertainOutcome(err)
	}
	activeTree, err := c.InventoryData()
	if err != nil || !sameInventory(activeTree, prepared) {
		return errors.Join(errors.New("forward_recovery_exchanged_data_unverified"), err)
	}
	retainedTree, err := inventory(ready, ready.paths.Data, tx.Owner)
	if err != nil || !sameInventory(retainedTree, before) {
		return errors.Join(errors.New("forward_recovery_original_data_not_retained"), err)
	}
	activeID, ae := f.Stat(c.paths.Data)
	retainedID, re := ready.Stat(ready.paths.Data)
	if ae != nil || re != nil {
		return errors.Join(ae, re)
	}
	next, err := intent.rebindRestoredDataClaim(c.ownership, activeID, retainedID)
	if err != nil {
		return err
	}
	again, err := c.ReadRecord("ownership.json")
	if err != nil || !bytes.Equal(again, ownershipRaw) {
		return errors.Join(errors.New("forward_recovery_ownership_changed"), err)
	}
	c.ownership = next
	if err := c.persistOwnership(true); err != nil {
		return err
	}
	return c.cold()
}

// reopenManagedForwardRecovery is not a generic ownership fallback. Only the
// caller handling an explicit forward recovery may use this exact transaction
// and fixed retained path after the kernel exchange.
func (h *linuxHost) reopenManagedForwardRecovery(ctx context.Context, owner Owner, id string) (*ownedCustody, error) {
	c, err := h.inspectManagedForwardRecovery(ctx, owner, id, true)
	if err == nil {
		h.active = c
	}
	return c, err
}

func (h *linuxHost) verifyExchangedRecoveryForReconcile(ctx context.Context, owner Owner, id string) error {
	c, err := h.inspectManagedForwardRecovery(ctx, owner, id, false)
	if err != nil {
		return err
	}
	return c.Close()
}

func (h *linuxHost) inspectManagedForwardRecovery(ctx context.Context, owner Owner, id string, repair bool) (*ownedCustody, error) {
	if os.Geteuid() != 0 || ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	paths := ProductionPaths()
	f := &linuxFS{paths: paths, owner: owner, anchors: map[string]ObjectIdentity{}}
	if _, err := localAccount(f, owner); err != nil {
		return nil, err
	}
	retained, err := scopedForwardRecoveryFS(f, id)
	if err != nil {
		return nil, err
	}
	return inspectExchangedForwardRecoveryFS(f, paths, owner, id,
		func() (HostSnapshot, error) { return h.Observe(ctx) },
		func() (ObjectIdentity, TreeInventory, error) {
			root, err := retained.Stat(retained.paths.Data)
			if err != nil {
				return ObjectIdentity{}, TreeInventory{}, err
			}
			tree, err := inventory(retained, retained.paths.Data, owner)
			return root, tree, err
		}, repair)
}

func (*linuxHost) prepareExplicitForwardRecovery(ctx context.Context, c *ownedCustody, tx Transaction) (forwardCutoverIntent, error) {
	return prepareManagedForwardRecovery(ctx, c, tx)
}

func (*linuxHost) exchangeExplicitForwardRecovery(ctx context.Context, c *ownedCustody, tx Transaction, intent forwardCutoverIntent) error {
	return exchangeManagedForwardRecoveryData(ctx, c, tx, intent)
}

func (*linuxHost) verifyRetainedForwardRecovery(ctx context.Context, c *ownedCustody, intent forwardCutoverIntent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.cold(); err != nil {
		return err
	}
	f, ok := c.fs.(*linuxFS)
	if !ok {
		return ErrUnavailable
	}
	retained, err := scopedForwardRecoveryFS(f, intent.Stage.TransactionID)
	if err != nil {
		return err
	}
	active, leftErr := f.Stat(c.paths.Data)
	failed, rightErr := retained.Stat(retained.paths.Data)
	if err := errors.Join(leftErr, rightErr); err != nil {
		return err
	}
	if swapped, err := intent.exchangeState(active, failed); err != nil || !swapped {
		return errors.Join(errors.New("forward_recovery_retained_layout_unverified"), err)
	}
	tree, err := inventory(retained, retained.paths.Data, intent.Owner)
	if err != nil || tree.SHA256 != intent.FailedInventorySHA256 {
		return errors.Join(errors.New("forward_recovery_retained_data_unverified"), err)
	}
	return c.cold()
}
