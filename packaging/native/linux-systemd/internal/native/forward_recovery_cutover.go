package native

import (
	"bytes"
	"errors"
	"os"
	"path"
	"slices"
	"strings"
)

const forwardRecoveryExchangeFormat = "happy-forward-recovery-exchange-v1"

type forwardCutoverIntent struct {
	Format                  string               `json:"format"`
	Stage                   forwardRecoveryStage `json:"stage"`
	Owner                   Owner                `json:"owner"`
	FailedDataIdentity      ObjectIdentity       `json:"failedDataIdentity"`
	PreparedDataIdentity    ObjectIdentity       `json:"preparedDataIdentity"`
	FailedInventorySHA256   string               `json:"failedInventorySHA256"`
	PreparedInventorySHA256 string               `json:"preparedInventorySHA256"`
}

func forwardCutoverIntentName(id string) string {
	return path.Join("upgrade-recovery", id+".exchange.json")
}

func isForwardCutoverIntentName(name string) bool {
	fields := strings.Split(name, "/")
	return len(fields) == 2 && fields[0] == "upgrade-recovery" &&
		strings.HasSuffix(fields[1], ".exchange.json") && validID(strings.TrimSuffix(fields[1], ".exchange.json"))
}

func (p forwardCutoverIntent) validate() error {
	bad := errors.New("invalid_forward_recovery_exchange_intent")
	s, owner := p.Stage, p.Owner
	if p.Format != forwardRecoveryExchangeFormat || s.Format != "happy-forward-recovery-stage-v1" ||
		!validID(s.InstallID) || !validID(s.TransactionID) || !accountName.MatchString(owner.Name) ||
		owner.UID == 0 || owner.GID == 0 || s.OldReleaseManifestSHA == s.NewReleaseManifestSHA ||
		p.FailedDataIdentity.Inode == p.PreparedDataIdentity.Inode || p.FailedInventorySHA256 == p.PreparedInventorySHA256 ||
		validateObject(p.FailedDataIdentity, owner.UID, owner.GID, 0700, "directory", p.FailedDataIdentity.Device, false) != nil ||
		validateObject(p.PreparedDataIdentity, owner.UID, owner.GID, 0700, "directory", p.FailedDataIdentity.Device, false) != nil {
		return bad
	}
	for _, sum := range []string{s.BackupInventorySHA256, s.BackupMetadataSHA256, s.StagedInventorySHA256,
		s.OldReleaseManifestSHA, s.NewReleaseManifestSHA, p.FailedInventorySHA256, p.PreparedInventorySHA256} {
		if !hashPattern.MatchString(sum) {
			return bad
		}
	}
	return nil
}

// This check assumes the caller independently observed the pending
// transaction in owned custody and reverified the detached stage. An intent
// allows neither a backup selection nor a change to service state by itself.
func (p forwardCutoverIntent) bind(ownership OwnershipRecord, tx Transaction, stage forwardRecoveryStage) error {
	if p.validate() != nil || p.Stage != stage || stage.InstallID != ownership.InstallID ||
		tx.Operation != "upgrade" || tx.TerminalStatus != "" || !tx.CandidateMayHaveRun ||
		tx.SelectedRelease != tx.NewRelease || tx.Owner != p.Owner || tx.Owner != ownership.Owner ||
		stage.TransactionID != tx.ID || tx.StoppedInventorySHA256 != stage.BackupInventorySHA256 ||
		tx.OldRelease.ManifestSHA256 != stage.OldReleaseManifestSHA || tx.NewRelease.ManifestSHA256 != stage.NewReleaseManifestSHA {
		return errors.New("forward_recovery_intent_binding_mismatch")
	}
	return nil
}

// Only the two exact orientations are legitimate. In particular an interrupted
// receipt must not cause the caller to exchange an already-exchanged pair.
func (p forwardCutoverIntent) exchangeState(active, retained ObjectIdentity) (bool, error) {
	if err := p.validate(); err != nil {
		return false, err
	}
	return recoveryDirectoryOrientation(p.FailedDataIdentity, p.PreparedDataIdentity, active, retained)
}

func recoveryDirectoryOrientation(left, right, active, retained ObjectIdentity) (bool, error) {
	if sameObject(active, left) && sameObject(retained, right) {
		return false, nil
	}
	if sameObject(active, right) && sameObject(retained, left) {
		return true, nil
	}
	return false, errors.New("recovery_exchange_identity_unverified")
}

// The caller constructs this intent only from freshly verified endpoints in
// stopped custody. Recovery retries may prove and sync exactly the same intent
// again, but can never replace one with different identities or inventory.
func persistForwardCutoverIntent(c *ownedCustody, intent forwardCutoverIntent) error {
	if c == nil || intent.validate() != nil || c.owner != intent.Owner ||
		c.ownership.InstallID != intent.Stage.InstallID || c.ownership.Owner != intent.Owner {
		return ErrUnavailable
	}
	if err := c.cold(); err != nil {
		return err
	}
	now, err := c.observe()
	if err != nil || now.Unit.UnitFileState != "disabled" {
		return errors.New("forward_recovery_intent_boot_not_disabled")
	}
	name := forwardCutoverIntentName(intent.Stage.TransactionID)
	raw := mustJSON(intent)
	target := path.Join(c.paths.Control, name)
	if old, readErr := c.ReadRecord(name); readErr == nil {
		if !bytes.Equal(raw, old) {
			return errors.New("forward_recovery_cutover_intent_conflict")
		}
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return readErr
	} else if err := atomicBytes(c.fs, target, raw, 0600, false); err != nil {
		return err
	}
	if err := establishPrivateDurability(c.fs, target, raw); err != nil {
		return uncertainOutcome(err)
	}
	if got, err := c.ReadRecord(name); err != nil || !bytes.Equal(got, raw) {
		return uncertainOutcome(errors.Join(errors.New("forward_recovery_cutover_intent_changed"), err))
	}
	return c.cold()
}

// Re-bind only the application directory record, after the two exact data
// objects are observed at their post-exchange names. This does not write an
// ownership record or authorize adopting any other path. The caller must
// separately verify the durable intent and re-read both content inventories.
func (p forwardCutoverIntent) rebindRestoredDataClaim(owned OwnershipRecord, active, retained ObjectIdentity) (OwnershipRecord, error) {
	bad := errors.New("forward_recovery_data_claim_unverified")
	swapped, err := p.exchangeState(active, retained)
	if err != nil || !swapped || owned.InstallID != p.Stage.InstallID || owned.Owner != p.Owner ||
		owned.Paths != ProductionPaths() || validateRecord("ownership.json", mustJSON(owned)) != nil {
		return OwnershipRecord{}, bad
	}
	n := slices.IndexFunc(owned.Resources, func(claim ResourceClaim) bool { return claim.Path == owned.Paths.Data })
	if n < 0 || !owned.Resources[n].Observed || !owned.Resources[n].Intent {
		return OwnershipRecord{}, bad
	}
	known := owned.Resources[n].Identity
	if sameObject(known, active) {
		return owned, nil
	}
	if !sameObject(known, retained) {
		return OwnershipRecord{}, bad
	}
	owned.Resources = slices.Clone(owned.Resources)
	owned.Resources[n].Identity = active
	return owned, nil
}

func newForwardCutoverIntent(ownership OwnershipRecord, tx Transaction, stage forwardRecoveryStage,
	live, prepared ObjectIdentity, failedTree, preparedTree TreeInventory) (forwardCutoverIntent, error) {
	bound := func(tree TreeInventory, root ObjectIdentity) bool {
		if len(tree.Entries) < 2 || uint64(len(tree.Entries)) != tree.EntryCount || !hashPattern.MatchString(tree.SHA256) {
			return false
		}
		top := tree.Entries[0]
		if top.Name != "" || top.Kind != "directory" || top.Device != root.Device || top.Inode != root.Inode ||
			top.Mode != root.Mode || top.UID != root.UID || top.GID != root.GID || top.Size != root.Size {
			return false
		}
		i := slices.IndexFunc(tree.Entries, func(e TreeEntry) bool { return e.Name == "state.json.lock" })
		if i < 0 {
			return false
		}
		lock := tree.Entries[i]
		return lock.Kind == "file" && lock.Device == root.Device && lock.Inode != 0 &&
			lock.UID == tx.Owner.UID && lock.GID == tx.Owner.GID && lock.Mode == 0600 && hashPattern.MatchString(lock.SHA256)
	}
	if !bound(failedTree, live) || !bound(preparedTree, prepared) {
		return forwardCutoverIntent{}, errors.New("forward_recovery_cutover_tree_unverified")
	}
	p := forwardCutoverIntent{Format: forwardRecoveryExchangeFormat, Stage: stage, Owner: tx.Owner,
		FailedDataIdentity: live, PreparedDataIdentity: prepared,
		FailedInventorySHA256: failedTree.SHA256, PreparedInventorySHA256: preparedTree.SHA256}
	if err := p.bind(ownership, tx, stage); err != nil {
		return forwardCutoverIntent{}, err
	}
	return p, nil
}

const forwardRecoveryExchangePhase = "forward_recovery_exchange_intent"

func verifyForwardExchangePermit(intent forwardCutoverIntent, ownership OwnershipRecord, tx Transaction,
	gate Activation, snapshot HostSnapshot) error {
	if gate.BootID != snapshot.BootID {
		return errors.New("forward_recovery_exchange_boot_changed")
	}
	return verifyForwardExchangeBlocked(intent, ownership, tx, gate, snapshot)
}

// An already-applied exchange can be recovered after a boot, since the only
// admissible prior gate was blocked. Any new exchange still requires a fresh
// same-boot observation through verifyForwardExchangePermit.
func verifyForwardExchangeBlocked(intent forwardCutoverIntent, ownership OwnershipRecord, tx Transaction,
	gate Activation, snapshot HostSnapshot) error {
	if err := intent.bind(ownership, tx, intent.Stage); err != nil {
		return err
	}
	if tx.Phase != forwardRecoveryExchangePhase || tx.GateState != "blocked" || gate.State != "blocked" ||
		!matchingActivation(gate, tx, ownership.InstallID) || gate.BootID == "" ||
		snapshot.BootID == "" || snapshot.Unit.UnitFileState != "disabled" ||
		validateStoppedObservation(snapshot) != nil {
		return errors.New("forward_recovery_exchange_not_blocked")
	}
	return nil
}
