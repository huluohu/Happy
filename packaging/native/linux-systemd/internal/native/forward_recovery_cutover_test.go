package native

import (
	"bytes"
	"path"
	"reflect"
	"strings"
	"testing"
)

func TestForwardCutoverIntentPinsBothDataTreesWithoutAdoptingAnotherTransaction(t *testing.T) {
	const id = "upgrade-owned"
	o := Owner{Name: "happy", UID: 1001, GID: 1001}
	oldManifest := strings.Repeat("a", 64)
	newManifest := strings.Repeat("b", 64)
	original := strings.Repeat("c", 64)
	copy := strings.Repeat("d", 64)
	receipt := strings.Repeat("e", 64)
	tx := Transaction{ID: id, Operation: "upgrade", CandidateMayHaveRun: true, Owner: o,
		OldRelease:             ReleaseIdentity{ID: "old", ManifestSHA256: oldManifest},
		NewRelease:             ReleaseIdentity{ID: "new", ManifestSHA256: newManifest},
		StoppedInventorySHA256: original}
	tx.SelectedRelease = tx.NewRelease
	install := OwnershipRecord{Format: "happy-ownership-v1", InstallID: "test-install", Owner: o, Paths: ProductionPaths()}
	stage := forwardRecoveryStage{Format: "happy-forward-recovery-stage-v1", InstallID: install.InstallID,
		TransactionID: id, BackupInventorySHA256: original, BackupMetadataSHA256: receipt,
		StagedInventorySHA256: copy, OldReleaseManifestSHA: oldManifest, NewReleaseManifestSHA: newManifest}
	live := ObjectIdentity{Kind: "directory", UID: o.UID, GID: o.GID, Mode: 0700, Device: 10, Inode: 20}
	ready := live
	ready.Inode++
	intent := forwardCutoverIntent{Format: "happy-forward-recovery-exchange-v1",
		Stage: stage, Owner: o, FailedDataIdentity: live, PreparedDataIdentity: ready,
		FailedInventorySHA256: strings.Repeat("f", 64), PreparedInventorySHA256: strings.Repeat("1", 64)}
	tree := func(directory ObjectIdentity, sha string) TreeInventory {
		return TreeInventory{EntryCount: 2, SHA256: sha, Entries: []TreeEntry{
			{Name: "", Kind: "directory", UID: directory.UID, GID: directory.GID, Mode: directory.Mode,
				Device: directory.Device, Inode: directory.Inode, Size: directory.Size},
			{Name: "state.json.lock", Kind: "file", UID: directory.UID, GID: directory.GID, Mode: 0600,
				Device: directory.Device, Inode: directory.Inode + 99, SHA256: strings.Repeat("3", 64)},
		}}
	}
	obtained, err := newForwardCutoverIntent(install, tx, stage, live, ready,
		tree(live, intent.FailedInventorySHA256), tree(ready, intent.PreparedInventorySHA256))
	if err != nil || obtained != intent {
		t.Fatalf("verified inventory roots did not create the exact ownership intent: %+v %v", obtained, err)
	}
	wrong := tree(ready, intent.PreparedInventorySHA256)
	wrong.Entries[1].Device++
	if _, e := newForwardCutoverIntent(install, tx, stage, live, ready,
		tree(live, intent.FailedInventorySHA256), wrong); e == nil {
		t.Fatal("cross-device lock accepted for prepared application selection")
	}
	snapshot := stoppedSnapshot()
	snapshot.Unit.UnitFileState = "disabled"
	snapshot.BootID = "owned-boot"
	tx.Phase, tx.GateState = forwardRecoveryExchangePhase, "blocked"
	blocked := activationFor(tx, install.InstallID, snapshot.BootID, "blocked")
	if err := verifyForwardExchangePermit(intent, install, tx, blocked, snapshot); err != nil {
		t.Fatalf("explicit stopped blocked intent rejected: %v", err)
	}
	publicStart := blocked
	publicStart.State = "start-authorized"
	if err := verifyForwardExchangePermit(intent, install, tx, publicStart, snapshot); err == nil {
		t.Fatal("an executable gate authorized exchanging application data")
	}
	badTx := tx
	badTx.Phase = "start_intent"
	if err := verifyForwardExchangePermit(intent, install, badTx, blocked, snapshot); err == nil {
		t.Fatal("a non-recovery transaction phase authorized exchanging application data")
	}
	name := forwardCutoverIntentName(id)
	if err := validateRecord(name, mustJSON(intent)); err != nil {
		t.Fatalf("closed intent invalid: %v", err)
	}
	if err := intent.bind(install, tx, stage); err != nil {
		t.Fatalf("exact pending transaction refused: %v", err)
	}
	for _, check := range []func() error{
		func() error { return validateRecord(forwardCutoverIntentName("different"), mustJSON(intent)) },
		func() error {
			bad := intent
			bad.PreparedDataIdentity.Device++
			return validateRecord(name, mustJSON(bad))
		},
		func() error {
			bad := intent
			bad.PreparedDataIdentity = live
			return validateRecord(name, mustJSON(bad))
		},
		func() error {
			bad := intent
			bad.PreparedDataIdentity.UID = 0
			return validateRecord(name, mustJSON(bad))
		},
		func() error {
			bad := intent
			bad.PreparedInventorySHA256 = bad.FailedInventorySHA256
			return validateRecord(name, mustJSON(bad))
		},
		func() error {
			bad := tx
			bad.NewRelease.ManifestSHA256 = copy
			bad.SelectedRelease = bad.NewRelease
			return intent.bind(install, bad, stage)
		},
		func() error {
			bad := tx
			bad.CandidateMayHaveRun = false
			return intent.bind(install, bad, stage)
		},
		func() error {
			bad := stage
			bad.BackupInventorySHA256 = copy
			return intent.bind(install, tx, bad)
		},
	} {
		if err := check(); err == nil {
			t.Fatal("mismatched recovery cutover intent was accepted")
		}
	}
	retained := ResourceClaim{Path: ProductionPaths().Control, Observed: true, Intent: true, Identity: ObjectIdentity{Inode: 2}}
	install.Resources = []ResourceClaim{retained, {Path: ProductionPaths().Data, Observed: true, Intent: true, Identity: live}}
	newOwner, err := intent.rebindRestoredDataClaim(install, ready, live)
	if err != nil || !reflect.DeepEqual(newOwner.Resources, []ResourceClaim{retained, {Path: ProductionPaths().Data, Observed: true, Intent: true, Identity: ready}}) ||
		install.Resources[1].Identity != live {
		t.Fatalf("cutover should update only the verified data claim: %#v %v", newOwner, err)
	}
	if same, err := intent.rebindRestoredDataClaim(newOwner, ready, live); err != nil || !reflect.DeepEqual(same, newOwner) {
		t.Fatalf("retry should keep the exact data claim: %#v %v", same, err)
	}
	if _, err := intent.rebindRestoredDataClaim(install, live, ready); err == nil {
		t.Fatal("an exchange that has not happened cannot authorize a new data claim")
	}
	if swapped, err := intent.exchangeState(live, ready); err != nil || swapped {
		t.Fatalf("original layout: already swapped %t %v", swapped, err)
	}
	if swapped, err := intent.exchangeState(ready, live); err != nil || !swapped {
		t.Fatalf("reconciled layout: already swapped %t %v", swapped, err)
	}
	stale := live
	stale.Inode += 3
	if _, err := intent.exchangeState(ready, stale); err == nil {
		t.Fatal("unrecognized mixed layout permitted another exchange")
	}
	c, f := testCustody(t)
	c.ownership = install
	c.observe = func() (HostSnapshot, error) {
		s := stoppedSnapshot()
		s.Unit.UnitFileState = "disabled"
		return s, nil
	}
	if err := persistForwardCutoverIntent(c, intent); err == nil {
		t.Fatal("cutover intent was stored without stopped and locked application custody")
	}
	putTest(t, f, path.Join(c.paths.Data, "state.json.lock"), nil, 0600)
	lease, err := c.LockExistingState()
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	if err := f.Mkdir(path.Join(c.paths.Control, "upgrade-recovery"), 0700, Owner{}); err != nil {
		t.Fatal(err)
	}
	if err := persistForwardCutoverIntent(c, intent); err != nil {
		t.Fatal(err)
	}
	if err := persistForwardCutoverIntent(c, intent); err != nil {
		t.Fatalf("lost write receipt should recover the exact recorded intent: %v", err)
	}
	conflict := intent
	conflict.PreparedInventorySHA256 = strings.Repeat("2", 64)
	if err := persistForwardCutoverIntent(c, conflict); err == nil {
		t.Fatal("changed plan was allowed to replace an existing recovery intent")
	}
	got, err := c.ReadRecord(name)
	if err != nil || !bytes.Equal(got, mustJSON(intent)) {
		t.Fatalf("original intent not retained after refused replacement: %v", err)
	}
}
