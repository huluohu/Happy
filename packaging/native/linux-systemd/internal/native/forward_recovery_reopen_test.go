package native

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path"
	"slices"
	"strings"
	"testing"
)

// This fixture uses production ownership reads instead of the transition
// host's retained simulation view.
type exchangedAdviceFixture struct {
	*forwardRecoveryFixtureHost
	verify func(context.Context, Owner, string) error
}

func (h exchangedAdviceFixture) ReadOwned(_ context.Context, p Paths, o Owner) (OwnedReader, error) {
	fresh := *h.fs
	fresh.anchors = map[string]ObjectIdentity{}
	return readOwnedFS(&fresh, p, o)
}

func (h exchangedAdviceFixture) verifyExchangedRecoveryForReconcile(ctx context.Context, owner Owner, id string) error {
	return h.verify(ctx, owner, id)
}

func TestExchangedForwardRecoveryReopensOnlyThePinnedApplicationTree(t *testing.T) {
	ctx := context.Background()
	h, _, next, _ := forwardTransitionFixture(t)
	h.fail, h.unknown = ManagerStart, true
	up, err := Upgrade(ctx, h, next)
	if !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("expected uncertain candidate startup: %+v %v", up, err)
	}
	h.fail, h.unknown, h.actions = "", false, nil
	o := goodOwner()
	base, err := h.OpenOwned(ctx, ProductionPaths(), o, ExistingInstall)
	if err != nil {
		t.Fatal(err)
	}
	c := base.(*ownedCustody)
	if _, _, err := lockStopped(ctx, h, c); err != nil {
		t.Fatal(err)
	}
	tx := pendingTx(t, h.transitionHost)
	stage, err := stageForwardRecoveryApplication(ctx, c, tx)
	if err != nil {
		t.Fatal(err)
	}
	staging := path.Join(c.paths.Control, "upgrade-recovery", tx.ID, "application")
	// The fake file model assigns UIDs by the physical role, so simulate its
	// known service-ownership handoff when auditing the private sibling.
	asServiceTree := func(f *fakeFS, root string) (ObjectIdentity, TreeInventory, error) {
		i, err := f.Stat(root)
		if err != nil {
			return i, TreeInventory{}, err
		}
		tree, err := inventory(f, root, Owner{})
		if err != nil {
			return i, tree, err
		}
		i.UID, i.GID = o.UID, o.GID
		for n := range tree.Entries {
			tree.Entries[n].UID, tree.Entries[n].GID = o.UID, o.GID
		}
		pin := sha256.New()
		if err = writeEntries(pin, tree.Entries); err != nil {
			return i, tree, err
		}
		tree.SHA256 = hex.EncodeToString(pin.Sum(nil))
		return i, tree, nil
	}
	preparedID, prepared, err := asServiceTree(h.fs, staging)
	if err != nil {
		t.Fatal(err)
	}
	failed, err := c.InventoryData()
	if err != nil {
		t.Fatal(err)
	}
	failedID, err := h.fs.Stat(c.paths.Data)
	if err != nil {
		t.Fatal(err)
	}
	intent, err := newForwardCutoverIntent(c.ownership, tx, stage, failedID, preparedID, failed, prepared)
	if err != nil {
		t.Fatal(err)
	}
	if err = persistForwardCutoverIntent(c, intent); err != nil {
		t.Fatal(err)
	}
	tx.Phase, tx.GateState = forwardRecoveryExchangePhase, "blocked"
	if err = writeRecord(c, "transaction.json", tx); err != nil {
		t.Fatal(err)
	}
	if err = setGate(c, &tx, c.ownership.InstallID, h.snap.BootID, "blocked"); err != nil {
		t.Fatal(err)
	}
	before, err := c.ReadRecord("ownership.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = c.Close(); err != nil {
		t.Fatal(err)
	}
	for _, obsolete := range []SettlementAction{StartSelected, RestoreOldSelection, LeaveStopped} {
		if _, e := Settle(ctx, h, SettleRequest{TransactionID: tx.ID, Action: obsolete}); e == nil ||
			!strings.Contains(e.Error(), "explicit_forward_recovery_required") || len(h.actions) != 0 {
			t.Fatalf("ordinary action %s could interfere with recovery: %v %v", obsolete, e, h.actions)
		}
	}
	advice, err := Reconcile(ctx, h, tx.ID)
	if err != nil || !slices.Equal(advice.AllowedActions, []SettlementAction{RestoreVerifiedApplication}) || len(h.actions) != 0 {
		t.Fatalf("only the transaction-bound recovery action should be offered: %+v %v", advice, err)
	}
	// Model a process loss after the kernel's independently tested atomic
	// exchange but before the ownership record was committed. Paths are
	// private fake-host directories, not the fixture's machine paths.
	active, retained := path.Join(h.fs.root, c.paths.Data), path.Join(h.fs.root, staging)
	swap := path.Join(h.fs.root, "temporary-exchange-model")
	for _, pair := range [][2]string{{active, swap}, {retained, active}, {swap, retained}} {
		if err = os.Rename(pair[0], pair[1]); err != nil {
			t.Fatal(err)
		}
	}
	h.snap.BootID = "post-exchange-reboot"
	observer := func() (HostSnapshot, error) {
		var receipt InstallationReceipt
		raw, err := os.ReadFile(path.Join(h.fs.root, c.paths.Control, "receipt.json"))
		if err != nil {
			return h.snap, err
		}
		if err := decodeClosed(raw, transactionLimit, &receipt); err != nil {
			return h.snap, err
		}
		var active Transaction
		raw, err = os.ReadFile(path.Join(h.fs.root, c.paths.Control, "transaction.json"))
		hasTx := err == nil
		if hasTx {
			if err := decodeClosed(raw, transactionLimit, &active); err != nil {
				return h.snap, err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return h.snap, err
		}
		expected := receipt.UnitSHA256
		if hasTx && active.Owner == o && active.NewUnitSHA256 != "" {
			expected = active.NewUnitSHA256
		}
		raw, err = os.ReadFile(path.Join(h.fs.root, c.paths.Unit))
		if err != nil {
			return h.snap, err
		}
		if !managerOwnsUnitContent(digest(raw), expected, hasTx, active.OldUnitSHA256) {
			return h.snap, errors.New("unit_content_not_owned")
		}
		return h.snap, nil
	}
	probe := func(wrongRetained bool) exchangedAdviceFixture {
		return exchangedAdviceFixture{h, func(_ context.Context, owner Owner, id string) error {
			fresh := *h.fs
			fresh.anchors = map[string]ObjectIdentity{}
			cold, err := inspectExchangedForwardRecoveryFS(&fresh, c.paths, owner, id, observer,
				func() (ObjectIdentity, TreeInventory, error) {
					id, inv, err := asServiceTree(&fresh, staging)
					if wrongRetained {
						id.Inode++
					}
					return id, inv, err
				}, false)
			if err != nil {
				return err
			}
			return cold.Close()
		}}
	}
	ownedPaths := []string{
		path.Join(c.paths.Control, "ownership.json"),
		path.Join(c.paths.Control, "receipt.json"),
		path.Join(c.paths.Control, "transaction.json"),
		path.Join(c.paths.Control, forwardCutoverIntentName(tx.ID)),
		c.paths.Unit, c.paths.Activation,
		path.Join(c.paths.Data, "state.json"), path.Join(staging, "state.json"),
	}
	observedRecords := make(map[string][]byte, len(ownedPaths))
	for _, n := range ownedPaths {
		b, err := os.ReadFile(path.Join(h.fs.root, n))
		if err != nil {
			t.Fatal(err)
		}
		observedRecords[n] = b
	}
	for _, rejected := range []struct {
		host exchangedAdviceFixture
		id   string
	}{
		{probe(true), tx.ID}, {probe(false), strings.Repeat("a", len(tx.ID))},
	} {
		advice, err := Reconcile(ctx, rejected.host, rejected.id)
		if err == nil || len(advice.AllowedActions) != 0 {
			t.Fatalf("unverified recovery layout gained advice: %+v %v", advice, err)
		}
	}
	afterExchange, err := Reconcile(ctx, probe(false), tx.ID)
	if err != nil || !slices.Equal(afterExchange.AllowedActions, []SettlementAction{RestoreVerifiedApplication}) ||
		afterExchange.TransactionID != tx.ID || afterExchange.ManagementReady || len(h.actions) != 0 {
		t.Fatalf("interrupted exchange must advise only the recovery action: %+v %v", afterExchange, err)
	}
	for _, n := range ownedPaths {
		b, err := os.ReadFile(path.Join(h.fs.root, n))
		if err != nil || !bytes.Equal(b, observedRecords[n]) {
			t.Fatalf("diagnosis changed record or data %s: %v", n, err)
		}
	}
	unitName := path.Join(h.fs.root, c.paths.Unit)
	verifiedUnit, err := os.ReadFile(unitName)
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"foreign-unit", "wrong-retained", "exact-after-reboot"} {
		wrong := scenario != "exact-after-reboot"
		if scenario == "foreign-unit" {
			if err = os.WriteFile(unitName, []byte("not either reviewed unit"), 0644); err != nil {
				t.Fatal(err)
			}
		}
		fresh := *h.fs
		fresh.anchors = map[string]ObjectIdentity{}
		cold, err := openExchangedForwardRecoveryFS(&fresh, c.paths, o, tx.ID, observer,
			func() (ObjectIdentity, TreeInventory, error) {
				id, inv, err := asServiceTree(&fresh, staging)
				if scenario == "wrong-retained" {
					id.Inode++
				}
				return id, inv, err
			})
		if wrong {
			if err == nil {
				cold.Close()
				t.Fatal("wrong retained directory permitted recovery custody")
			}
			got, readErr := os.ReadFile(path.Join(fresh.root, c.paths.Control, "ownership.json"))
			if readErr != nil || !bytes.Equal(got, before) {
				t.Fatalf("refused reopen changed ownership bytes: %v", readErr)
			}
			if scenario == "foreign-unit" {
				if err = os.WriteFile(unitName, verifiedUnit, 0644); err != nil {
					t.Fatal(err)
				}
			}
			continue
		}
		if err != nil {
			t.Fatalf("verified exchanged application did not reopen: %v", err)
		}
		got, err := cold.InventoryData()
		if err != nil || got.SHA256 != prepared.SHA256 || cold.state == nil || len(h.actions) != 0 {
			cold.Close()
			t.Fatalf("exchange stale or operation touched manager: %v %v", err, h.actions)
		}
		selection, err := restoreVerifiedForwardUnit(ctx, h, cold, tx, intent)
		if err != nil || selection.Release != tx.OldRelease || selection.UnitSHA256 != tx.OldUnitSHA256 ||
			!slices.Equal(h.actions, []ManagerAction{ManagerReload}) {
			t.Fatalf("old unit not restored under the blocked gate: %+v %v %v", selection, err, h.actions)
		}
		snapshot, err := h.Observe(ctx)
		if err != nil {
			t.Fatal(err)
		}
		history, selected, activation, err := buildForwardRecoveryHandoff(cold.ownership, tx, intent, selection, snapshot)
		if err != nil || !history.CandidateMayHaveRun || history.SelectedRelease != tx.NewRelease ||
			history.TerminalStatus != "forward_recovery_handed_off" || selected.ID == tx.ID ||
			selected.SelectedRelease != tx.OldRelease || selected.CandidateMayHaveRun ||
			selected.DesiredBoot || activation.State != "selected" || activation.CandidateMayHaveRun ||
			validateEstablishedActivation(selection, activation, selected) != nil {
			t.Fatalf("recovery handoff did not preserve failed candidate history or a stopped old selection: %+v %+v %+v %v",
				history, selected, activation, err)
		}
		_, retry, _, err := buildForwardRecoveryHandoff(cold.ownership, tx, intent, selection, snapshot)
		if err != nil || retry.ID != selected.ID {
			t.Fatalf("lost handoff receipt generated a different selected transaction: %+v %v", retry, err)
		}
		var stillBlocked Activation
		var receipt InstallationReceipt
		if readRecord(cold, "activation.json", &stillBlocked) != nil || stillBlocked.State != "blocked" ||
			readRecord(cold, "receipt.json", &receipt) != nil || receipt.Release != tx.NewRelease {
			t.Fatal("unit preparation published executable or selection authority")
		}
		handoff := forwardRecoveryHandoff{Format: forwardRecoveryHandoffFormat, History: history, Selected: selected,
			Receipt: selection, Gate: activation}
		fresh.fail, fresh.failPath = "rename", cold.paths.Activation
		if err := publishForwardRecoveryHandoff(ctx, cold, intent, handoff); err == nil {
			t.Fatal("expected lost publication before the selected gate")
		}
		var interruptedReceipt InstallationReceipt
		if err := readRecord(cold, "receipt.json", &interruptedReceipt); err != nil || interruptedReceipt != selection {
			t.Fatalf("old unit lost ownership before the selected activation could be written: %+v %v", interruptedReceipt, err)
		}
		if _, err := observer(); err != nil {
			t.Fatalf("interrupted handoff cannot be reopened by the manager: %v", err)
		}
		var interrupted Activation
		if e := readRecord(cold, "activation.json", &interrupted); e != nil || interrupted.State != "blocked" {
			t.Fatalf("interrupted handoff became executable: %+v %v", interrupted, e)
		}
		fresh.fail, fresh.failPath = "", ""
		if err := cold.Close(); err != nil {
			t.Fatal(err)
		}
		actionHost := &forwardHandoffActionHost{forwardRecoveryFixtureHost: h,
			open: func() (Custody, error) {
				disk := fresh
				disk.anchors = map[string]ObjectIdentity{}
				return openOwnedFS(&disk, c.paths, o, ExistingInstall, observer)
			},
			retained: func(want forwardCutoverIntent) error {
				id, tree, err := asServiceTree(&fresh, staging)
				if err != nil || !sameObject(id, want.FailedDataIdentity) || tree.SHA256 != want.FailedInventorySHA256 {
					return ErrUnavailable
				}
				return nil
			}}
		for repeat := 0; repeat < 2; repeat++ {
			out, err := Settle(ctx, actionHost, SettleRequest{TransactionID: tx.ID, Action: RestoreVerifiedApplication})
			if err != nil || out.Status != "restored_application_stopped" || out.ManagementReady || out.BootEnabled {
				t.Fatalf("explicit retry did not settle stopped: %+v %v", out, err)
			}
		}
		readback, err := actionHost.open()
		if err != nil {
			t.Fatal(err)
		}
		cold = readback.(*ownedCustody)
		gotReceipt, gotGate, gotRelease, err := established(cold, o)
		if err != nil || gotReceipt != selection || gotGate != activation ||
			releaseIdentity(gotRelease) != tx.OldRelease || !slices.Equal(h.actions, []ManagerAction{ManagerReload}) {
			t.Fatalf("recovered predecessor did not remain selected/stopped: %+v %+v %v %v", gotReceipt, gotGate, err, h.actions)
		}
		var original Transaction
		if err = readRecord(cold, path.Join("transactions", tx.ID+".json"), &original); err != nil ||
			!original.CandidateMayHaveRun || original.SelectedRelease != tx.NewRelease ||
			original.TerminalStatus != forwardRecoveryHandedOff {
			t.Fatalf("original failed candidate history was changed: %+v %v", original, err)
		}
		if err = cold.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

type forwardHandoffActionHost struct {
	*forwardRecoveryFixtureHost
	open     func() (Custody, error)
	prepare  func(*ownedCustody, Transaction) (forwardCutoverIntent, error)
	exchange func(*ownedCustody, Transaction, forwardCutoverIntent) error
	retained func(forwardCutoverIntent) error
}

func (h *forwardHandoffActionHost) OpenOwned(context.Context, Paths, Owner, Purpose) (Custody, error) {
	return h.open()
}
func (h *forwardHandoffActionHost) prepareExplicitForwardRecovery(_ context.Context, c *ownedCustody, tx Transaction) (forwardCutoverIntent, error) {
	if h.prepare != nil {
		return h.prepare(c, tx)
	}
	return forwardCutoverIntent{}, errors.New("resume must not build another stage")
}
func (h *forwardHandoffActionHost) exchangeExplicitForwardRecovery(_ context.Context, c *ownedCustody, tx Transaction, intent forwardCutoverIntent) error {
	if h.exchange != nil {
		return h.exchange(c, tx, intent)
	}
	return errors.New("resume must not exchange again")
}
func (*forwardHandoffActionHost) reopenManagedForwardRecovery(context.Context, Owner, string) (*ownedCustody, error) {
	return nil, errors.New("after rebind, ordinary ownership must open")
}
func (h *forwardHandoffActionHost) verifyRetainedForwardRecovery(_ context.Context, _ *ownedCustody, i forwardCutoverIntent) error {
	return h.retained(i)
}

func TestExplicitForwardRecoveryKeepsFailedBytesAndSelectsOldStopped(t *testing.T) {
	ctx := context.Background()
	h, old, next, original := forwardTransitionFixture(t)
	paths := ProductionPaths()
	active := path.Join(h.fs.root, paths.Data, "state.json")
	failed := []byte(`{"synthetic":"changed before startup confirmation"}`)
	h.onAction = func(a ManagerAction) {
		if a == ManagerStart {
			if err := os.WriteFile(active, failed, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	h.fail, h.unknown = ManagerStart, true
	up, err := Upgrade(ctx, h, next)
	if !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("uncertain candidate start expected: %+v %v", up, err)
	}
	h.fail, h.unknown, h.onAction, h.actions = "", false, nil, nil
	o := goodOwner()
	staged := path.Join(paths.Control, "upgrade-recovery", up.TransactionID, "application")
	backend := &forwardHandoffActionHost{forwardRecoveryFixtureHost: h}
	backend.open = func() (Custody, error) {
		f := *h.fs
		f.anchors = map[string]ObjectIdentity{}
		return openOwnedFS(&f, paths, o, ExistingInstall, func() (HostSnapshot, error) { return h.snap, nil })
	}
	asService := func() (ObjectIdentity, TreeInventory, error) {
		i, err := h.fs.Stat(staged)
		if err != nil {
			return i, TreeInventory{}, err
		}
		tree, err := inventory(h.fs, staged, Owner{})
		if err != nil {
			return i, tree, err
		}
		i.UID, i.GID = o.UID, o.GID
		for n := range tree.Entries {
			tree.Entries[n].UID, tree.Entries[n].GID = o.UID, o.GID
		}
		pin := sha256.New()
		if err := writeEntries(pin, tree.Entries); err != nil {
			return i, tree, err
		}
		tree.SHA256 = hex.EncodeToString(pin.Sum(nil))
		return i, tree, nil
	}
	backend.prepare = func(c *ownedCustody, tx Transaction) (forwardCutoverIntent, error) {
		s, err := stageForwardRecoveryApplication(ctx, c, tx)
		if err != nil {
			return forwardCutoverIntent{}, err
		}
		a, ai, err := asService()
		if err != nil {
			return forwardCutoverIntent{}, err
		}
		b, err := c.fs.Stat(paths.Data)
		if err != nil {
			return forwardCutoverIntent{}, err
		}
		bi, err := c.InventoryData()
		if err != nil {
			return forwardCutoverIntent{}, err
		}
		intent, err := newForwardCutoverIntent(c.ownership, tx, s, b, a, bi, ai)
		if err != nil {
			return intent, err
		}
		return intent, persistForwardCutoverIntent(c, intent)
	}
	backend.exchange = func(c *ownedCustody, tx Transaction, i forwardCutoverIntent) error {
		var gate Activation
		if err := readRecord(c, "activation.json", &gate); err != nil {
			return err
		}
		if err := verifyForwardExchangePermit(i, c.ownership, tx, gate, h.snap); err != nil {
			return err
		}
		// The real syscall and lock transition are tested separately. Model
		// the post-exchange view using only this owned fixture's directories.
		a, b, temp := path.Join(h.fs.root, paths.Data), path.Join(h.fs.root, staged), path.Join(h.fs.root, "exchange-fixture")
		for _, pair := range [][2]string{{a, temp}, {b, a}, {temp, b}} {
			if err := os.Rename(pair[0], pair[1]); err != nil {
				return err
			}
		}
		if err := c.state.Close(); err != nil {
			return err
		}
		c.fs.Anchor(paths.Data, i.PreparedDataIdentity)
		if _, err := c.LockExistingState(); err != nil {
			return err
		}
		next, err := i.rebindRestoredDataClaim(c.ownership, i.PreparedDataIdentity, i.FailedDataIdentity)
		if err != nil {
			return err
		}
		c.ownership = next
		return c.persistOwnership(true)
	}
	backend.retained = func(i forwardCutoverIntent) error {
		id, tree, err := asService()
		if err != nil || !sameObject(id, i.FailedDataIdentity) || tree.SHA256 != i.FailedInventorySHA256 {
			return ErrUnavailable
		}
		return nil
	}

	result, err := Settle(ctx, backend, SettleRequest{TransactionID: up.TransactionID, Action: RestoreVerifiedApplication})
	if err != nil || result.Status != "restored_application_stopped" || result.ManagementReady ||
		result.BootEnabled || !slices.Equal(h.actions, []ManagerAction{ManagerReload}) {
		t.Fatalf("complete recovery did not end stopped on the predecessor: %+v %v %v", result, err, h.actions)
	}
	for file, want := range map[string][]byte{active: original, path.Join(h.fs.root, staged, "state.json"): failed} {
		got, err := os.ReadFile(file)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("unexpected bytes for %s: %v", file, err)
		}
	}
	done, err := backend.open()
	if err != nil {
		t.Fatal(err)
	}
	receipt, gate, release, err := established(done, o)
	if err != nil || receipt.Release.ID != old.Manifest.ReleaseID || release.ID != old.Manifest.ReleaseID ||
		gate.State != "selected" || gate.CandidateMayHaveRun {
		_ = done.Close()
		t.Fatalf("recovered installation is not ready for an ordinary later start: %+v %+v %v", receipt, gate, err)
	}
	if err := done.Close(); err != nil {
		t.Fatal(err)
	}
	manualStart, err := Start(ctx, backend, false)
	if err != nil || !manualStart.ManagementReady || manualStart.BootEnabled ||
		!slices.Equal(h.actions, []ManagerAction{ManagerReload, ManagerStart}) {
		t.Fatalf("ordinary explicit predecessor start after recovery failed: %+v %v %v", manualStart, err, h.actions)
	}
}
