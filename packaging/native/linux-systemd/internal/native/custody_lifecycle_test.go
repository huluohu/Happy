package native

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path"
	"strings"
	"testing"
)

func emptyInstallationFS(t *testing.T) *fakeFS {
	t.Helper()
	f := newFakeFS(t)
	for _, n := range []string{"/opt/happy", "/var/lib/happy", "/var/lib/happy-native"} {
		p, e := f.resolve(n)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.RemoveAll(p); e != nil {
			t.Fatal(e)
		}
	}
	f.events = nil
	return f
}
func noMutations(t *testing.T, f *fakeFS) {
	t.Helper()
	for _, e := range f.events {
		for _, prefix := range []string{"create:", "mkdir:", "rename:", "remove:", "filesync:", "dirsync:"} {
			if strings.HasPrefix(e, prefix) {
				t.Fatalf("unexpected mutation: %s", e)
			}
		}
	}
}
func TestPreexistingRealTreesNeverAdopted(t *testing.T) {
	for _, target := range []string{"/var/lib/happy", "/var/lib/happy-native", "/opt/happy", "/etc/systemd/system/happy.service"} {
		for _, nonempty := range []bool{false, true} {
			t.Run(target+map[bool]string{false: "-empty", true: "-nonempty"}[nonempty], func(t *testing.T) {
				f := emptyInstallationFS(t)
				if strings.HasSuffix(target, ".service") {
					putTest(t, f, target, []byte("foreign"), 0644)
				} else {
					if e := f.Mkdir(target, 0700, Owner{}); e != nil {
						t.Fatal(e)
					}
					if nonempty {
						putTest(t, f, path.Join(target, "unknown"), []byte("not ours"), 0600)
					}
				}
				f.events = nil
				if c, e := openOwnedFS(f, ProductionPaths(), goodOwner(), NewInstall, nil); e == nil {
					c.Close()
					t.Fatal("adopted unknown path")
				}
				noMutations(t, f)
			})
		}
	}
}
func TestCustodyDurableOwnershipBeforeDescendants(t *testing.T) {
	f := emptyInstallationFS(t)
	c, e := openOwnedFS(f, ProductionPaths(), goodOwner(), NewInstall, nil)
	if e != nil {
		t.Fatal(e)
	}
	id := c.ownership.InstallID
	if len(id) != 32 {
		t.Fatal("install identity not generated")
	}
	before := false
	for _, event := range f.events {
		if event == "dirsync:/var/lib/happy-native" {
			before = true
		}
		if event == "create:/var/lib/happy-native/operation.lock" && !before {
			t.Fatal("resource created before durable journal")
		}
	}
	if _, e = f.Stat("/var/lib/happy/state.json.lock"); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("product lock created")
	}
	if _, e = openOwnedFS(f, ProductionPaths(), goodOwner(), ExistingInstall, nil); e == nil {
		t.Fatal("busy operation lock accepted")
	}
	c.Close()
	reopened, e := openOwnedFS(f, ProductionPaths(), goodOwner(), ExistingInstall, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	if reopened.ownership.InstallID != id {
		t.Fatal("install ID recycled")
	}
}
func TestCustodyOrphanAndIncompleteJournalsRefuse(t *testing.T) {
	for _, fault := range []string{"filesync", "rename", "dirsync"} {
		t.Run(fault, func(t *testing.T) {
			f := emptyInstallationFS(t)
			f.fail = fault
			if fault == "dirsync" {
				f.failPath = "happy-native"
			}
			if _, e := openOwnedFS(f, ProductionPaths(), goodOwner(), NewInstall, nil); e == nil {
				t.Fatal("fault accepted")
			}
			f.fail = ""
			f.events = nil
			if _, e := openOwnedFS(f, ProductionPaths(), goodOwner(), ExistingInstall, nil); e == nil {
				t.Fatal("orphan adopted")
			}
			noMutations(t, f)
		})
	}
}
func TestCustodyRejectsRealSymlinksAndHardlinks(t *testing.T) {
	for _, target := range []string{"/opt", "/opt/happy", "/opt/happy/releases", "/var", "/var/lib", "/var/lib/happy", "/var/lib/happy-native"} {
		t.Run(target, func(t *testing.T) {
			c, f := testCustody(t)
			p, e := f.resolve(target)
			if e != nil {
				t.Fatal(e)
			}
			if e = os.Rename(p, p+"-original"); e != nil {
				t.Fatal(e)
			}
			if e = os.Symlink(p+"-original", p); e != nil {
				t.Fatal(e)
			}
			if _, e = f.Stat(target); e == nil {
				t.Fatal("symlink component accepted")
			}
			c.Close()
		})
	}
	c, f := testCustody(t)
	putTest(t, f, "/var/lib/happy/state.json.lock", nil, 0600)
	if _, e := c.LockExistingState(); e != nil {
		t.Fatal(e)
	}
	putTest(t, f, "/var/lib/happy/a", []byte("x"), 0600)
	a, _ := f.resolve("/var/lib/happy/a")
	b, _ := f.resolve("/var/lib/happy/b")
	if e := os.Link(a, b); e != nil {
		t.Fatal(e)
	}
	if _, e := c.InventoryData(); e == nil {
		t.Fatal("hardlinked data accepted")
	}
}
func TestCustodyStageRehashesSameDescriptorContent(t *testing.T) {
	c, _ := testCustody(t)
	raw, _ := fixtureBundle(t, "amd64")
	b, e := verifyBytes(t, raw, hashBytes(raw))
	if e != nil {
		t.Fatal(e)
	}
	info, e := b.Archive.Stat()
	if e != nil {
		t.Fatal(e)
	}
	file, e := os.OpenFile(b.Archive.Name(), os.O_WRONLY, 0600)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = file.WriteAt([]byte{raw[20] ^ 1}, 20); e != nil {
		t.Fatal(e)
	}
	file.Close()
	if e = os.Chtimes(b.Archive.Name(), info.ModTime(), info.ModTime()); e != nil {
		t.Fatal(e)
	}
	if e = b.ValidateIdentity(); e != nil {
		t.Fatalf("test must preserve verifier snapshot: %v", e)
	}
	if _, e = c.Stage(b); e == nil {
		t.Fatal("snapshot substituted for cryptographic rehash")
	}
}
func TestBackupMetadataMustBeRehashed(t *testing.T) {
	c, f, inv := backupFixture(t)
	f.corrupt = "backups/tx-meta/metadata/receipt.json"
	if r, e := c.Backup("tx-meta", inv); e == nil || r.ID != "" {
		t.Fatal("metadata corruption published success")
	}
}
func TestBackupFinalDirsyncReportsUncertainty(t *testing.T) {
	c, f, inv := backupFixture(t)
	f.mutate = func(event string) {
		if event == "rename:/var/lib/happy-native/backups/tx-final/verified.json" {
			f.fail = "dirsync"
			f.failPath = "backups/tx-final"
			f.mutate = nil
		}
	}
	if r, e := c.Backup("tx-final", inv); e == nil || !strings.Contains(e.Error(), "durability_uncertain") || r.ID != "" {
		t.Fatalf("lost publication uncertainty: %+v %v", r, e)
	}
	if _, e := f.Stat("/var/lib/happy-native/backups/tx-final/verified.json"); e != nil {
		t.Fatal("uncertain visible evidence deleted")
	}
}
func TestCustodyReceiptOwnerBinding(t *testing.T) {
	c, _ := testCustody(t)
	r := InstallationReceipt{Format: "happy-installation-v1", InstallID: "other", Owner: goodOwner(), UnitSHA256: strings.Repeat("a", 64)}
	raw, _ := json.Marshal(r)
	if e := c.WriteRecord("receipt.json", raw); e == nil {
		t.Fatal("foreign receipt accepted")
	}
}
func TestCustodyArchiveTerminalPreservesHistory(t *testing.T) {
	c, f := testCustody(t)
	tx := Transaction{Format: "happy-transaction-v1", ID: "tx-terminal", Owner: c.owner, Attempts: []Attempt{}, TerminalStatus: "installed_stopped"}
	raw, _ := json.Marshal(tx)
	if e := c.WriteRecord("transaction.json", raw); e != nil {
		t.Fatal(e)
	}
	if e := c.ArchiveTerminal(tx); e != nil {
		t.Fatal(e)
	}
	saved, e := readBounded(f, "/var/lib/happy-native/transactions/tx-terminal.json", transactionLimit)
	if e != nil || string(saved) != string(raw) {
		t.Fatal("terminal history missing")
	}
	if _, e = f.Stat("/var/lib/happy-native/transaction.json"); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("pending pointer retained")
	}
}

func blockedGate(t *testing.T, c *ownedCustody, r InstallationReceipt) {
	t.Helper()
	a := Activation{Format: "happy-activation-v1", InstallID: c.ownership.InstallID, ReleaseID: r.Release.ID, BinarySHA256: r.Release.BinarySHA256, HelperSHA256: r.Release.HelperSHA256, ManifestSHA256: r.Release.ManifestSHA256, UnitSHA256: r.UnitSHA256, UID: c.owner.UID, GID: c.owner.GID, TransactionID: "tx-remove", State: "blocked"}
	raw, _ := json.Marshal(a)
	if e := c.WriteRecord("activation.json", raw); e != nil {
		t.Fatal(e)
	}
}
func installedReceipt(t *testing.T, c *ownedCustody) InstallationReceipt {
	t.Helper()
	raw, e := c.ReadRecord("receipt.json")
	if e != nil {
		t.Fatal(e)
	}
	var r InstallationReceipt
	if e = decodeClosed(raw, transactionLimit, &r); e != nil {
		t.Fatal(e)
	}
	return r
}
func TestCustodyUnitAndReleaseRemovalRetainsData(t *testing.T) {
	c, f, inv := backupFixture(t)
	r := installedReceipt(t, c)
	blockedGate(t, c, r)
	authorizeRemoval(t, c, r, "uninstall", false)
	release, e := c.verifyReleaseIdentity(r.Release)
	if e != nil {
		t.Fatal(e)
	}
	if e = c.RemoveUnit(r.UnitSHA256); e != nil {
		t.Fatal(e)
	}
	if e = c.RemoveRelease(release, "tx-remove"); e != nil {
		t.Fatal(e)
	}
	if _, e = f.Stat(release.Directory); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("registered release remains")
	}
	after, e := c.InventoryData()
	if e != nil || !sameInventory(inv, after) {
		t.Fatal("uninstall touched data")
	}
}
func TestCustodyUnknownReleaseMemberPreventsRemoval(t *testing.T) {
	c, f, _ := backupFixture(t)
	r := installedReceipt(t, c)
	blockedGate(t, c, r)
	authorizeRemoval(t, c, r, "uninstall", false)
	release, e := c.verifyReleaseIdentity(r.Release)
	if e != nil {
		t.Fatal(e)
	}
	putTest(t, f, path.Join(release.Directory, "foreign"), []byte("keep"), 0644)
	f.events = nil
	if e = c.RemoveRelease(release, "tx-remove"); e == nil {
		t.Fatal("unknown file deleted")
	}
	noMutations(t, f)
}
func TestCustodyUnitWriteBoundToTransaction(t *testing.T) {
	c, f, _ := backupFixture(t)
	r := installedReceipt(t, c)
	raw := []byte("replacement unit")
	tx := Transaction{Format: "happy-transaction-v1", ID: "tx-unit", Operation: "upgrade", Owner: c.owner, OldUnitSHA256: r.UnitSHA256, NewUnitSHA256: digest(raw), Attempts: []Attempt{}}
	record, _ := json.Marshal(tx)
	if e := c.WriteRecord("transaction.json", record); e != nil {
		t.Fatal(e)
	}
	if e := c.InstallUnit([]byte("foreign")); e == nil {
		t.Fatal("unbound unit accepted")
	}
	if e := c.InstallUnit(raw); e != nil {
		t.Fatal(e)
	}
	got, e := readBounded(f, c.paths.Unit, 64<<10)
	if e != nil || string(got) != string(raw) {
		t.Fatal("new unit not written")
	}
	tx.CandidateMayHaveRun = true
	record, _ = json.Marshal(tx)
	if e = c.WriteRecord("transaction.json", record); e != nil {
		t.Fatal(e)
	}
	if e = c.InstallUnit([]byte("known unit bytes")); e == nil {
		t.Fatal("old selection after may-have-run")
	}
}
func TestCustodyArchivedAndBackupRecordsAreReadableOnly(t *testing.T) {
	c, _, inv := backupFixture(t)
	if _, e := c.Backup("tx-read", inv); e != nil {
		t.Fatal(e)
	}
	raw, e := c.ReadRecord("backups/tx-read/verified.json")
	if e != nil {
		t.Fatal(e)
	}
	var r BackupReceipt
	if e = decodeClosed(raw, 16<<10, &r); e != nil || r.ID != "tx-read" {
		t.Fatal("backup receipt unreadable")
	}
	if e = c.WriteRecord("backups/tx-read/verified.json", raw); e == nil {
		t.Fatal("backup history overwritten")
	}
	for _, n := range []string{"../receipt.json", "backups/../verified.json", "transactions/../../receipt.json"} {
		if _, e = c.ReadRecord(n); e == nil {
			t.Fatal("record traversal")
		}
	}
}

func TestCustodyExecutableGateRequiresDurableExactTransaction(t *testing.T) {
	c, _ := testCustody(t)
	a := Activation{Format: "happy-activation-v1", InstallID: c.ownership.InstallID, ReleaseID: "release-1", BinarySHA256: strings.Repeat("a", 64), HelperSHA256: strings.Repeat("b", 64), ManifestSHA256: strings.Repeat("c", 64), UnitSHA256: strings.Repeat("d", 64), UID: c.owner.UID, GID: c.owner.GID, TransactionID: "tx-gate", BootID: "boot-1", State: "start-authorized", CandidateMayHaveRun: true}
	r := ReleaseIdentity{ID: a.ReleaseID, BinarySHA256: a.BinarySHA256, HelperSHA256: a.HelperSHA256, ManifestSHA256: a.ManifestSHA256}
	tx := Transaction{Format: "happy-transaction-v1", ID: a.TransactionID, Owner: c.owner, NewRelease: r, SelectedRelease: r, NewUnitSHA256: a.UnitSHA256, Attempts: []Attempt{}}
	raw, _ := json.Marshal(tx)
	if e := c.WriteRecord("transaction.json", raw); e != nil {
		t.Fatal(e)
	}
	gate, _ := json.Marshal(a)
	if e := c.WriteRecord("activation.json", gate); e == nil {
		t.Fatal("gate published before durable may-have-run")
	}
	tx.CandidateMayHaveRun = true
	raw, _ = json.Marshal(tx)
	if e := c.WriteRecord("transaction.json", raw); e != nil {
		t.Fatal(e)
	}
	a.UnitSHA256 = strings.Repeat("e", 64)
	gate, _ = json.Marshal(a)
	if e := c.WriteRecord("activation.json", gate); e == nil {
		t.Fatal("gate unit not bound to transaction")
	}
	a.UnitSHA256 = tx.NewUnitSHA256
	gate, _ = json.Marshal(a)
	if e := c.WriteRecord("activation.json", gate); e != nil {
		t.Fatal(e)
	}
}

func TestCustodyMayHaveRunCannotReselectJournalRelease(t *testing.T) {
	c, _ := testCustody(t)
	tx := Transaction{Format: "happy-transaction-v1", ID: "tx-frozen", Owner: c.owner, CandidateMayHaveRun: true, SelectedRelease: ReleaseIdentity{ID: "selected"}, NewRelease: ReleaseIdentity{ID: "selected"}, NewUnitSHA256: strings.Repeat("a", 64), Attempts: []Attempt{}}
	raw, _ := json.Marshal(tx)
	if e := c.WriteRecord("transaction.json", raw); e != nil {
		t.Fatal(e)
	}
	for _, edit := range []func(*Transaction){func(v *Transaction) { v.SelectedRelease.ID = "old" }, func(v *Transaction) { v.NewRelease.ID = "old" }, func(v *Transaction) { v.NewUnitSHA256 = strings.Repeat("b", 64) }} {
		next := tx
		edit(&next)
		raw, _ = json.Marshal(next)
		if e := c.WriteRecord("transaction.json", raw); e == nil {
			t.Fatal("may-have-run identities changed")
		}
	}
}

func authorizeRemoval(t *testing.T, c *ownedCustody, r InstallationReceipt, operation string, settlement bool) {
	t.Helper()
	tx := Transaction{Format: "happy-transaction-v1", ID: "tx-remove", Operation: operation, Owner: c.owner, SelectedRelease: r.Release, OldRelease: r.Release, OldUnitSHA256: r.UnitSHA256, Attempts: []Attempt{}}
	if settlement {
		if operation == "install" {
			tx.NewRelease = r.Release
			tx.NewUnitSHA256 = r.UnitSHA256
			tx.OldRelease = ReleaseIdentity{}
			tx.OldUnitSHA256 = ""
		}
		tx.Attempts = []Attempt{{ID: "attempt-remove", Action: FinishUninstall, Intent: "remove-release", ObservedOutcome: ""}}
	}
	raw, _ := json.Marshal(tx)
	if e := c.WriteRecord("transaction.json", raw); e != nil {
		t.Fatal(e)
	}
}
func TestCustodyExecutableGateReestablishesPrivateDurability(t *testing.T) {
	for _, fault := range []string{"dirsync", "filesync"} {
		t.Run(fault, func(t *testing.T) {
			c, f := testCustody(t)
			a := Activation{Format: "happy-activation-v1", InstallID: c.ownership.InstallID, ReleaseID: "release-1", BinarySHA256: strings.Repeat("a", 64), HelperSHA256: strings.Repeat("b", 64), ManifestSHA256: strings.Repeat("c", 64), UnitSHA256: strings.Repeat("d", 64), UID: c.owner.UID, GID: c.owner.GID, TransactionID: "tx-gate", BootID: "boot-1", State: "selected", CandidateMayHaveRun: true}
			selected, _ := json.Marshal(a)
			if e := c.WriteRecord("activation.json", selected); e != nil {
				t.Fatal(e)
			}
			r := ReleaseIdentity{ID: a.ReleaseID, BinarySHA256: a.BinarySHA256, HelperSHA256: a.HelperSHA256, ManifestSHA256: a.ManifestSHA256}
			tx := Transaction{Format: "happy-transaction-v1", ID: a.TransactionID, Owner: c.owner, NewRelease: r, SelectedRelease: r, NewUnitSHA256: a.UnitSHA256, CandidateMayHaveRun: true, Attempts: []Attempt{}}
			raw, _ := json.Marshal(tx)
			f.fail = "dirsync"
			f.failPath = c.paths.Control
			if e := c.WriteRecord("transaction.json", raw); e == nil || !strings.Contains(e.Error(), "durability_uncertain") {
				t.Fatalf("private write must be visible but uncertain: %v", e)
			}
			visible, e := c.ReadRecord("transaction.json")
			if e != nil || string(visible) != string(raw) {
				t.Fatal("uncertain private evidence missing")
			}
			f.fail = fault
			f.failPath = c.paths.Control
			f.events = nil
			a.State = "start-authorized"
			gate, _ := json.Marshal(a)
			if e = c.WriteRecord("activation.json", gate); e == nil {
				t.Fatal("gate published without restoring private durability")
			}
			unchanged, e := c.ReadRecord("activation.json")
			if e != nil || string(unchanged) != string(selected) {
				t.Fatal("failed private sync changed public gate")
			}
			f.fail = ""
			f.events = nil
			if e = c.WriteRecord("activation.json", gate); e != nil {
				t.Fatal(e)
			}
			published, e := c.ReadRecord("activation.json")
			if e != nil || string(published) != string(gate) {
				t.Fatal("durable authorization not published")
			}
			fileSynced, dirSynced := false, false
			for _, event := range f.events {
				if strings.HasPrefix(event, "filesync:") && strings.HasSuffix(event, "/transaction.json") {
					fileSynced = true
				}
				if event == "dirsync:"+c.paths.Control && fileSynced {
					dirSynced = true
				}
				if strings.HasPrefix(event, "create:/opt/happy/.pending-") && !dirSynced {
					t.Fatal("public mutation preceded exact private file and directory sync")
				}
			}
			if !fileSynced || !dirSynced {
				t.Fatal("private authorization durability not established")
			}
		})
	}
}

func TestCustodyInstallDurabilityRefusesOutsideExactInitialScope(t *testing.T) {
	for _, mode := range []string{"wrong-release", "wrong-unit", "upgrade", "may-have-run", "closed-custody", "enabled", "product-data", "unit-hardlink", "unit-mode"} {
		t.Run(mode, func(t *testing.T) {
			base, _, bundle := installHost(t)
			f := emptyInstallationFS(t)
			h := &initialTransitionHost{&transitionHost{taskHost: base, fs: f}}
			p := ProductionPaths()
			published := false
			f.mutate = func(event string) {
				if event == "rename:"+p.Unit {
					published = true
				}
				if published && event == "dirsync:"+path.Dir(p.Unit) {
					f.fail = "dirsync"
					f.failPath = path.Dir(p.Unit)
				}
			}
			first, e := Install(context.Background(), h, InstallRequest{Bundle: bundle, ServiceUser: "happy"})
			if !errors.Is(e, ErrOutcomeUnknown) || first.TransactionID == "" {
				t.Fatal(first, e)
			}
			f.mutate = nil
			f.fail = ""
			f.failPath = ""
			c, e := openInitialSettlementFS(f, p, goodOwner(), first.TransactionID, func() (HostSnapshot, error) { return h.snap, nil })
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			r := bundleRelease(bundle)
			unit, e := RenderUnit(r, goodOwner())
			if e != nil {
				t.Fatal(e)
			}
			hash := digest(unit)
			switch mode {
			case "wrong-release":
				r.ID = "other-release"
			case "wrong-unit":
				hash = strings.Repeat("f", 64)
			case "upgrade", "may-have-run":
				var tx Transaction
				if e = readRecord(c, "transaction.json", &tx); e != nil {
					t.Fatal(e)
				}
				if mode == "upgrade" {
					tx.Operation = "upgrade"
				} else {
					tx.CandidateMayHaveRun = true
				}
				if e = os.WriteFile(f.root+p.Control+"/transaction.json", mustJSON(tx), 0600); e != nil {
					t.Fatal(e)
				}
			case "closed-custody":
				if e = c.Close(); e != nil {
					t.Fatal(e)
				}
			case "enabled":
				h.snap.Unit.UnitFileState = "enabled"
			case "product-data":
				putTest(t, f, p.Data+"/state.json", []byte("foreign state"), 0600)
			case "unit-hardlink":
				if e = os.Link(f.root+p.Unit, f.root+"/external-link"); e != nil {
					t.Fatal(e)
				}
			case "unit-mode":
				if e = os.Chmod(f.root+p.Unit, 0600); e != nil {
					t.Fatal(e)
				}
			}
			f.events = nil
			if e = c.EstablishInstallDurability(r, hash); e == nil {
				t.Fatal("durability method accepted out-of-scope authority")
			}
			for _, event := range f.events {
				if strings.HasPrefix(event, "filesync:") || strings.HasPrefix(event, "dirsync:") || strings.HasPrefix(event, "create:") || strings.HasPrefix(event, "rename:") {
					t.Fatal("unverified request caused effects", event)
				}
			}
		})
	}
}
