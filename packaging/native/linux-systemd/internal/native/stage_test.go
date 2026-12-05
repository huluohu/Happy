package native

import (
	"bytes"
	"encoding/json"
	"os"
	"path"
	"strings"
	"testing"
)

func TestCustodyStageRehashAndCallerOwnership(t *testing.T) {
	raw, _ := fixtureBundle(t, "amd64")
	b, e := verifyBytes(t, raw, hashBytes(raw))
	if e != nil {
		t.Fatal(e)
	}
	c, f := testCustody(t)
	release, e := c.Stage(b)
	if e != nil {
		t.Fatal(e)
	}
	if release.BinarySHA256 == "" || release.Directory == "" {
		t.Fatal("missing release identity")
	}
	if _, e = b.Archive.Stat(); e != nil {
		t.Fatal("caller archive closed")
	}
	for _, m := range b.Manifest.Files {
		file, s, e := f.Open(path.Join(release.Directory, m.Path))
		if e != nil {
			t.Fatal(e)
		}
		h, e := hashFile(file, s.Size)
		file.Close()
		if e != nil || h != m.SHA256 || s.Mode != m.Mode {
			t.Fatalf("staged mismatch %s", m.Path)
		}
	}
}
func TestCustodyStageRefusesForgedAndChangedBundle(t *testing.T) {
	c, _ := testCustody(t)
	if _, e := c.Stage(&VerifiedBundle{}); e == nil {
		t.Fatal("forged bundle accepted")
	}
	raw, _ := fixtureBundle(t, "amd64")
	b, e := verifyBytes(t, raw, hashBytes(raw))
	if e != nil {
		t.Fatal(e)
	}
	b.Manifest.ReleaseID = "tampered"
	if _, e = c.Stage(b); e == nil {
		t.Fatal("modified verified metadata accepted")
	}
}
func TestProductLockActualMissingBusyAndReplaced(t *testing.T) {
	c, f := testCustody(t)
	name := path.Join(c.paths.Data, "state.json.lock")
	if _, e := c.LockExistingState(); e == nil || e.Error() != "state_lock_missing" {
		t.Fatalf("missing lock: %v", e)
	}
	if _, e := f.Stat(name); !os.IsNotExist(e) {
		t.Fatal("missing lock was created")
	}
	putTest(t, f, name, nil, 0600)
	before, _ := f.Stat(name)
	lock, e := c.LockExistingState()
	if e != nil {
		t.Fatal(e)
	}
	if _, e = c.LockExistingState(); e == nil {
		t.Fatal("duplicate lock accepted")
	}
	lock.Close()
	after, _ := f.Stat(name)
	if before != after {
		t.Fatal("lock changed")
	}
	f.uid[name] = 0
	if _, e = c.LockExistingState(); e == nil {
		t.Fatal("root-owned lock accepted")
	}
}
func TestCustodyClosedRecordsAndMonotonicGate(t *testing.T) {
	c, _ := testCustody(t)
	tx := Transaction{Format: "happy-transaction-v1", ID: "tx-1", Owner: c.owner, Attempts: []Attempt{}}
	raw, _ := json.Marshal(tx)
	for _, bad := range [][]byte{bytes.Replace(raw, []byte(`"format":`), []byte(`"extra":1,"format":`), 1), bytes.Replace(raw, []byte(`"format":`), []byte(`"format":"x","format":`), 1), bytes.Replace(raw, []byte(`"ID":`), []byte(`"id":`), 1)} {
		if e := c.WriteRecord("transaction.json", bad); e == nil {
			t.Fatal("ambiguous record accepted")
		}
	}
	if e := c.WriteRecord("transaction.json", raw); e != nil {
		t.Fatal(e)
	}
	tx.CandidateMayHaveRun = true
	raw, _ = json.Marshal(tx)
	if e := c.WriteRecord("transaction.json", raw); e != nil {
		t.Fatal(e)
	}
	tx.CandidateMayHaveRun = false
	raw, _ = json.Marshal(tx)
	if e := c.WriteRecord("transaction.json", raw); e == nil {
		t.Fatal("may-have-run cleared")
	}
}
func backupFixture(t *testing.T) (*ownedCustody, *fakeFS, TreeInventory) {
	t.Helper()
	c, f := testCustody(t)
	raw, _ := fixtureBundle(t, "amd64")
	b, e := verifyBytes(t, raw, hashBytes(raw))
	if e != nil {
		t.Fatal(e)
	}
	r, e := c.Stage(b)
	if e != nil {
		t.Fatal(e)
	}
	unit := []byte("known unit bytes")
	putTest(t, f, c.paths.Unit, unit, 0644)
	receipt := InstallationReceipt{Format: "happy-installation-v1", InstallID: c.ownership.InstallID, Owner: c.owner, Release: ReleaseIdentity{r.ID, r.BinarySHA256, r.HelperSHA256, r.ManifestSHA256, r.Directory}, UnitSHA256: digest(unit)}
	rr, _ := json.Marshal(receipt)
	putTest(t, f, path.Join(c.paths.Control, "receipt.json"), rr, 0600)
	ow, _ := json.Marshal(c.ownership)
	putTest(t, f, path.Join(c.paths.Control, "ownership.json"), ow, 0600)
	for _, d := range []string{"logs", "icons"} {
		if e = f.Mkdir(path.Join(c.paths.Data, d), 0700, c.owner); e != nil {
			t.Fatal(e)
		}
	}
	for _, name := range []string{"state.json.lock", "state.json", "state.json.identity-required", "state.json.pending", "logs/history", "icons/icon", "ipdb"} {
		putTest(t, f, path.Join(c.paths.Data, name), []byte("private:"+name), 0600)
	}
	if _, e = c.LockExistingState(); e != nil {
		t.Fatal(e)
	}
	inv, e := c.InventoryData()
	if e != nil {
		t.Fatal(e)
	}
	return c, f, inv
}
func TestColdBackupCopiesEntireTreeAndMetadata(t *testing.T) {
	c, f, inv := backupFixture(t)
	r, e := c.Backup("tx-1", inv)
	if e != nil {
		t.Fatal(e)
	}
	if r.InventorySHA256 != inv.SHA256 || r.EntryCount <= inv.EntryCount {
		t.Fatal("backup incomplete")
	}
	for _, v := range inv.Entries {
		if v.Kind != "file" {
			continue
		}
		dest := path.Join(c.paths.Control, "backups/tx-1/data", v.Name)
		fd, s, e := f.Open(dest)
		if e != nil {
			t.Fatal(e)
		}
		h, e := hashFile(fd, s.Size)
		fd.Close()
		if e != nil || h != v.SHA256 || s.Inode == v.Inode || s.Mode != 0600 || s.UID != 0 {
			t.Fatal("backup is not a fresh private copy")
		}
	}
	after, e := c.InventoryData()
	if e != nil || !sameInventory(inv, after) {
		t.Fatal("source changed")
	}
}
func TestBackupFaultsNeverPublishVerifiedReceipt(t *testing.T) {
	for _, fault := range []string{"create", "filesync", "rename", "dirsync", "space", "rehash", "source-swap", "insufficient-capacity"} {
		t.Run(fault, func(t *testing.T) {
			c, f, inv := backupFixture(t)
			if fault == "rehash" {
				f.corrupt = "backups/tx-1/data/state.json"
			} else if fault == "source-swap" {
				f.mutate = func(event string) {
					if event == "create:/var/lib/happy-native/backups/tx-1/data/state.json" {
						f.mutate = nil
						p, _ := f.resolve("/var/lib/happy/state.json")
						_ = os.WriteFile(p, []byte("changed-source"), 0600)
					}
				}
			} else if fault == "insufficient-capacity" {
				f.available = 0
			} else {
				f.fail = fault
				if fault == "create" {
					f.failPath = "backups/tx-1/data/"
				}
			}
			r, e := c.Backup("tx-1", inv)
			if e == nil || r.ID != "" {
				t.Fatal("fault published success")
			}
			if _, e = f.Stat(path.Join(c.paths.Control, "backups/tx-1/verified.json")); !os.IsNotExist(e) {
				t.Fatalf("premature verified receipt: %v", e)
			}
		})
	}
}

func removalFixture(t *testing.T) (*ownedCustody, *fakeFS, Release, TreeInventory) {
	t.Helper()
	c, f, inv := backupFixture(t)
	r := installedReceipt(t, c)
	blockedGate(t, c, r)
	authorizeRemoval(t, c, r, "uninstall", false)
	release, e := c.verifyReleaseIdentity(r.Release)
	if e != nil {
		t.Fatal(e)
	}
	return c, f, release, inv
}
func TestCustodyPartialReleaseRemovalResumesAfterReopen(t *testing.T) {
	c, f, r, inv := removalFixture(t)
	first, second := r.Manifest.Files[0].Path, r.Manifest.Files[1].Path
	f.fail = "remove"
	f.failPath = path.Join(r.Directory, second)
	if e := c.RemoveRelease(r, "tx-remove"); e == nil {
		t.Fatal("injected unlink accepted")
	}
	if _, e := f.Stat(path.Join(r.Directory, first)); !os.IsNotExist(e) {
		t.Fatal("fixture did not reach partial removal")
	}
	f.fail = ""
	c.Close()
	fresh := &ownedCustody{fs: f, paths: ProductionPaths(), owner: goodOwner(), ownership: c.ownership, operation: closerFunc(func() error { return nil }), observe: func() (HostSnapshot, error) { return stoppedSnapshot(), nil }}
	defer fresh.Close()
	if _, e := fresh.LockExistingState(); e != nil {
		t.Fatal(e)
	}
	if e := fresh.RemoveRelease(r, "tx-remove"); e != nil {
		t.Fatalf("persisted removal cannot resume: %v", e)
	}
	if _, e := f.Stat(r.Directory); !os.IsNotExist(e) {
		t.Fatal("release remains")
	}
	after, e := fresh.InventoryData()
	if e != nil || !sameInventory(inv, after) {
		t.Fatal("resumed removal touched data")
	}
}
func TestCustodyReleaseRemovalRequiresCurrentAuthorization(t *testing.T) {
	for _, which := range []string{"wrong-ID", "unrelated-operation", "wrong-selected-release", "terminal"} {
		t.Run(which, func(t *testing.T) {
			c, f, r, _ := removalFixture(t)
			raw, e := c.ReadRecord("transaction.json")
			if e != nil {
				t.Fatal(e)
			}
			var tx Transaction
			_ = decodeClosed(raw, transactionLimit, &tx)
			id := "tx-remove"
			switch which {
			case "wrong-ID":
				id = "other"
			case "unrelated-operation":
				tx.Operation = "upgrade"
			case "wrong-selected-release":
				tx.SelectedRelease.ID = "other"
			case "terminal":
				tx.TerminalStatus = "removed_data_retained"
			}
			raw, _ = json.Marshal(tx)
			if e = c.WriteRecord("transaction.json", raw); e != nil {
				t.Fatal(e)
			}
			f.events = nil
			if e = c.RemoveRelease(r, id); e == nil {
				t.Fatal("unauthorized removal succeeded")
			}
			noMutations(t, f)
		})
	}
}
func TestCustodyFinishUninstallExplicitAttemptCanRemove(t *testing.T) {
	c, _, r, _ := removalFixture(t)
	receipt := installedReceipt(t, c)
	authorizeRemoval(t, c, receipt, "install", true)
	if e := c.RemoveRelease(r, "tx-remove"); e != nil {
		t.Fatal(e)
	}
}

func TestCustodyRemovalRetryRejectsUnknownAndReplacedObjects(t *testing.T) {
	for _, change := range []string{"unknown", "file-inode", "directory-inode", "root-inode", "content"} {
		t.Run(change, func(t *testing.T) {
			c, f, r, _ := removalFixture(t)
			f.fail = "remove"
			f.failPath = path.Join(r.Directory, r.Manifest.Files[1].Path)
			if e := c.RemoveRelease(r, "tx-remove"); e == nil {
				t.Fatal("expected partial unlink")
			}
			f.fail = ""
			switch change {
			case "unknown":
				putTest(t, f, path.Join(r.Directory, "foreign"), []byte("keep"), 0644)
			case "file-inode":
				v := r.Manifest.Files[2]
				old, _ := f.resolve(path.Join(r.Directory, v.Path))
				raw, e := os.ReadFile(old)
				if e != nil {
					t.Fatal(e)
				}
				if e = os.Rename(old, path.Join(f.root, "original-file")); e != nil {
					t.Fatal(e)
				}
				putTest(t, f, path.Join(r.Directory, v.Path), raw, v.Mode)
			case "content":
				old, _ := f.resolve(path.Join(r.Directory, r.Manifest.Files[2].Path))
				if e := os.WriteFile(old, []byte("changed"), 0600); e != nil {
					t.Fatal(e)
				}
			case "directory-inode":
				old, _ := f.resolve(path.Join(r.Directory, "docs"))
				if e := os.Rename(old, path.Join(f.root, "original-docs")); e != nil {
					t.Fatal(e)
				}
				if e := f.Mkdir(path.Join(r.Directory, "docs"), 0755, Owner{}); e != nil {
					t.Fatal(e)
				}
			case "root-inode":
				old, _ := f.resolve(r.Directory)
				if e := os.Rename(old, path.Join(f.root, "original-release")); e != nil {
					t.Fatal(e)
				}
				if e := f.Mkdir(r.Directory, 0755, Owner{}); e != nil {
					t.Fatal(e)
				}
			}
			f.events = nil
			if e := c.RemoveRelease(r, "tx-remove"); e == nil {
				t.Fatal("changed remainder accepted")
			}
			noMutations(t, f)
		})
	}
}
func TestCustodyRemovalIntentIsClosedImmutableAndRetained(t *testing.T) {
	c, f, r, _ := removalFixture(t)
	f.fail = "remove"
	f.failPath = path.Join(r.Directory, r.Manifest.Files[0].Path)
	if e := c.RemoveRelease(r, "tx-remove"); e == nil {
		t.Fatal("expected first unlink failure")
	}
	f.fail = ""
	name := removalIntentName("tx-remove", r.ManifestSHA256)
	raw, e := c.ReadRecord(name)
	if e != nil {
		t.Fatal(e)
	}
	var in ReleaseRemovalIntent
	if e = decodeClosed(raw, removalIntentLimit, &in); e != nil {
		t.Fatal(e)
	}
	if in.InstallID != c.ownership.InstallID || in.TransactionID != "tx-remove" || in.Release != releaseIdentity(r) || digest([]byte(in.ManifestJSON)) != r.ManifestSHA256 {
		t.Fatal("original provenance missing")
	}
	if e = c.WriteRecord(name, raw); e == nil {
		t.Fatal("intent publicly overwritable")
	}
	for _, bad := range [][]byte{bytes.Replace(raw, []byte(`"format":`), []byte(`"unknown":0,"format":`), 1), bytes.Replace(raw, []byte(`"format":`), []byte(`"format":"duplicate","format":`), 1)} {
		if e = validateRecord(name, bad); e == nil {
			t.Fatal("open removal intent schema")
		}
	}
	if e = c.RemoveRelease(r, "tx-remove"); e != nil {
		t.Fatal(e)
	}
	if _, e = c.ReadRecord(name); e != nil {
		t.Fatal("successful removal deleted intent")
	}
	if e = c.RemoveRelease(r, "tx-remove"); e != nil {
		t.Fatalf("completed exact intent cannot re-observe: %v", e)
	}
}
func TestCustodyRemovalIntentUncertaintyNeverStartsUnlink(t *testing.T) {
	c, f, r, _ := removalFixture(t)
	name := removalIntentName("tx-remove", r.ManifestSHA256)
	f.mutate = func(event string) {
		if event == "rename:"+path.Join(c.paths.Control, name) {
			f.mutate = nil
			f.fail = "dirsync"
			f.failPath = c.paths.Control
		}
	}
	if e := c.RemoveRelease(r, "tx-remove"); e == nil || !strings.Contains(e.Error(), "durability_uncertain") {
		t.Fatalf("expected uncertain intent: %v", e)
	}
	for _, v := range r.Manifest.Files {
		if _, e := f.Stat(path.Join(r.Directory, v.Path)); e != nil {
			t.Fatal("unlink preceded durable intent")
		}
	}
	if _, e := c.ReadRecord(name); e != nil {
		t.Fatal("uncertain intent evidence missing")
	}
	f.events = nil
	if e := c.RemoveRelease(r, "tx-remove"); e == nil {
		t.Fatal("failed re-sync allowed removal")
	}
	for _, event := range f.events {
		if strings.HasPrefix(event, "remove:") {
			t.Fatal("unlink after failed re-sync")
		}
	}
	f.fail = ""
	if e := c.RemoveRelease(r, "tx-remove"); e != nil {
		t.Fatal(e)
	}
}
func TestCustodyRemovalFinalSyncUncertaintyCanResume(t *testing.T) {
	c, f, r, _ := removalFixture(t)
	f.mutate = func(event string) {
		if event == "remove:"+r.Directory {
			f.mutate = nil
			f.fail = "dirsync"
			f.failPath = c.paths.Releases
		}
	}
	if e := c.RemoveRelease(r, "tx-remove"); e == nil || !strings.Contains(e.Error(), "durability_uncertain") {
		t.Fatalf("expected final sync uncertainty: %v", e)
	}
	if _, e := f.Stat(r.Directory); !os.IsNotExist(e) {
		t.Fatal("fixture root was not removed")
	}
	f.fail = ""
	if e := c.RemoveRelease(r, "tx-remove"); e != nil {
		t.Fatalf("cannot finish after missing release root: %v", e)
	}
}
