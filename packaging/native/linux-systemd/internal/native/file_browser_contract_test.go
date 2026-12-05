package native

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/filebrowser"
	"happy.local/happy/internal/filebrowser/filebrowsertest"
	"happy.local/happy/internal/identity"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestFileNativeCapabilityAndHistory(t *testing.T) {
	for _, ceiling := range []int{17, 18, 19} {
		m := fixtureManifest()
		m.StateReadSchemas = []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 16, 17}
		if ceiling >= 18 {
			m.StateReadSchemas = append(m.StateReadSchemas, 18)
		}
		if ceiling >= 19 {
			m.StateReadSchemas = append(m.StateReadSchemas, 19)
		}
		m.StateWriteCeiling = ceiling
		raw, _ := json.Marshal(m)
		if _, e := parseManifest(raw); e != nil {
			t.Fatal(ceiling, e)
		}
		m.StateWriteCeiling = ceiling - 1
		if validateManifest(m) == nil {
			t.Fatal("hybrid admitted")
		}
	}
	var out bytes.Buffer
	m, e := BuildBundle(fixtureInventory(t, "amd64"), "files19", 3, &out)
	if e != nil {
		t.Fatal(e)
	}
	want := []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 16, 17, 18, 19}
	if !reflect.DeepEqual(m.StateReadSchemas, want) || m.StateWriteCeiling != 19 || len(m.UpgradeFrom) != 0 {
		t.Fatal(m)
	}
	for _, n := range []int{0, 1} {
		r := enrolledInspection(n)
		r.Source.Schema = 19
		r.Candidate = r.Source
		if e := AdmitInspection(r, RestartAdmission); e != nil {
			t.Fatal(e)
		}
		e := AdmitInspection(r, UpgradeAdmission)
		if (e == nil) != (n == 0) {
			t.Fatal("upgrade unresolved", e)
		}
	}
}

func TestFileNativeWholeTreeBackup(t *testing.T) {
	c, f, _ := backupFixture(t)
	root := path.Join(c.paths.Data, "private-files-v1")
	if e := f.Mkdir(root, 0700, c.owner); e != nil {
		t.Fatal(e)
	}
	image, blobs := fileNativeRetainedImage(t, "fs-"+strings.Repeat("a", 32))
	putTest(t, f, path.Join(root, "index.json"), image, 0600)
	var tamperName string
	for id, raw := range blobs {
		putTest(t, f, path.Join(root, string(id)), raw, 0600)
		tamperName = string(id)
	}
	inv, e := c.InventoryData()
	if e != nil {
		t.Fatal(e)
	}
	receipt, e := c.Backup("file-tree", inv)
	if e != nil {
		t.Fatal(e)
	}
	// Bind the same synthetic installation metadata required by VerifyBackup.
	raw, e := c.ReadRecord("receipt.json")
	if e != nil {
		t.Fatal(e)
	}
	var installation InstallationReceipt
	if e = json.Unmarshal(raw, &installation); e != nil {
		t.Fatal(e)
	}
	tx := Transaction{Format: "happy-transaction-v1", ID: "file-tree", Owner: c.owner, Attempts: []Attempt{}, OldRelease: installation.Release, OldUnitSHA256: installation.UnitSHA256}
	txRaw, _ := json.Marshal(tx)
	if e = c.WriteRecord("transaction.json", txRaw); e != nil {
		t.Fatal(e)
	}
	if e = c.VerifyBackup(receipt, inv); e != nil {
		t.Fatal(e)
	}
	backup := path.Join(c.paths.Control, "backups/file-tree/data/private-files-v1/"+tamperName)
	actual, e := f.resolve(backup)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(actual, []byte("tampered"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = c.VerifyBackup(receipt, inv); e == nil {
		t.Fatal("backup payload not rehashed")
	}
}

// Produce real filebrowser-owned disk grammar through its public Store. Native
// backup never needs (or gets) a duplicate private index decoder.
type fileNativeIntentStop struct {
	filebrowser.Storage
	n int
}

func (s *fileNativeIntentStop) Commit(old filebrowser.ImageIdentity, next []byte) (filebrowser.CommitResult, error) {
	s.n++
	if s.n == 2 {
		return filebrowser.CommitResult{}, errors.New("owned retained intent")
	}
	return s.Storage.Commit(old, next)
}
func fileNativeRetainedImage(t *testing.T, id string) ([]byte, map[filebrowser.BlobID][]byte) {
	t.Helper()
	raw, e := filebrowser.InitialImage(id)
	if e != nil {
		t.Fatal(e)
	}
	im := filebrowser.Image{Identity: filebrowser.ImageIdentity{Present: true, SHA256: sha256.Sum256(raw)}, Raw: raw}
	disk := filebrowsertest.NewStorage(im, nil)
	stop := &fileNativeIntentStop{Storage: disk, n: 100}
	store, e := filebrowser.Open(stop, id)
	if e != nil {
		t.Fatal(e)
	}
	defer store.Close()
	a := filebrowsertest.NewAccess(filebrowsertest.Claims{OwnerID: strings.Repeat("b", 64), Epoch: strings.Repeat("c", 64), SessionBinding: "native-owned", IdentityVersion: 1, ExpiresAt: time.Now().Add(time.Hour)}, nil)
	defer a.Close()
	upload := func(name string) filebrowser.Stage {
		st, e := store.Reserve(a, name, 4)
		if e != nil {
			t.Fatal(e)
		}
		st, e = store.Upload(context.Background(), a, st.ID, bytes.NewReader([]byte{0, 255, 3, 4}))
		if e != nil {
			t.Fatal(e)
		}
		return st
	}
	st := upload("retained-trash.bin")
	plan, e := store.Preview(a, filebrowser.Mutation{Operation: "publish", Version: 0, StageID: st.ID})
	if e != nil {
		t.Fatal(e)
	}
	r, e := store.Execute(a, plan.ID, "k-"+strings.Repeat("1", 32))
	if e != nil {
		t.Fatal(e)
	}
	plan, e = store.Preview(a, filebrowser.Mutation{Operation: "trash", Version: 1, FileID: r.FileID, Revision: 1})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = store.Execute(a, plan.ID, "k-"+strings.Repeat("2", 32)); e != nil {
		t.Fatal(e)
	}
	st = upload("retained-intent.bin")
	plan, e = store.Preview(a, filebrowser.Mutation{Operation: "publish", Version: 2, StageID: st.ID})
	if e != nil {
		t.Fatal(e)
	}
	stop.n = 0
	if _, e = store.Execute(a, plan.ID, "k-"+strings.Repeat("3", 32)); e == nil {
		t.Fatal("missing accepted stop")
	}
	image, blobs := disk.Snapshot()
	inspection, e := filebrowser.Inspect(context.Background(), disk, id)
	if e != nil || inspection.Unresolved != 1 {
		t.Fatal(inspection, e)
	}
	return image.Raw, blobs
}

// Compose the real product guard/identity and filebrowser image with native's
// cold whole-tree backup. Only native ownership/manager custody is simulated.
func TestFileNativeMatchingGuardBackup(t *testing.T) {
	for _, retained := range []bool{false, true} {
		name := "empty"
		if retained {
			name = "trash-and-intent"
		}
		t.Run(name, func(t *testing.T) {
			original, storeID := fileNativeGuardFixture(t)
			wantUnresolved := 0
			if retained {
				raw, blobs := fileNativeRetainedImage(t, storeID)
				fileNativeWrite(t, filepath.Join(original, "private-files-v1", "index.json"), raw)
				for id, b := range blobs {
					fileNativeWrite(t, filepath.Join(original, "private-files-v1", string(id)), b)
				}
				if len(blobs) != 2 {
					t.Fatal("expected trash and retained intent payloads", len(blobs))
				}
				wantUnresolved = 1
			}
			fileNativeInspectGuard(t, original, wantUnresolved)
			fixture := fileNativeTreeBytes(t, original)
			c, f, _ := backupFixture(t)
			// The fixture's independent native state-lock lease is already held. Never
			// replace or truncate it while installing the generated product bytes.
			for rel, raw := range fixture {
				if rel == "state.json.lock" {
					continue
				}
				dst, e := f.resolve(path.Join(c.paths.Data, filepath.ToSlash(rel)))
				if e != nil {
					t.Fatal(e)
				}
				if e = os.MkdirAll(filepath.Dir(dst), 0700); e != nil {
					t.Fatal(e)
				}
				fileNativeWrite(t, dst, raw)
			}
			data, e := f.resolve(c.paths.Data)
			if e != nil {
				t.Fatal(e)
			}
			fileNativeInspectGuard(t, data, wantUnresolved)
			before := fileNativeTreeBytes(t, data)
			inv, e := c.InventoryData()
			if e != nil {
				t.Fatal(e)
			}
			receipt, e := c.Backup("matching-file-tree", inv)
			if e != nil {
				t.Fatal(e)
			}
			installedRaw, e := c.ReadRecord("receipt.json")
			if e != nil {
				t.Fatal(e)
			}
			var installed InstallationReceipt
			if e = json.Unmarshal(installedRaw, &installed); e != nil {
				t.Fatal(e)
			}
			tx := Transaction{Format: "happy-transaction-v1", ID: receipt.ID, Owner: c.owner, Attempts: []Attempt{}, OldRelease: installed.Release, OldUnitSHA256: installed.UnitSHA256}
			txRaw, e := json.Marshal(tx)
			if e != nil {
				t.Fatal(e)
			}
			if e = c.WriteRecord("transaction.json", txRaw); e != nil {
				t.Fatal(e)
			}
			if e = c.VerifyBackup(receipt, inv); e != nil {
				t.Fatal(e)
			}
			backup, e := f.resolve(path.Join(c.paths.Control, "backups", receipt.ID, "data"))
			if e != nil {
				t.Fatal(e)
			}
			copied := fileNativeTreeBytes(t, backup)
			if !reflect.DeepEqual(before, copied) || !reflect.DeepEqual(before, fileNativeTreeBytes(t, data)) {
				t.Fatal("backup changed or omitted original bytes")
			}
			for _, entry := range inv.Entries {
				if entry.Kind == "file" {
					raw, ok := copied[entry.Name]
					if !ok || int64(len(raw)) != entry.Size || digest(raw) != entry.SHA256 {
						t.Fatal("backup inventory hash mismatch", entry.Name)
					}
				}
			}
			for rel, raw := range fixture {
				if rel != "state.json.lock" && !bytes.Equal(raw, copied[filepath.ToSlash(rel)]) {
					t.Fatal("lost generated product member", rel)
				}
			}
			fileNativeInspectGuard(t, backup, wantUnresolved)
			// A main-only restore cannot borrow the verified companion from the backup.
			mainOnly := t.TempDir()
			if e = os.Chmod(mainOnly, 0700); e != nil {
				t.Fatal(e)
			}
			for _, rel := range []string{"state.json", "state.json.identity-required"} {
				fileNativeWrite(t, filepath.Join(mainOnly, rel), copied[rel])
			}
			report, e := core.InspectLocalRecovery(mainOnly, filepath.Join(mainOnly, "state.json"))
			if e != nil || report.Source.Format != "invalid" || report.Candidate.Format != "invalid" || report.GrantIssued || report.ApplyAvailable {
				t.Fatal("main-only restore accepted", report, e)
			}
			// Hash verification rejects a changed companion; the product's independent
			// read-only association check also rejects that same corrupted backup.
			fileNativeWrite(t, filepath.Join(backup, "private-files-v1", "index.json"), []byte("tampered"))
			if e = c.VerifyBackup(receipt, inv); e == nil {
				t.Fatal("tampered companion accepted")
			}
			report, e = core.InspectLocalRecovery(backup, filepath.Join(backup, "state.json"))
			if e != nil || report.Source.Format != "invalid" || report.Candidate.Format != "invalid" {
				t.Fatal("tampered association accepted", report, e)
			}
			if !reflect.DeepEqual(before, fileNativeTreeBytes(t, data)) {
				t.Fatal("verification or tampering changed original")
			}
			t.Logf("real schema19 guard: unresolved=%d; %d exact whole-tree file hashes; main-only and corrupt companion rejected", wantUnresolved, len(before))
		})
	}
}

// Generate all private main grammar through public product workflows. This is
// an owned synthetic identity and never a host account, service or installation.
func fileNativeGuardFixture(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	state := filepath.Join(dir, "state.json")
	policy, e := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"native synthetic fixture","license":"CC0 test data","entries":["synthetic blocked value"]}`))
	if e != nil {
		t.Fatal(e)
	}
	local, e := core.OpenLocalIdentity(state, policy)
	if e != nil {
		t.Fatal(e)
	}
	defer local.Close()
	const password = "owned native guard fixture password"
	plan, e := local.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "native-fixture-owner", DisplayName: "Synthetic native owner"}, password)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = local.Execute(plan.ID, true); e != nil {
		t.Fatal(e)
	}
	local.Close()
	g, e := core.Open(state)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	principal, e := g.AuthenticateIdentity("native-fixture-owner", password, "synthetic-native-session")
	if e != nil {
		t.Fatal(e)
	}
	public, e := g.PublicState(principal)
	if e != nil {
		t.Fatal(e)
	}
	init, e := g.PreviewFileBrowserInitialization(principal, public.Version)
	if e != nil {
		t.Fatal(e)
	}
	job, e := g.ExecuteFileBrowserInitialization(principal, init.ID, "k-"+strings.Repeat("a", 32))
	if e != nil || job.Status != "succeeded" {
		t.Fatal(job, e)
	}
	g.Close()
	return dir, init.StoreID
}
func fileNativeWrite(t *testing.T, name string, raw []byte) {
	t.Helper()
	if e := os.WriteFile(name, raw, 0600); e != nil {
		t.Fatal(e)
	}
}
func fileNativeTreeBytes(t *testing.T, root string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	e := filepath.WalkDir(root, func(name string, entry os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if entry.IsDir() {
			return nil
		}
		raw, e := os.ReadFile(name)
		if e != nil {
			return e
		}
		rel, e := filepath.Rel(root, name)
		if e != nil {
			return e
		}
		out[filepath.ToSlash(rel)] = raw
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	return out
}
func fileNativeInspectGuard(t *testing.T, dir string, want int) {
	t.Helper()
	before := fileNativeTreeBytes(t, dir)
	report, e := core.InspectLocalRecovery(dir, filepath.Join(dir, "state.json"))
	if e != nil || report.Source.Schema != 19 || report.Source.Format != "enrolled" || report.Source.UnresolvedJobs != want || report.Source != report.Candidate || report.GrantIssued || report.ApplyAvailable {
		t.Fatal("guarded association invalid", report, e)
	}
	raw, e := json.Marshal(report)
	if e != nil {
		t.Fatal(e)
	}
	native, e := ParseInspection(raw)
	if e != nil {
		t.Fatal(e)
	}
	if e = AdmitInspection(native, RestartAdmission); e != nil {
		t.Fatal(e)
	}
	if e = AdmitInspection(native, UpgradeAdmission); (e == nil) != (want == 0) {
		t.Fatal("upgrade unresolved mismatch", e)
	}
	if !reflect.DeepEqual(before, fileNativeTreeBytes(t, dir)) {
		t.Fatal("read-only inspector wrote")
	}
}
