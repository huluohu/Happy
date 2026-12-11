package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	fb "happy.local/happy/internal/filebrowser"
)

func TestUpgradeOnlyMediaCheckDoesNotChangeOrdinaryRecovery(t *testing.T) {
	book := fixtureIdentity(t)
	raw, err := json.Marshal(diskState{State: State{Schema: 3, Services: []Spec{}, Jobs: []Job{}, Audit: []Audit{}, Snapshots: []ConfigSnapshot{}}, Keys: map[string]string{}, Identity: &book})
	if err != nil {
		t.Fatal(err)
	}
	for _, profile := range []string{"", fb.MountedFolderMediaProfile} {
		dir, candidate := inspectionFixture(t, raw, raw)
		if err := os.WriteFile(filepath.Join(dir, "state.json.identity-required"), []byte(identityMarker), 0600); err != nil {
			t.Fatal(err)
		}
		b := ownedFolderRegistration{FolderBinding: fb.FolderBinding{Store: "fs-0123456789abcdef0123456789abcdef", Owner: book.Accounts()[0].ID, Epoch: book.Epoch(), LargeMediaProfile: profile},
			MediaRoot: filepath.Join(localPrivateDir(t), "not-mounted")}
		encoded, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, ownedFolderRegistrationName)
		if err := os.WriteFile(p, encoded, 0600); err != nil {
			t.Fatal(err)
		}
		got, err := InspectLocalRecovery(dir, candidate)
		if err != nil || got.Source.Format != "enrolled" || got.Candidate != got.Source || got.GrantIssued || got.ApplyAvailable {
			t.Fatalf("ordinary management inspection changed: %+v %v", got, err)
		}
		stamp := sha256.Sum256(encoded)
		if InspectNativeUpgradeEnrolledMedia(dir, hex.EncodeToString(stamp[:])) != "" {
			t.Fatal("missing registered mount accepted for an upgrade")
		}
		after, err := os.ReadFile(p)
		if err != nil || !bytes.Equal(encoded, after) {
			t.Fatal("registration changed")
		}
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 3 {
			t.Fatal("inspection modified app tree")
		}
		if _, err := os.Lstat(b.MediaRoot); !os.IsNotExist(err) {
			t.Fatal("inspection created the missing external path")
		}
	}
}

func TestUpgradeMediaInventoryAndUniqueMountPin(t *testing.T) {
	catalog := []fb.ColdMountedMediaBlob{{ID: "fake-blob", Bytes: 4}}
	base := fb.Inventory{Entries: []fb.Entry{{Name: privateFileIndex, Kind: "file", Bytes: 10}, {Name: "fake-blob", Kind: "file", Bytes: 4}}, PayloadBytes: 4}
	if !matchUpgradeMediaInventory(catalog, base, 10) {
		t.Fatal("exact inventory not recognized")
	}
	changed := base
	changed.Entries = base.Entries[:1]
	if matchUpgradeMediaInventory(catalog, changed, 10) {
		t.Fatal("missing blob accepted")
	}
	changed = base
	changed.Entries[1].Bytes = 3
	if matchUpgradeMediaInventory(catalog, changed, 10) {
		t.Fatal("wrong-sized blob accepted")
	}
	a := enrolledFolderMediaObservation{scope: MountedFolderMediaReviewScope{MountID: 1, Inode: 2, DeviceMajor: 8, DeviceMinor: 3}}
	b := a
	b.scope.MountID++
	if a.same(b) || !a.same(a) {
		t.Fatal("same inode on a different mount was not distinguished")
	}
}
