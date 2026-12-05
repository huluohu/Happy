//go:build happy_m25_native_proof

package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	fb "happy.local/happy/internal/filebrowser"
)

func TestM25PairedNativePreflightReadOnly(t *testing.T) {
	for _, scenario := range []struct{ name, media, phase, marker, want string }{
		{"ready exact v3", "v3", "ready", "folders-v3", "ready"},
		{"ready legacy", "legacy", "ready", "legacy", "ready"},
		{"old marker cannot see v3", "v3", "ready", "legacy", ""},
		{"v3 marker cannot see legacy", "legacy", "ready", "folders-v3", ""},
		{"unknown format", "v3", "ready", "other", ""},
		{"wrong ID", "v3", "ready", "wrong-id", ""},
		{"missing root", "absent", "ready", "folders-v3", ""},
		{"ready empty directory", "no-image", "ready", "folders-v3", ""},
		{"initializing missing root", "absent", "initializing", "folders-v3", "initializing"},
		{"initializing image evidence only", "v3", "initializing", "folders-v3", "initializing"},
		{"initializing empty directory evidence only", "no-image", "initializing", "folders-v3", "initializing"},
		{"dirty initializing never promotes", "prepared", "initializing", "folders-v3", ""},
		{"prepared unresolved never ready", "prepared", "ready", "folders-v3", ""},
		{"retained native temporary image never ready", "with-temp", "ready", "folders-v3", ""},
		{"bad management phase", "v3", "other", "folders-v3", ""},
		{"missing terminal management receipt", "v3", "ready", "no-receipt", ""},
		{"wrong format marker schema", "v3", "ready", "wrong-schema", ""},
		{"marker field gap", "v3", "ready", "gap", ""},
		{"marker extra field", "v3", "ready", "extra", ""},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			path := privateTestPath(t)
			var raw []byte
			if scenario.media != "absent" {
				var native *privateFileStorage
				native, path = privateTestCreate(t)
				var e error
				switch scenario.media {
				case "no-image":
				case "legacy":
					raw, e = fb.InitialImage(folderNativeID)
				default:
					raw, e = fb.FolderTestInitial(folderNativeID)
				}
				if e != nil {
					t.Fatal(e)
				}
				if len(raw) > 0 {
					privateTestCommit(t, native, fb.ImageIdentity{}, raw)
				}
				if scenario.media == "prepared" || scenario.media == "with-temp" {
					store, e := fb.OpenFolderTestStore(native, folderNativeID)
					if e != nil {
						t.Fatal(e)
					}
					owner := folderNativeAccess("paired-evidence")
					create := func(parent, name string) string {
						t.Helper()
						id, e := store.CreateOwnedFolderTest(owner, parent, name)
						if e != nil {
							t.Fatal(e)
						}
						return id
					}
					left, right := create("root", "left"), create("root", "right")
					moved := create(left, "folder")
					old := folderNativePublish(t, store, owner, "proof.bin", "k-00000000000000000000000000000001", []byte("owned payload"))
					if e = store.PlaceOwnedFileTest(owner, old.FileID, moved); e != nil {
						t.Fatal(e)
					}
					plan, e := store.PreviewOwnedFolderMoveTest(owner, moved, right)
					if e != nil {
						t.Fatal(e)
					}
					hits := 0
					point := "after_rename"
					if scenario.media == "with-temp" {
						point = "before_rename"
					}
					if scenario.media == "prepared" {
						point = "after_rename"
					}
					native.fault = func(at string) error {
						if at == point {
							hits++
							if scenario.media == "prepared" || hits == 2 {
								return errors.New("owned test stop")
							}
						}
						return nil
					}
					if _, e = store.ExecuteOwnedFolderMoveTest(owner, plan); fb.ErrorCode(e) != "files_storage_uncertain" {
						t.Fatal(e)
					}
					if e = store.Close(); e != nil {
						t.Fatal(e)
					}
					raw = privateTestBytes(t, filepath.Join(path, "index.json"))
					if scenario.media == "prepared" {
						read, e := OpenPrivateFileInspection(path)
						if e != nil {
							t.Fatal(e)
						}
						observed, inspectErr := fb.InspectFolderTestStore(context.Background(), read, folderNativeID)
						if e = read.Close(); e != nil {
							t.Fatal(e)
						}
						if inspectErr != nil || observed.Unresolved != 1 {
							t.Fatalf("clean prepared fixture invalid: %v", inspectErr)
						}
					}
				} else if e = native.Close(); e != nil {
					t.Fatal(e)
				}
			}
			inventory := func() map[string][32]byte {
				t.Helper()
				seen := map[string][32]byte{}
				entries, e := os.ReadDir(path)
				if os.IsNotExist(e) {
					return nil
				}
				if e != nil {
					t.Fatal(e)
				}
				for _, d := range entries {
					if !d.Type().IsRegular() {
						t.Fatal("unexpected fixture entry kind")
					}
					seen[d.Name()] = sha256.Sum256(privateTestBytes(t, filepath.Join(path, d.Name())))
				}
				return seen
			}
			before := inventory()
			if scenario.media == "with-temp" {
				found := false
				for name := range before {
					found = found || strings.HasSuffix(name, ".tmp")
				}
				if !found {
					t.Fatal("native temporary fixture missing")
				}
			}
			j := Job{Operation: fileInitializeOperation, ID: strings.Repeat("c", 48), PlanID: strings.Repeat("d", 48), Actor: "fixture", Digest: strings.Repeat("e", 64), Status: "succeeded", At: time.Now().UTC()}
			if scenario.phase == "initializing" || scenario.marker == "no-receipt" {
				j.Status = "running"
			}
			state := diskState{Schema: privateFilesSchema, PrivateFiles: &privateFilesGuard{1, folderNativeID, scenario.phase, j.PlanID, j.ID}, Jobs: []Job{j}, Keys: map[string]string{j.Actor + ":k-" + strings.Repeat("f", 32): j.ID}}
			format, id := scenario.marker, folderNativeID
			schema := 1
			switch format {
			case "wrong-id":
				format, id = "folders-v3", "fs-"+strings.Repeat("a", 32)
			case "wrong-schema":
				format, schema = "folders-v3", 2
			case "no-receipt", "extra":
				format = "folders-v3"
			}
			marker := []byte(fmt.Sprintf(`{"schema":%d,"format":%q,"storeId":%q,"phase":%q}`, schema, format, id, scenario.phase))
			if format == "gap" {
				marker = []byte(`{"schema":1,"format":"folders-v3"}`)
			}
			if scenario.marker == "extra" {
				marker = append(bytes.TrimSuffix(marker, []byte("}")), []byte(`,"extra":1}`)...)
			}
			original := filepath.Join(filepath.Dir(path), "state.json")
			got, e := inspectPairedFolderCandidate(original, state, marker)
			if scenario.want == "" {
				if e == nil || got != (pairedFolderObservation{}) {
					t.Fatalf("refusal exposed qualified data: %+v %v", got, e)
				}
			} else {
				if e != nil || got.Phase != scenario.want {
					t.Fatalf("wrong classification: %+v %v", got, e)
				}
				if len(raw) > 0 && got.Fingerprint != sha256.Sum256(raw) {
					t.Fatal("did not retain exact outer image identity")
				}
			}
			if scenario.media == "v3" && scenario.phase == "ready" {
				old, e := inspectFileCompanion(original, state)
				if e == nil || old.present {
					t.Fatal("incumbent legacy path observed v3 as ready")
				}
			}
			if after := inventory(); !reflect.DeepEqual(before, after) {
				t.Fatal("preflight modified index/blob/temp inventory")
			}
			if _, e := os.Lstat(original); !os.IsNotExist(e) {
				t.Fatal("preflight wrote supplied management path")
			}
		})
	}
}
