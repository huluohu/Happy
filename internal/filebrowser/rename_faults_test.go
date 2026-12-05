package filebrowser_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	fb "happy.local/happy/internal/filebrowser"
	ft "happy.local/happy/internal/filebrowser/filebrowsertest"
)

// The fake models published index bytes only, not native retained temp files.
// RAM pending evidence must survive a failed admitted save, but cannot become
// invented restart evidence when the visible index contains no rename at all.
func TestFileRenameFailureWindows(t *testing.T) {
	points := []ft.Point{ft.PointIndexWrite, ft.PointIndexSync, ft.PointIndexClose, ft.PointBeforeRename, ft.PointAfterRename, ft.PointDirectorySync}
	for _, phase := range []string{"first-intent", "final-image", "not_applied"} {
		for _, point := range points {
			t.Run(phase+"/"+string(point), func(t *testing.T) {
				s, f, a := opened(t)
				source := publish(t, s, a, "source", []byte("owned original payload\x00\xff"), key(1))
				p, err := s.Preview(a, renameMutation(t, source.After, 1, "renamed"))
				if err != nil {
					t.Fatal(err)
				}
				if phase == "not_applied" {
					if err = s.Cancel(a, p.ID); err != nil {
						t.Fatal(err)
					}
				}
				old, blobs := f.Snapshot()
				calls := len(f.Calls())
				var bar *ft.Barrier
				if phase == "final-image" {
					// First intent is already visible but not yet durable. Fault
					// arming here affects only the next replacement checkpoint.
					bar = f.Pause(ft.PointDirectorySync)
				} else {
					bar = f.Pause(ft.PointIndexWrite)
					f.FailOnce(point, errors.New("synthetic admitted save failure"))
				}
				defer bar.Release()
				done := make(chan error, 1)
				go func() { _, e := s.Execute(a, p.ID, key(2)); done <- e }()
				reached(t, bar.Reached)
				originalUnknown, err := s.Receipt(a, p.ID)
				if err != nil {
					t.Fatal(err)
				}
				renameExpectedReceipt(t, p, originalUnknown, "unknown")
				if phase == "final-image" {
					f.FailOnce(point, errors.New("synthetic final save failure"))
				}
				bar.Release()
				if err = <-done; fb.ErrorCode(err) != "files_storage_uncertain" {
					t.Fatalf("admitted failure %v", err)
				}
				renameReadback(t, s, a, originalUnknown)
				snap, err := s.List(a)
				if err != nil || !snap.Blocked || snap.Observation != "last_verified" || snap.Version != 1 || len(snap.Items) != 1 || snap.Items[0] != source.After {
					t.Fatalf("live RAM did not retain original unknown/fence: %+v %v", snap, err)
				}
				visible, retained := f.Snapshot()
				if !reflect.DeepEqual(blobs, retained) {
					t.Fatal("save failure changed original payload")
				}
				if _, err = fb.ValidateImage(visible.Raw, testStoreID); err != nil {
					t.Fatalf("visible image invalid: %v", err)
				}
				renameNoPayloadWrites(t, f.Calls()[calls:])
				// Repeat in the original process is evidence lookup, never replay.
				stableCalls := len(f.Calls())
				again, err := s.Execute(a, p.ID, key(2))
				if err != nil || !reflect.DeepEqual(again, originalUnknown) {
					t.Fatalf("RAM original replay %+v %v", again, err)
				}
				if _, err = s.Execute(a, p.ID, key(3)); fb.ErrorCode(err) != "files_conflict" {
					t.Fatal(err)
				}
				if _, err = s.Reserve(a, "blocked", 0); fb.ErrorCode(err) != "files_storage_uncertain" {
					t.Fatal("live fence lost", err)
				}
				if len(f.Calls()) != stableCalls {
					t.Fatal("RAM evidence lookup/fence retried I/O")
				}
				if err = s.Close(); err != nil {
					t.Fatal(err)
				}
				next := f.Reopen()
				reopened, err := fb.Open(next, testStoreID)
				if err != nil {
					t.Fatal(err)
				}
				defer reopened.Close()
				fresh := access("owner", "epoch", "fresh")
				published := point == ft.PointAfterRename || point == ft.PointDirectorySync
				want := "missing"
				wantGeneration := retainedGenerationImage(t, old)
				if phase == "final-image" {
					want = "unknown"
					wantGeneration++
				}
				if published {
					wantGeneration++
					switch phase {
					case "first-intent":
						want = "unknown"
					case "final-image":
						want = "committed"
					case "not_applied":
						want = "not_applied"
					}
				}
				if got := retainedGenerationImage(t, visible); got != wantGeneration {
					t.Fatalf("published generations %d want %d", got, wantGeneration)
				}
				r, err := reopened.Receipt(fresh, p.ID)
				if want == "missing" {
					if fb.ErrorCode(err) != "files_not_found" {
						t.Fatalf("invented restart receipt %+v %v", r, err)
					}
					if _, err = reopened.Execute(fresh, p.ID, key(2)); fb.ErrorCode(err) != "files_not_found" {
						t.Fatalf("missing receipt enabled original execute %v", err)
					}
				} else {
					if err != nil {
						t.Fatal(err)
					}
					renameExpectedReceipt(t, p, r, want)
					if want == "unknown" && !reflect.DeepEqual(r, originalUnknown) {
						t.Fatal("restart changed original accepted unknown")
					}
					again, err = reopened.Execute(fresh, p.ID, key(2))
					if err != nil || !reflect.DeepEqual(again, r) {
						t.Fatalf("restart lookup replay %+v %v", again, err)
					}
					if _, err = reopened.Execute(fresh, p.ID, key(3)); fb.ErrorCode(err) != "files_conflict" {
						t.Fatal(err)
					}
				}
				snap, err = reopened.List(fresh)
				wantItem, wantVersion := source.After, uint64(1)
				if want == "committed" {
					wantItem = p.After
					wantVersion = 2
				}
				if err != nil || snap.Blocked != (want == "unknown") || snap.Version != wantVersion || len(snap.Items) != 1 || snap.Items[0] != wantItem {
					t.Fatalf("restart image projection %+v %v", snap, err)
				}
				if want == "unknown" {
					if _, err = reopened.Reserve(fresh, "must-stay-blocked", 0); fb.ErrorCode(err) != "files_storage_uncertain" {
						t.Fatal(err)
					}
				}
				end, endBlobs := next.Snapshot()
				if !reflect.DeepEqual(visible, end) || !reflect.DeepEqual(blobs, endBlobs) {
					t.Fatal("exclusive reopen/replay repaired or cleaned retained evidence")
				}
				renameNoPayloadWrites(t, next.Calls())
				for _, call := range next.Calls() {
					if call == ft.PointIndexWrite {
						t.Fatal("reopen replayed metadata")
					}
				}
				if next.OpenReaders() != 0 {
					t.Fatal("restart descriptor leak")
				}
				t.Logf("live=unknown/fenced published=%s restart=%s blocked=%v generation=%d", phase, want, snap.Blocked, wantGeneration)
				// Every visible variant, including old images with no rename
				// evidence, still requires all of its referenced original data.
				for _, damage := range []string{"missing", "corrupt"} {
					badBlobs := map[fb.BlobID][]byte{}
					for id, raw := range blobs {
						if damage == "corrupt" {
							bad := append([]byte{}, raw...)
							bad[0] ^= 0xff
							badBlobs[id] = bad
						}
					}
					bad := ft.NewStorage(visible, badBlobs)
					if unavailable, e := fb.Open(bad, testStoreID); fb.ErrorCode(e) != "files_storage_unavailable" || unavailable != nil {
						t.Fatalf("%s referenced data accepted: %v", damage, e)
					}
					if _, e := fb.Inspect(context.Background(), bad, testStoreID); e == nil {
						t.Fatalf("%s referenced data inspection accepted", damage)
					}
					badImage, afterBadBlobs := bad.Snapshot()
					if !reflect.DeepEqual(visible, badImage) || !reflect.DeepEqual(badBlobs, afterBadBlobs) || bad.OpenReaders() != 0 {
						t.Fatal("unavailable startup changed data or leaked")
					}
					renameNoPayloadWrites(t, bad.Calls())
					for _, call := range bad.Calls() {
						if call == ft.PointIndexWrite {
							t.Fatal("unavailable startup wrote metadata")
						}
					}
					bad.Close()
				}
			})
		}
	}
}

func retainedGenerationImage(t *testing.T, im fb.Image) uint64 {
	t.Helper()
	return uint64(renameImageObject(t, im)["generation"].(float64))
}
