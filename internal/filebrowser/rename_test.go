package filebrowser_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	fb "happy.local/happy/internal/filebrowser"
	ft "happy.local/happy/internal/filebrowser/filebrowsertest"
)

// Decode the proposed wire request through the actual closed production codec.
// Do not introduce a Mutation.Name reference before that field exists.
func renameMutation(t *testing.T, item fb.Item, version uint64, name string) fb.Mutation {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"operation": "rename", "version": version, "fileId": item.ID, "revision": item.Revision, "name": name})
	if err != nil {
		t.Fatal(err)
	}
	var m fb.Mutation
	if err = fb.DecodeExact(raw, &m); err != nil {
		t.Fatalf("valid rename request rejected: %s: %v", raw, err)
	}
	return m
}

// This is a test-only observation of synthetic retained bytes, not an alternate
// disk validator. ValidateImage remains responsible for persistence acceptance.
func renameImageObject(t *testing.T, im fb.Image) map[string]any {
	t.Helper()
	var object map[string]any
	if err := json.Unmarshal(im.Raw, &object); err != nil {
		t.Fatal(err)
	}
	return object
}

func renameNoPayloadWrites(t *testing.T, calls []ft.Point) {
	t.Helper()
	for _, point := range calls {
		switch point {
		case ft.PointCreateBlob, ft.PointWriteBlob, ft.PointSyncBlob, ft.PointCloseBlob, ft.PointRemove, ft.PointRemoveSync:
			t.Fatalf("rename performed payload mutation: %s", point)
		}
	}
}

func renameReadback(t *testing.T, s *fb.Store, a fb.Access, want fb.Receipt) {
	t.Helper()
	got, err := s.Receipt(a, want.PlanID)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("original receipt changed: %+v %v", got, err)
	}
}

func renameExpectedReceipt(t *testing.T, p fb.Plan, got fb.Receipt, status string) {
	t.Helper()
	version := p.Version
	if status == "committed" {
		version++
	}
	want := fb.Receipt{ID: got.ID, PlanID: p.ID, Operation: p.Operation, StoreID: p.StoreID, IdentityVersion: p.IdentityVersion, StageID: p.StageID, PlanDigest: p.Digest, FileID: p.After.ID, BaseVersion: p.Version, ResultVersion: &version, Before: p.Before, After: p.After, Status: status, RecordedAt: got.RecordedAt}
	if status == "unknown" {
		want.ResultVersion = nil
	}
	if got.ID == "" || got.RecordedAt.IsZero() || !reflect.DeepEqual(want, got) {
		t.Fatalf("receipt is not exact approved evidence: %+v", got)
	}
}

func TestFileRenameLifecycle(t *testing.T) {
	for i, payload := range [][]byte{{}, {0, 255, 1, 0}, []byte("<svg onload='synthetic'>\x00</svg>"), bytes.Repeat([]byte{0, 255, 42, 1}, int(fb.MaxFileBytes/4))} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			s, f, a := opened(t)
			published := publish(t, s, a, "Report.txt", payload, key(1))
			original, blobs := f.Snapshot()
			before := renameImageObject(t, original)
			if before["schema"] != float64(1) {
				t.Fatal("ordinary publish unexpectedly migrated private schema")
			}
			snapshot, err := s.List(a)
			if err != nil {
				t.Fatal(err)
			}
			if snapshot.Schema != 2 {
				t.Errorf("initialized public snapshot schema=%d, want2 even on private1", snapshot.Schema)
			}
			callCount := len(f.Calls())
			p, err := s.Preview(a, renameMutation(t, published.After, snapshot.Version, "report.txt"))
			if err != nil {
				t.Fatal(err)
			}
			wantAfter := published.After
			wantAfter.Name = "report.txt"
			wantAfter.Revision++
			if p.Operation != "rename" || p.Before == nil || *p.Before != published.After || p.After != wantAfter || p.StageID != nil || p.Version != snapshot.Version {
				t.Fatalf("rename preview changed immutable metadata: %+v", p)
			}
			previewImage, previewBlobs := f.Snapshot()
			if !reflect.DeepEqual(original, previewImage) || !reflect.DeepEqual(blobs, previewBlobs) || len(f.Calls()) != callCount {
				t.Fatal("preview wrote or accessed retained storage")
			}
			r, err := s.Execute(a, p.ID, key(2))
			if err != nil {
				t.Fatal(err)
			}
			renameExpectedReceipt(t, p, r, "committed")
			final, finalBlobs := f.Snapshot()
			after := renameImageObject(t, final)
			if !reflect.DeepEqual(blobs, finalBlobs) {
				t.Fatal("rename changed blob IDs, count or original bytes")
			}
			renameNoPayloadWrites(t, f.Calls()[callCount:])
			if after["schema"] != float64(2) || after["catalogVersion"] != before["catalogVersion"].(float64)+1 || after["generation"] != before["generation"].(float64)+2 {
				t.Fatal("rename did not persist exactly intent plus one catalog commit")
			}
			// Replace only Name and Revision in the previous record projection. All
			// private owner/epoch/blob fields must remain byte-for-byte equivalent.
			records := before["records"].([]any)
			item := records[0].(map[string]any)["item"].(map[string]any)
			item["name"] = wantAfter.Name
			item["revision"] = float64(wantAfter.Revision)
			if !reflect.DeepEqual(records, after["records"]) || !reflect.DeepEqual(before["stages"], after["stages"]) || !reflect.DeepEqual(before["intents"], after["intents"]) {
				t.Fatal("rename changed records beyond name/revision, stages or retained intents")
			}
			if len(after["receipts"].([]any)) != len(before["receipts"].([]any))+1 {
				t.Fatal("rename did not append one original terminal receipt")
			}
			if _, err = fb.ValidateImage(final.Raw, testStoreID); err != nil {
				t.Fatalf("committed rename image invalid: %v", err)
			}
			renameReadback(t, s, a, published)
			renameReadback(t, s, a, r)
			snapshot, err = s.List(a)
			if err != nil || snapshot.Blocked || snapshot.Schema != 2 || snapshot.Version != p.Version+1 || len(snapshot.Items) != 1 || snapshot.Items[0] != wantAfter {
				t.Fatalf("authoritative renamed catalog: %+v %v", snapshot, err)
			}
			old := fb.DownloadRequest{FileID: published.FileID, Revision: published.After.Revision, SHA256: published.After.SHA256}
			if err = s.Download(context.Background(), a, old, io.Discard); err == nil {
				t.Fatal("old revision still downloadable")
			}
			old.Revision = wantAfter.Revision
			var downloaded bytes.Buffer
			if err = s.Download(context.Background(), a, old, &downloaded); err != nil || !bytes.Equal(downloaded.Bytes(), payload) {
				t.Fatalf("renamed revision changed original bytes: %v", err)
			}
			// A repeat returns exactly the original receipt with no I/O; neither a
			// changed key nor reuse of the key for another plan is an execute.
			unchanged, sameBlobs := f.Snapshot()
			callCount = len(f.Calls())
			again, err := s.Execute(a, p.ID, key(2))
			if err != nil || !reflect.DeepEqual(again, r) {
				t.Fatalf("repeat receipt: %+v %v", again, err)
			}
			if _, err = s.Execute(a, p.ID, key(3)); fb.ErrorCode(err) != "files_conflict" {
				t.Fatalf("changed key accepted: %v", err)
			}
			p2, err := s.Preview(a, renameMutation(t, wantAfter, snapshot.Version, "third.txt"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err = s.Execute(a, p2.ID, key(2)); fb.ErrorCode(err) != "files_conflict" {
				t.Fatalf("used key rebound to another plan: %v", err)
			}
			if err = s.Cancel(a, p2.ID); err != nil {
				t.Fatal(err)
			}
			afterReplay, replayBlobs := f.Snapshot()
			if !reflect.DeepEqual(unchanged, afterReplay) || !reflect.DeepEqual(sameBlobs, replayBlobs) || len(f.Calls()) != callCount {
				t.Fatal("repeat, refused key or cancelled preview wrote storage")
			}
			if err = s.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := fb.Open(f.Reopen(), testStoreID)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			fresh := access("owner", "epoch", "fresh-session")
			renameReadback(t, reopened, fresh, published)
			renameReadback(t, reopened, fresh, r)
			snapshot, err = reopened.List(fresh)
			if err != nil || snapshot.Blocked || len(snapshot.Items) != 1 || snapshot.Items[0] != wantAfter {
				t.Fatalf("reopened committed rename: %+v %v", snapshot, err)
			}
		})
	}
}

func TestFileRenameStageReservationRace(t *testing.T) {
	s, f, a := opened(t)
	published := publish(t, s, a, "source.txt", []byte("synthetic original"), key(1))
	snapshot, err := s.List(a)
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.Preview(a, renameMutation(t, published.After, snapshot.Version, "Straße.txt"))
	if err != nil {
		t.Fatal(err)
	}
	// Deterministic ordering: preview finishes, then another session of this
	// owner reserves the Unicode-fold-equivalent destination before Execute.
	otherSession := access("owner", "epoch", "second-session")
	reserved, err := s.Reserve(otherSession, "STRASSE.txt", 0)
	if err != nil {
		t.Fatal(err)
	}
	staged, err := s.List(a)
	if err != nil || staged.Version != snapshot.Version {
		t.Fatalf("stage changed catalogVersion: %+v %v", staged, err)
	}
	before, blobs := f.Snapshot()
	prior := renameImageObject(t, before)
	callCount := len(f.Calls())
	r, err := s.Execute(a, p.ID, key(2))
	if err != nil {
		t.Fatalf("recognized target race must not become storage failure: %v", err)
	}
	renameExpectedReceipt(t, p, r, "not_applied")
	after, afterBlobs := f.Snapshot()
	current := renameImageObject(t, after)
	if !reflect.DeepEqual(blobs, afterBlobs) || !reflect.DeepEqual(prior["records"], current["records"]) || !reflect.DeepEqual(prior["stages"], current["stages"]) || !reflect.DeepEqual(prior["intents"], current["intents"]) || current["catalogVersion"] != prior["catalogVersion"] {
		t.Fatal("not_applied race changed source, stage, blobs, intents or catalog")
	}
	if current["schema"] != float64(2) || current["generation"] != prior["generation"].(float64)+1 || len(current["receipts"].([]any)) != len(prior["receipts"].([]any))+1 {
		t.Fatal("not_applied rename did not durably retain first schema2 evidence")
	}
	if _, err = fb.ValidateImage(after.Raw, testStoreID); err != nil {
		t.Fatal(err)
	}
	renameNoPayloadWrites(t, f.Calls()[callCount:])
	if blocked, closed := s.AuthorityState(); blocked || closed {
		t.Fatal("recognized name collision fenced the module")
	}
	stage, err := s.ReadStage(otherSession, reserved.ID)
	if err != nil || !reflect.DeepEqual(stage, reserved) {
		t.Fatalf("competing reservation changed: %+v %v", stage, err)
	}
	snapshot, err = s.List(a)
	if err != nil || snapshot.Blocked || snapshot.Version != p.Version || len(snapshot.Items) != 1 || snapshot.Items[0] != published.After {
		t.Fatalf("race catalog: %+v %v", snapshot, err)
	}
	renameReadback(t, s, a, published)
	renameReadback(t, s, access("owner", "epoch", "receipt-session"), r)
	unchanged, unchangedBlobs := f.Snapshot()
	callCount = len(f.Calls())
	again, err := s.Execute(a, p.ID, key(2))
	if err != nil || !reflect.DeepEqual(again, r) {
		t.Fatalf("not_applied original replay: %+v %v", again, err)
	}
	if _, err = s.Execute(a, p.ID, key(3)); fb.ErrorCode(err) != "files_conflict" {
		t.Fatalf("race consumed plan/key incorrectly: %v", err)
	}
	final, finalBlobs := f.Snapshot()
	if !reflect.DeepEqual(unchanged, final) || !reflect.DeepEqual(unchangedBlobs, finalBlobs) || len(f.Calls()) != callCount {
		t.Fatal("race original receipt replay wrote storage")
	}
}

func TestFileRenameNamesAndIsolation(t *testing.T) {
	t.Run("own-case-only-and-exact-no-change", func(t *testing.T) {
		s, f, a := opened(t)
		r := publish(t, s, a, "Report.txt", []byte("synthetic"), key(1))
		before, blobs := f.Snapshot()
		if _, err := s.Preview(a, renameMutation(t, r.After, 1, "Report.txt")); fb.ErrorCode(err) != "files_conflict" {
			t.Fatalf("exact no-change rename: %v", err)
		}
		p, err := s.Preview(a, renameMutation(t, r.After, 1, "report.txt"))
		if err != nil || p.After.Name != "report.txt" {
			t.Fatalf("own-source case-only collision: %+v %v", p, err)
		}
		after, ab := f.Snapshot()
		if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(blobs, ab) {
			t.Fatal("name previews changed storage")
		}
	})
	for _, targetState := range []string{"active", "trash", "reserved", "uploading", "ready"} {
		t.Run("collision/"+targetState, func(t *testing.T) {
			s, f, a := opened(t)
			source := publish(t, s, a, "source.txt", []byte("source"), key(1))
			second := access("owner", "epoch", "second-session")
			var barrier *ft.Barrier
			var done chan error
			switch targetState {
			case "active", "trash":
				target := publish(t, s, second, "Straße.txt", []byte("target"), key(2))
				if targetState == "trash" {
					p, err := s.Preview(second, fb.Mutation{Operation: "trash", Version: 2, FileID: target.FileID, Revision: target.After.Revision})
					if err != nil {
						t.Fatal(err)
					}
					if _, err = s.Execute(second, p.ID, key(3)); err != nil {
						t.Fatal(err)
					}
				}
			case "ready":
				upload(t, s, second, "Straße.txt", []byte("stage"))
			case "reserved", "uploading":
				st, err := s.Reserve(second, "Straße.txt", 1)
				if err != nil {
					t.Fatal(err)
				}
				if targetState == "uploading" {
					barrier = f.Pause(ft.PointWriteBlob)
					t.Cleanup(barrier.Release)
					done = make(chan error, 1)
					go func() {
						_, err := s.Upload(context.Background(), second, st.ID, bytes.NewReader([]byte("x")))
						done <- err
					}()
					reachedDeadline := time.NewTimer(10 * time.Second)
					defer reachedDeadline.Stop()
					select {
					case <-barrier.Reached:
					case err := <-done:
						t.Fatalf("Upload ended before %s checkpoint: %v", ft.PointWriteBlob, err)
					case <-reachedDeadline.C:
						t.Fatalf("Upload did not reach %s checkpoint within 10 seconds", ft.PointWriteBlob)
					}
				}
			}
			// Release blocked payload I/O after Preview even when the test fails.
			// These checkpoints do not hold the metadata transaction token.
			if barrier != nil {
				defer func() {
					barrier.Release()
					finishedDeadline := time.NewTimer(10 * time.Second)
					defer finishedDeadline.Stop()
					select {
					case err := <-done:
						if err != nil {
							t.Errorf("stage operation: %v", err)
						}
					case <-finishedDeadline.C:
						t.Error("Upload did not finish within 10 seconds after checkpoint release")
					}
				}()
			}
			snap, err := s.List(a)
			if err != nil {
				t.Fatal(err)
			}
			before, blobs := f.Snapshot()
			if _, err = s.Preview(a, renameMutation(t, source.After, snap.Version, "STRASSE.txt")); fb.ErrorCode(err) != "files_name_conflict" {
				t.Fatalf("canonical %s collision: %v", targetState, err)
			}
			after, ab := f.Snapshot()
			if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(blobs, ab) {
				t.Fatal("collision preview changed storage")
			}
		})
	}
	t.Run("trashed-source-requires-restore", func(t *testing.T) {
		s, f, a := opened(t)
		r := publish(t, s, a, "source.txt", nil, key(1))
		p, err := s.Preview(a, fb.Mutation{Operation: "trash", Version: 1, FileID: r.FileID, Revision: 1})
		if err != nil {
			t.Fatal(err)
		}
		trashed, err := s.Execute(a, p.ID, key(2))
		if err != nil {
			t.Fatal(err)
		}
		before, blobs := f.Snapshot()
		if _, err = s.Preview(a, renameMutation(t, trashed.After, 2, "new.txt")); fb.ErrorCode(err) != "files_conflict" {
			t.Fatalf("trash renamed without restore: %v", err)
		}
		after, ab := f.Snapshot()
		if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(blobs, ab) {
			t.Fatal("trash rename preview changed storage")
		}
	})
	for _, foreign := range []struct{ name, owner, epoch string }{{"other-owner", "other", "epoch"}, {"other-epoch", "owner", "other-epoch"}} {
		for _, targetState := range []string{"active", "stage"} {
			t.Run(foreign.name+"/"+targetState, func(t *testing.T) {
				s, f, a := opened(t)
				source := publish(t, s, a, "source.txt", []byte("source"), key(1))
				other := access(foreign.owner, foreign.epoch, "foreign-session")
				if targetState == "active" {
					publish(t, s, other, "Straße.txt", []byte("private target"), key(2))
				} else if _, err := s.Reserve(other, "Straße.txt", 0); err != nil {
					t.Fatal(err)
				}
				snap, err := s.List(a)
				if err != nil || len(snap.Items) != 1 || snap.Items[0] != source.After || len(snap.Stages) != 0 || len(snap.Receipts) != 1 {
					t.Fatalf("foreign names leaked: %+v %v", snap, err)
				}
				before, blobs := f.Snapshot()
				if _, err = s.Preview(other, renameMutation(t, source.After, snap.Version, "stolen.txt")); fb.ErrorCode(err) != "files_not_found" {
					t.Fatalf("foreign source was exposed: %v", err)
				}
				p, err := s.Preview(a, renameMutation(t, source.After, snap.Version, "STRASSE.txt"))
				if err != nil {
					t.Fatalf("foreign name blocked owner rename: %v", err)
				}
				afterPreview, previewBlobs := f.Snapshot()
				if !reflect.DeepEqual(before, afterPreview) || !reflect.DeepEqual(blobs, previewBlobs) {
					t.Fatal("isolation previews wrote storage")
				}
				r, err := s.Execute(a, p.ID, key(3))
				if err != nil {
					t.Fatalf("foreign target blocked execute: %v", err)
				}
				renameExpectedReceipt(t, p, r, "committed")
				if _, err = s.Receipt(other, r.PlanID); fb.ErrorCode(err) != "files_not_found" {
					t.Fatalf("rename receipt crossed owner/epoch: %v", err)
				}
			})
		}
	}
}

// These cases catch treating a recognized, no-longer-applicable rename as a
// storage failure or rewriting its original approved versions and digest.
func TestFileRenameRecognizedNotApplied(t *testing.T) {
	for _, reason := range []string{"cancelled", "expired", "stale-source", "stale-catalog", "occupied-target"} {
		t.Run(reason, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, f, a := opened(t)
				source := publish(t, s, a, "source", []byte("owned original"), key(1))
				p, err := s.Preview(a, renameMutation(t, source.After, 1, "destination"))
				if err != nil {
					t.Fatal(err)
				}
				var occupied *fb.Stage
				switch reason {
				case "cancelled":
					if err = s.Cancel(a, p.ID); err != nil {
						t.Fatal(err)
					}
				case "expired":
					time.Sleep(fb.PreviewLifetime + time.Nanosecond)
				case "stale-source":
					trash, e := s.Preview(a, fb.Mutation{Operation: "trash", Version: 1, FileID: source.FileID, Revision: 1})
					if e != nil {
						t.Fatal(e)
					}
					if _, e = s.Execute(a, trash.ID, key(2)); e != nil {
						t.Fatal(e)
					}
				case "stale-catalog":
					publish(t, s, a, "unrelated", nil, key(2))
				case "occupied-target":
					st, e := s.Reserve(access("owner", "epoch", "other-session"), "DESTINATION", 0)
					if e != nil {
						t.Fatal(e)
					}
					occupied = &st
				}
				before, blobs := f.Snapshot()
				calls := len(f.Calls())
				r, err := s.Execute(a, p.ID, key(3))
				if err != nil {
					t.Fatal(err)
				}
				renameExpectedReceipt(t, p, r, "not_applied")
				after, retained := f.Snapshot()
				old, current := renameImageObject(t, before), renameImageObject(t, after)
				if !reflect.DeepEqual(blobs, retained) || !reflect.DeepEqual(old["records"], current["records"]) || !reflect.DeepEqual(old["stages"], current["stages"]) || !reflect.DeepEqual(old["intents"], current["intents"]) || old["catalogVersion"] != current["catalogVersion"] || current["generation"] != old["generation"].(float64)+1 || current["schema"] != float64(2) {
					t.Fatal("not_applied changed catalog/payload or failed atomic first schema2 evidence")
				}
				renameNoPayloadWrites(t, f.Calls()[calls:])
				if _, err = fb.ValidateImage(after.Raw, testStoreID); err != nil {
					t.Fatal(err)
				}
				if blocked, closed := s.AuthorityState(); blocked || closed {
					t.Fatal("recognized refusal fenced store")
				}
				renameReadback(t, s, a, source)
				renameReadback(t, s, a, r)
				if occupied != nil {
					if err = s.CancelStage(access("owner", "epoch", "other-session"), occupied.ID); err != nil {
						t.Fatal(err)
					}
				}
				// New current occupancy must never retroactively invalidate this
				// historical not_applied evidence, including the first schema2 image.
				publish(t, s, a, "DESTINATION", nil, key(4))
				stable, stableBlobs := f.Snapshot()
				if err = s.Close(); err != nil {
					t.Fatal(err)
				}
				next := f.Reopen()
				reopened, err := fb.Open(next, testStoreID)
				if err != nil {
					t.Fatal(err)
				}
				defer reopened.Close()
				fresh := access("owner", "epoch", "new-session")
				renameReadback(t, reopened, fresh, r)
				again, err := reopened.Execute(fresh, p.ID, key(3))
				if err != nil || !reflect.DeepEqual(again, r) {
					t.Fatalf("terminal replay %+v %v", again, err)
				}
				if _, err = reopened.Execute(fresh, p.ID, key(5)); fb.ErrorCode(err) != "files_conflict" {
					t.Fatal(err)
				}
				snap, err := reopened.List(fresh)
				if err != nil || snap.Blocked {
					t.Fatalf("reopened history %+v %v", snap, err)
				}
				end, endBlobs := next.Snapshot()
				if !reflect.DeepEqual(stable, end) || !reflect.DeepEqual(stableBlobs, endBlobs) {
					t.Fatal("reopen/replay rewrote evidence")
				}
				renameNoPayloadWrites(t, next.Calls())
			})
		})
	}
}

// A returned plan is display metadata, not mutable transaction input.
func TestFileRenameDetachedPlan(t *testing.T) {
	s, _, a := opened(t)
	source := publish(t, s, a, "source", []byte("original"), key(1))
	p, err := s.Preview(a, renameMutation(t, source.After, 1, "approved"))
	if err != nil {
		t.Fatal(err)
	}
	approved := p
	before := *p.Before
	approved.Before = &before
	p.Before.Name = "caller-changed-before"
	p.After.Name = "caller-changed-after"
	p.Digest = strings.Repeat("0", 64)
	p.Version = 0
	r, err := s.Execute(a, p.ID, key(2))
	if err != nil {
		t.Fatal(err)
	}
	renameExpectedReceipt(t, approved, r, "committed")
}

func TestFileRenameConcurrentPreviews(t *testing.T) {
	for _, sameSource := range []bool{true, false} {
		t.Run(fmt.Sprintf("same-source=%v", sameSource), func(t *testing.T) {
			s, f, a := opened(t)
			first := publish(t, s, a, "one", []byte("one"), key(1))
			second := publish(t, s, a, "two", []byte("two"), key(2))
			target := second
			if sameSource {
				target = first
			}
			p1, err := s.Preview(a, renameMutation(t, first.After, 2, "first-target"))
			if err != nil {
				t.Fatal(err)
			}
			p2, err := s.Preview(a, renameMutation(t, target.After, 2, "second-target"))
			if err != nil {
				t.Fatal(err)
			}
			_, blobs := f.Snapshot()
			bar := f.Pause(ft.PointDirectorySync)
			defer bar.Release()
			type result struct {
				receipt fb.Receipt
				err     error
			}
			one, two := make(chan result, 1), make(chan result, 1)
			go func() { r, e := s.Execute(a, p1.ID, key(3)); one <- result{r, e} }()
			reached(t, bar.Reached)
			waiting := &observedContext{Access: access("owner", "epoch", "session"), entered: make(chan struct{})}
			admit := waiting.PauseAdmission()
			defer admit.Release()
			go func() { r, e := s.Execute(waiting, p2.ID, key(4)); two <- result{r, e} }()
			reached(t, waiting.entered)
			select {
			case <-admit.Reached:
				t.Fatal("competing execute bypassed held writer token")
			case r := <-two:
				t.Fatalf("competing execute did not wait: %+v", r)
			default:
			}
			bar.Release()
			r1 := <-one
			if r1.err != nil {
				t.Fatal(r1.err)
			}
			renameExpectedReceipt(t, p1, r1.receipt, "committed")
			reached(t, admit.Reached)
			admit.Release()
			r2 := <-two
			if r2.err != nil {
				t.Fatal(r2.err)
			}
			renameExpectedReceipt(t, p2, r2.receipt, "not_applied")
			snap, err := s.List(a)
			if err != nil || snap.Blocked || snap.Version != 3 || len(snap.Items) != 2 {
				t.Fatalf("competing plans %+v %v", snap, err)
			}
			for _, item := range snap.Items {
				if item.ID == first.FileID && item != p1.After {
					t.Fatal("first rename lost")
				}
				if item.ID != first.FileID && item != second.After {
					t.Fatal("unrelated source changed")
				}
			}
			_, retained := f.Snapshot()
			if !reflect.DeepEqual(blobs, retained) {
				t.Fatal("competing rename changed bytes")
			}
			renameReadback(t, s, a, r1.receipt)
			renameReadback(t, s, a, r2.receipt)
			if _, err = s.Execute(a, p2.ID, key(3)); fb.ErrorCode(err) != "files_conflict" {
				t.Fatal("key rebound", err)
			}
		})
	}
}

func TestFileRenameAdmissionRevocation(t *testing.T) {
	for _, when := range []string{"before", "after"} {
		t.Run(when, func(t *testing.T) {
			s, f, a := opened(t)
			source := publish(t, s, a, "source", []byte("original"), key(1))
			p, err := s.Preview(a, renameMutation(t, source.After, 1, "renamed"))
			if err != nil {
				t.Fatal(err)
			}
			before, blobs := f.Snapshot()
			calls := len(f.Calls())
			var bar *ft.Barrier
			if when == "before" {
				bar = a.PauseAdmission()
			} else {
				bar = f.Pause(ft.PointOpenBlob)
			}
			defer bar.Release()
			done := make(chan error, 1)
			go func() { _, e := s.Execute(a, p.ID, key(2)); done <- e }()
			reached(t, bar.Reached)
			a.Revoke()
			bar.Release()
			err = <-done
			fresh := access("owner", "epoch", "session")
			if when == "before" {
				if fb.ErrorCode(err) != "files_forbidden" {
					t.Fatalf("pre-admission revoke %v", err)
				}
				after, retained := f.Snapshot()
				if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(blobs, retained) || len(f.Calls()) != calls {
					t.Fatal("revoked execute wrote or consumed storage")
				}
				if _, err = s.Receipt(fresh, p.ID); fb.ErrorCode(err) != "files_not_found" {
					t.Fatal("pre-admission revoke invented evidence")
				}
				// Same live process, original session and preview, no admission:
				// this is the one case where retry is known to be safe.
				if _, err = s.Execute(fresh, p.ID, key(2)); err != nil {
					t.Fatal(err)
				}
			} else if err != nil {
				t.Fatalf("post-admission revoke recalled accepted rename: %v", err)
			}
			r, err := s.Receipt(fresh, p.ID)
			if err != nil {
				t.Fatal(err)
			}
			renameExpectedReceipt(t, p, r, "committed")
			renameNoPayloadWrites(t, f.Calls()[calls:])
		})
	}
}

// The writer barrier is between chunks, after the first complete synthetic
// chunk has been delivered. Removing the streaming revision check must fail it.
type renameChunkWriter struct {
	bytes.Buffer
	reached chan struct{}
	resume  chan struct{}
	first   bool
}

func (w *renameChunkWriter) Write(p []byte) (int, error) {
	n, err := w.Buffer.Write(p)
	if !w.first {
		w.first = true
		close(w.reached)
		<-w.resume
	}
	return n, err
}
func TestFileRenameDownloadRevisionFence(t *testing.T) {
	s, f, a := opened(t)
	payload := bytes.Repeat([]byte{0, 255, 3, 9}, 256*1024)
	source := publish(t, s, a, "large", payload, key(1))
	_, blobs := f.Snapshot()
	dl, err := s.PrepareDownload(context.Background(), a, fb.DownloadRequest{FileID: source.FileID, Revision: 1, SHA256: source.After.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	defer dl.Close()
	w := &renameChunkWriter{reached: make(chan struct{}), resume: make(chan struct{})}
	defer func() {
		select {
		case <-w.resume:
		default:
			close(w.resume)
		}
	}()
	done := make(chan error, 1)
	go func() { _, e := dl.WriteTo(w); done <- e }()
	reached(t, w.reached)
	p, err := s.Preview(a, renameMutation(t, source.After, 1, "renamed-large"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Execute(a, p.ID, key(2)); err != nil {
		t.Fatal(err)
	}
	close(w.resume)
	if err = <-done; fb.ErrorCode(err) != "files_conflict" || w.Len() != fb.CopyBufferBytes || !bytes.Equal(w.Bytes(), payload[:fb.CopyBufferBytes]) {
		t.Fatalf("old revision completed/changed after rename: n=%d err=%v", w.Len(), err)
	}
	if err = dl.Close(); err != nil {
		t.Fatal(err)
	}
	var dst bytes.Buffer
	if err = s.Download(context.Background(), a, fb.DownloadRequest{FileID: source.FileID, Revision: 2, SHA256: source.After.SHA256}, &dst); err != nil || !bytes.Equal(dst.Bytes(), payload) {
		t.Fatalf("new revision original bytes %v", err)
	}
	_, retained := f.Snapshot()
	if !reflect.DeepEqual(blobs, retained) || f.OpenReaders() != 0 {
		t.Fatal("download race changed bytes or leaked descriptors")
	}
}

func TestFileRenameHeldTokenCollisionRecheck(t *testing.T) {
	s, f, a := opened(t)
	source := publish(t, s, a, "source", []byte("original"), key(1))
	p, err := s.Preview(a, renameMutation(t, source.After, 1, "Straße"))
	if err != nil {
		t.Fatal(err)
	}
	bar := f.Pause(ft.PointDirectorySync)
	defer bar.Release()
	reserved := make(chan error, 1)
	go func() { _, e := s.Reserve(access("owner", "epoch", "other-session"), "STRASSE", 0); reserved <- e }()
	reached(t, bar.Reached)
	// Reserve has not published its RAM snapshot, and still owns the writer.
	waiting := &observedContext{Access: access("owner", "epoch", "session"), entered: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		r, e := s.Execute(waiting, p.ID, key(2))
		if e == nil && r.Status != "not_applied" {
			e = fmt.Errorf("occupied target applied: %s", r.Status)
		}
		done <- e
	}()
	reached(t, waiting.entered)
	bar.Release()
	if err = <-reserved; err != nil {
		t.Fatal(err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	r, err := s.Receipt(a, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	renameExpectedReceipt(t, p, r, "not_applied")
	snap, err := s.List(a)
	if err != nil || snap.Blocked || snap.Version != 1 || snap.Items[0] != source.After {
		t.Fatalf("held-token collision %+v %v", snap, err)
	}
}
