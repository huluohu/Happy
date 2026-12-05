package filebrowser_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	fb "happy.local/happy/internal/filebrowser"
	ft "happy.local/happy/internal/filebrowser/filebrowsertest"
)

// This test-owned persisted fixture is explicit private wire input, not a
// production encoder or a replacement for the reviewed storage/access fakes.
func catalogFixture(t *testing.T, owners []string, sizes []int64, names []string, extraReceipts int) ([]byte, map[fb.BlobID][]byte) {
	t.Helper()
	var doc map[string]any
	if e := json.Unmarshal(initial(t), &doc); e != nil {
		t.Fatal(e)
	}
	records := []any{}
	receipts := []any{}
	blobs := map[fb.BlobID][]byte{}
	now := time.Now().UTC()
	empty := sha256.Sum256(nil)
	for i, owner := range owners {
		n := int64(0)
		if sizes != nil {
			n = sizes[i]
		}
		payload := make([]byte, n)
		hash := sha256.Sum256(payload)
		name := fmt.Sprintf("file-%03d", i)
		if names != nil {
			name = names[i]
		}
		item := fb.Item{ID: fmt.Sprintf("f-%032x", i+1), Name: name, Bytes: n, SHA256: hex.EncodeToString(hash[:]), Revision: 1}
		blob := fb.BlobID(fmt.Sprintf("b-%032x", i+1))
		blobs[blob] = payload
		stage := fmt.Sprintf("s-%032x", i+1)
		plan := fb.Plan{Operation: "publish", StoreID: testStoreID, IdentityVersion: 1, Version: uint64(i), After: item, StageID: &stage}
		digest, e := fb.PlanDigest(plan)
		if e != nil {
			t.Fatal(e)
		}
		version := uint64(i + 1)
		receipt := fb.Receipt{ID: fmt.Sprintf("r-%032x", i+1), PlanID: fmt.Sprintf("p-%032x", i+1), Operation: "publish", StoreID: testStoreID, IdentityVersion: 1, StageID: &stage, PlanDigest: digest, FileID: item.ID, BaseVersion: uint64(i), ResultVersion: &version, After: item, Status: "committed", RecordedAt: now}
		kh := sha256.Sum256([]byte(key(i + 1)))
		records = append(records, map[string]any{"ownerId": identityID(owner), "ownerEpoch": identityID("epoch"), "blobId": blob, "item": item})
		receipts = append(receipts, map[string]any{"ownerId": identityID(owner), "ownerEpoch": identityID("epoch"), "keyHash": hex.EncodeToString(kh[:]), "receipt": receipt})
	}
	for i := len(owners); i < len(owners)+extraReceipts; i++ {
		stage := fmt.Sprintf("s-%032x", i+1)
		name := fmt.Sprintf("not-applied-%d", i)
		if names != nil && len(names) > len(owners) {
			name = names[len(owners)]
		}
		item := fb.Item{ID: fmt.Sprintf("f-%032x", i+1), Name: name, Bytes: 0, SHA256: hex.EncodeToString(empty[:]), Revision: 1}
		plan := fb.Plan{Operation: "publish", StoreID: testStoreID, IdentityVersion: 1, Version: uint64(len(owners)), After: item, StageID: &stage}
		digest, e := fb.PlanDigest(plan)
		if e != nil {
			t.Fatal(e)
		}
		version := uint64(len(owners))
		r := fb.Receipt{ID: fmt.Sprintf("r-%032x", i+1), PlanID: fmt.Sprintf("p-%032x", i+1), Operation: "publish", StoreID: testStoreID, IdentityVersion: 1, StageID: &stage, PlanDigest: digest, FileID: item.ID, BaseVersion: version, ResultVersion: &version, After: item, Status: "not_applied", RecordedAt: now}
		kh := sha256.Sum256([]byte(key(i + 1)))
		owner := fmt.Sprintf("history-%d", i/256)
		if len(owners) > 0 {
			owner = owners[0]
		}
		receipts = append(receipts, map[string]any{"ownerId": identityID(owner), "ownerEpoch": identityID("epoch"), "keyHash": hex.EncodeToString(kh[:]), "receipt": r})
	}
	doc["records"] = records
	doc["receipts"] = receipts
	doc["catalogVersion"] = len(owners)
	doc["generation"] = 2*(len(owners)+extraReceipts) + 1
	raw, e := json.Marshal(doc)
	if e != nil {
		t.Fatal(e)
	}
	return raw, blobs
}
func openFixture(t *testing.T, raw []byte, blobs map[fb.BlobID][]byte) (*fb.Store, *ft.Storage) {
	t.Helper()
	f := ft.NewStorage(image(raw), blobs)
	s, e := fb.Open(f, testStoreID)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.Close() })
	return s, f
}
func TestFileCapacityBoundaries(t *testing.T) {
	t.Run("owner65", func(t *testing.T) {
		owners := make([]string, 64)
		for i := range owners {
			owners[i] = "owner"
		}
		raw, b := catalogFixture(t, owners, nil, nil, 0)
		s, f := openFixture(t, raw, b)
		before, _ := f.Snapshot()
		if _, e := s.Reserve(access("owner", "epoch", "new"), "65th", 0); fb.ErrorCode(e) != "files_capacity" {
			t.Fatalf("65th file %v", e)
		}
		after, _ := f.Snapshot()
		if !bytes.Equal(before.Raw, after.Raw) {
			t.Fatal("capacity wrote metadata")
		}
	})
	t.Run("total257", func(t *testing.T) {
		owners := make([]string, 256)
		for i := range owners {
			owners[i] = fmt.Sprintf("owner-%d", i/64)
		}
		raw, b := catalogFixture(t, owners, nil, nil, 0)
		s, _ := openFixture(t, raw, b)
		if _, e := s.Reserve(access("new", "epoch", "new"), "257th", 0); fb.ErrorCode(e) != "files_capacity" {
			t.Fatalf("257th file %v", e)
		}
	})
	t.Run("payload", func(t *testing.T) {
		owners := make([]string, 8)
		sizes := make([]int64, 8)
		for i := range owners {
			owners[i] = "owner"
			sizes[i] = fb.MaxFileBytes
		}
		sizes[7] = fb.MaxPayloadBytes - 7*fb.MaxFileBytes - 1
		raw, b := catalogFixture(t, owners, sizes, nil, 0)
		s, _ := openFixture(t, raw, b)
		a := access("owner", "epoch", "a")
		if _, e := s.Reserve(a, "last-byte", 1); e != nil {
			t.Fatalf("exact capacity %v", e)
		}
		if _, e := s.Reserve(access("other", "epoch", "b"), "over", 1); fb.ErrorCode(e) != "files_capacity" {
			t.Fatalf("capacity+1 %v", e)
		}
	})
	t.Run("owner_receipt257", func(t *testing.T) {
		raw, b := catalogFixture(t, []string{"owner"}, nil, nil, 255)
		s, _ := openFixture(t, raw, b)
		a := access("owner", "epoch", "new")
		if _, e := s.Preview(a, fb.Mutation{Operation: "trash", Version: 1, FileID: "f-00000000000000000000000000000001", Revision: 1}); fb.ErrorCode(e) != "files_capacity" {
			t.Fatalf("257th receipt %v", e)
		}
	})
	t.Run("total_receipt1025", func(t *testing.T) {
		raw, b := catalogFixture(t, nil, nil, nil, 1024)
		s, _ := openFixture(t, raw, b)
		a := access("new", "epoch", "new")
		st := upload(t, s, a, "new", nil)
		if _, e := s.Preview(a, fb.Mutation{Operation: "publish", Version: 0, StageID: st.ID}); fb.ErrorCode(e) != "files_capacity" {
			t.Fatalf("1025th receipt %v", e)
		}
	})
}
func TestFileInspectReferencedStage(t *testing.T) {
	s, f, a := opened(t)
	st := upload(t, s, a, "checked", []byte("blob"))
	raw, blobs := f.Snapshot()
	s.Close()
	var doc map[string]any
	json.Unmarshal(raw.Raw, &doc)
	stages := doc["stages"].([]any)
	stage := stages[0].(map[string]any)["stage"].(map[string]any)
	stage["expiresAt"] = "2001-01-01T00:00:00Z"
	expired, _ := json.Marshal(doc)
	f = ft.NewStorage(image(expired), blobs)
	before, b := f.Snapshot()
	if _, e := fb.Inspect(context.Background(), f, testStoreID); e != nil {
		t.Fatal(e)
	}
	after, ab := f.Snapshot()
	if !bytes.Equal(before.Raw, after.Raw) || len(b) != len(ab) || f.OpenReaders() != 0 {
		t.Fatal("read-only expiry changed evidence")
	}
	for id := range blobs {
		blobs[id] = []byte("evil")
	}
	bad := ft.NewStorage(image(expired), blobs)
	if _, e := fb.Inspect(context.Background(), bad, testStoreID); e == nil {
		t.Fatal("bad stage hash accepted")
	}
	if bad.OpenReaders() != 0 {
		t.Fatal("error reader leak")
	}
	// A crash after the uploading index but before exclusive blob creation is a
	// known uncommitted reservation, not a fabricated ready reference.
	stage["status"] = "uploading"
	stage["sha256"] = nil
	missing, _ := json.Marshal(doc)
	f = ft.NewStorage(image(missing), nil)
	if _, e := fb.Inspect(context.Background(), f, testStoreID); e != nil {
		t.Fatalf("uncommitted pre-create window: %v", e)
	}
	re, e := fb.Open(f, testStoreID)
	if e != nil {
		t.Fatal(e)
	}
	defer re.Close()
	if _, e = re.ReadStage(a, st.ID); e == nil {
		t.Fatal("old upload resumed")
	}
}
func TestFileDiskRejectsContradictions(t *testing.T) {
	raw, _ := catalogFixture(t, []string{"owner"}, nil, nil, 0)
	for _, change := range []func(map[string]any){
		func(d map[string]any) { d["catalogVersion"] = 2 },
		func(d map[string]any) { d["receipts"] = []any{} },
		func(d map[string]any) {
			d["records"].([]any)[0].(map[string]any)["item"].(map[string]any)["revision"] = 2
		},
		func(d map[string]any) { d["records"].([]any)[0].(map[string]any)["ownerEpoch"] = "other" },
		func(d map[string]any) { r := d["receipts"].([]any)[0]; d["receipts"] = []any{r, r} },
		func(d map[string]any) { d["records"].([]any)[0].(map[string]any)["blobId"] = "../bad" },
	} {
		var d map[string]any
		json.Unmarshal(raw, &d)
		change(d)
		bad, _ := json.Marshal(d)
		if _, e := fb.ValidateImage(bad, testStoreID); e == nil {
			t.Fatalf("contradiction accepted %s", bad)
		}
	}
	if _, e := fb.ValidateImage([]byte(strings.Replace(string(raw), `"ownerId":"`+identityID("owner")+`"`, `"ownerId":"\ud800"`, 1)), testStoreID); e == nil {
		t.Fatal("invalid unicode owner accepted")
	}
}
func TestFileInspectRetainsDescriptorContinuity(t *testing.T) {
	s, f, a := opened(t)
	_ = upload(t, s, a, "continuity", []byte("good"))
	_, blobs := f.Snapshot()
	var id fb.BlobID
	for k := range blobs {
		id = k
	}
	first := f.Pause(ft.PointLoad)
	done := make(chan error, 1)
	go func() { _, e := fb.Inspect(context.Background(), f, testStoreID); done <- e }()
	<-first.Reached
	last := f.Pause(ft.PointLoad)
	first.Release()
	<-last.Reached
	other := f.Reopen()
	if e := other.RemoveBlob(id); e != nil {
		t.Fatal(e)
	}
	w, e := other.CreateBlob(id)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = w.Write([]byte("evil")); e != nil {
		t.Fatal(e)
	}
	if e = w.Sync(); e != nil {
		t.Fatal(e)
	}
	if e = w.Close(); e != nil {
		t.Fatal(e)
	}
	last.Release()
	if e = <-done; e == nil {
		t.Fatal("inspection missed same-size replacement after hash")
	}
	if f.OpenReaders() != 0 {
		t.Fatal("continuity-error reader leak")
	}
}
func TestFileIdentityReferencesUseEnrolledGrammar(t *testing.T) {
	raw, _ := catalogFixture(t, []string{"owner"}, nil, nil, 0)
	for _, bad := range []string{"owner", strings.Repeat("A", 64), strings.Repeat("g", 64), strings.Repeat("0", 63), strings.Repeat("0", 65)} {
		invalid := bytes.ReplaceAll(raw, []byte(identityID("owner")), []byte(bad))
		if _, e := fb.ValidateImage(invalid, testStoreID); e == nil {
			t.Fatalf("malformed durable owner accepted %q", bad)
		}
		s, _, _ := opened(t)
		a := ft.NewAccess(ft.Claims{OwnerID: bad, Epoch: identityID("epoch"), SessionBinding: "session", IdentityVersion: 1, ExpiresAt: time.Now().Add(time.Hour)}, nil)
		if _, e := s.List(a); fb.ErrorCode(e) != "files_forbidden" {
			t.Fatalf("malformed live owner accepted %q: %v", bad, e)
		}
		s.Close()
	}
}
func TestFileSerializedIndexCapacity(t *testing.T) {
	owners := []string{"one", "two", "three", "four"}
	names := []string{}
	for i := 0; i < 4; i++ {
		names = append(names, strings.Repeat("&", 119)+fmt.Sprint(i))
	}
	raw, blobs := catalogFixture(t, owners, nil, names, 0)
	var doc map[string]any
	json.Unmarshal(raw, &doc)
	receipts := doc["receipts"].([]any)
	now := time.Now().UTC()
	var last []byte
	for i := 4; i < 1024; i++ {
		owner := owners[i%4]
		var before fb.Item
		itemRaw, _ := json.Marshal(doc["records"].([]any)[i%4].(map[string]any)["item"])
		json.Unmarshal(itemRaw, &before)
		after := before
		after.Revision = 2
		after.Trashed = true
		p := fb.Plan{Operation: "trash", StoreID: testStoreID, IdentityVersion: 1, Version: 4, Before: &before, After: after}
		digest, e := fb.PlanDigest(p)
		if e != nil {
			t.Fatal(e)
		}
		v := uint64(4)
		r := fb.Receipt{ID: fmt.Sprintf("r-%032x", i+1), PlanID: fmt.Sprintf("p-%032x", i+1), Operation: "trash", StoreID: testStoreID, IdentityVersion: 1, PlanDigest: digest, FileID: before.ID, BaseVersion: 4, ResultVersion: &v, Before: &before, After: after, Status: "not_applied", RecordedAt: now}
		kh := sha256.Sum256([]byte(key(i + 1)))
		receipts = append(receipts, map[string]any{"ownerId": identityID(owner), "ownerEpoch": identityID("epoch"), "keyHash": hex.EncodeToString(kh[:]), "receipt": r})
		doc["receipts"] = receipts
		doc["generation"] = 2*(i+1) + 1
		candidate, e := json.Marshal(doc)
		if e != nil {
			t.Fatal(e)
		}
		if len(candidate) > fb.MaxIndexBytes {
			break
		}
		last = candidate
	}
	if len(last) < fb.MaxIndexBytes-4000 || len(receipts) >= 1024 {
		t.Fatalf("fixture did not exercise serialized before numeric capacity: bytes=%d receipts=%d", len(last), len(receipts))
	}
	s, f := openFixture(t, last, blobs)
	before, _ := f.Snapshot()
	if _, e := s.Preview(access("one", "epoch", "session"), fb.Mutation{Operation: "trash", Version: 4, FileID: "f-00000000000000000000000000000001", Revision: 1}); fb.ErrorCode(e) != "files_capacity" {
		t.Fatalf("serialized reserve not refused %v", e)
	}
	after, _ := f.Snapshot()
	if !bytes.Equal(before.Raw, after.Raw) {
		t.Fatal("capacity failure persisted intent")
	}
}
func TestFilePreviewReservesReceiptCapacity(t *testing.T) {
	raw, blobs := catalogFixture(t, []string{"owner"}, nil, nil, 253)
	s, _ := openFixture(t, raw, blobs)
	a := access("owner", "epoch", "session")
	for i := 0; i < 2; i++ {
		if _, e := s.Preview(a, fb.Mutation{Operation: "trash", Version: 1, FileID: "f-00000000000000000000000000000001", Revision: 1}); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := s.Preview(a, fb.Mutation{Operation: "trash", Version: 1, FileID: "f-00000000000000000000000000000001", Revision: 1}); fb.ErrorCode(e) != "files_capacity" {
		t.Fatalf("RAM receipt reservations oversubscribed %v", e)
	}
}
func TestFileStoreNameConflictsIncludeTrashAndStages(t *testing.T) {
	s, _, a := opened(t)
	r := publish(t, s, a, "Straße", nil, key(1))
	p, e := s.Preview(a, fb.Mutation{Operation: "trash", Version: 1, FileID: r.FileID, Revision: 1})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Execute(a, p.ID, key(2)); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Reserve(a, "STRASSE", 0); fb.ErrorCode(e) != "files_name_conflict" {
		t.Fatalf("trash name reused %v", e)
	}
	st, e := s.Reserve(a, "staged", 0)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Reserve(access("owner", "epoch", "other-session"), "STAGED", 0); fb.ErrorCode(e) != "files_name_conflict" {
		t.Fatalf("stage name reused %v", e)
	}
	if e = s.CancelStage(a, st.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Reserve(access("other-owner", "epoch", "s"), "STRASSE", 0); e != nil {
		t.Fatalf("other-owner names leaked/conflicted %v", e)
	}
}
func TestFileDiskValidatesHistoricalReceiptOwnership(t *testing.T) {
	for _, wrongOwner := range []bool{false, true} {
		raw, _ := catalogFixture(t, []string{"owner"}, nil, nil, 0)
		var doc map[string]any
		json.Unmarshal(raw, &doc)
		var before fb.Item
		itemRaw, _ := json.Marshal(doc["records"].([]any)[0].(map[string]any)["item"])
		json.Unmarshal(itemRaw, &before)
		owner := "owner"
		if wrongOwner {
			owner = "someone-else"
		} else {
			before.ID = "f-00000000000000000000000000000002"
		}
		after := before
		after.Revision++
		after.Trashed = true
		p := fb.Plan{Operation: "trash", StoreID: testStoreID, IdentityVersion: 1, Version: 1, Before: &before, After: after}
		digest, e := fb.PlanDigest(p)
		if e != nil {
			t.Fatal(e)
		}
		v := uint64(1)
		r := fb.Receipt{ID: "r-00000000000000000000000000000002", PlanID: "p-00000000000000000000000000000002", Operation: "trash", StoreID: testStoreID, IdentityVersion: 1, PlanDigest: digest, FileID: before.ID, BaseVersion: 1, ResultVersion: &v, Before: &before, After: after, Status: "not_applied", RecordedAt: time.Now().UTC()}
		kh := sha256.Sum256([]byte(key(2)))
		doc["receipts"] = append(doc["receipts"].([]any), map[string]any{"ownerId": identityID(owner), "ownerEpoch": identityID("epoch"), "keyHash": hex.EncodeToString(kh[:]), "receipt": r})
		doc["generation"] = 10
		bad, _ := json.Marshal(doc)
		if _, e = fb.ValidateImage(bad, testStoreID); e == nil {
			t.Fatalf("historical receipt leaked or invented before image, wrongOwner=%v", wrongOwner)
		}
	}
}
func TestFileInspectRejectsChangingIndex(t *testing.T) {
	f := ft.NewStorage(image(initial(t)), nil)
	first := f.Pause(ft.PointLoad)
	done := make(chan error, 1)
	go func() { _, e := fb.Inspect(context.Background(), f, testStoreID); done <- e }()
	reached(t, first.Reached)
	last := f.Pause(ft.PointLoad)
	first.Release()
	reached(t, last.Reached)
	old, _ := f.Snapshot()
	var doc map[string]any
	json.Unmarshal(old.Raw, &doc)
	doc["generation"] = 2
	raw, _ := json.Marshal(doc)
	if _, e := f.Reopen().Commit(old.Identity, raw); e != nil {
		t.Fatal(e)
	}
	last.Release()
	if e := <-done; e == nil {
		t.Fatal("changing index yielded trusted inspection")
	}
	if f.OpenReaders() != 0 {
		t.Fatal("changing-index reader leak")
	}
}

func withGeneration(t *testing.T, raw []byte, generation uint64) []byte {
	t.Helper()
	var doc map[string]json.RawMessage
	if e := json.Unmarshal(raw, &doc); e != nil {
		t.Fatal(e)
	}
	encoded, e := json.Marshal(generation)
	if e != nil {
		t.Fatal(e)
	}
	doc["generation"] = encoded
	result, e := json.Marshal(doc)
	if e != nil {
		t.Fatal(e)
	}
	return result
}
func retainedGeneration(t *testing.T, f *ft.Storage) uint64 {
	t.Helper()
	im, _ := f.Snapshot()
	var doc struct {
		Generation uint64 `json:"generation"`
	}
	if e := json.Unmarshal(im.Raw, &doc); e != nil {
		t.Fatal(e)
	}
	return doc.Generation
}
func nearCeilingCatalog(t *testing.T, remaining uint64) (*fb.Store, *ft.Storage, *ft.Access) {
	t.Helper()
	raw, blobs := catalogFixture(t, []string{"owner"}, nil, nil, 0)
	s, f := openFixture(t, withGeneration(t, raw, fb.MaxSafeInteger-remaining), blobs)
	return s, f, access("owner", "epoch", "session")
}
func trashPreview(t *testing.T, s *fb.Store, a fb.Access) fb.Plan {
	t.Helper()
	p, e := s.Preview(a, fb.Mutation{Operation: "trash", Version: 1, FileID: "f-00000000000000000000000000000001", Revision: 1})
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func TestFileGenerationReservationInterleaving(t *testing.T) {
	t.Run("reject_stage_that_spends_preview_completion", func(t *testing.T) {
		s, f, a := nearCeilingCatalog(t, 6)
		p := trashPreview(t, s, a)
		before, _ := f.Snapshot()
		st, e := s.Reserve(a, "unrelated", 0)
		if e == nil { // Run the independently reported sequence to its actual failure.
			if _, e = s.Upload(context.Background(), a, st.ID, bytes.NewReader(nil)); e != nil {
				t.Fatal(e)
			}
			if e = s.CancelStage(a, st.ID); e != nil {
				t.Fatal(e)
			}
			r, executeErr := s.Execute(a, p.ID, key(2))
			snap, listErr := s.List(a)
			t.Fatalf("stage spent preview's terminal generations: execute=%+v err=%v generation=%d blocked=%v listErr=%v", r, executeErr, retainedGeneration(t, f), snap.Blocked, listErr)
		}
		if fb.ErrorCode(e) != "files_capacity" {
			t.Fatal(e)
		}
		after, _ := f.Snapshot()
		if !bytes.Equal(before.Raw, after.Raw) {
			t.Fatal("refused stage persisted metadata")
		}
		r, e := s.Execute(a, p.ID, key(2))
		if e != nil || r.Status != "committed" {
			t.Fatalf("reserved preview cannot finish %+v %v", r, e)
		}
	})
	t.Run("exact_seven_generations_finish_every_path", func(t *testing.T) {
		s, f, a := nearCeilingCatalog(t, 7)
		p := trashPreview(t, s, a)
		st, e := s.Reserve(a, "unrelated", 0)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = s.Upload(context.Background(), a, st.ID, bytes.NewReader(nil)); e != nil {
			t.Fatal(e)
		}
		if e = s.CancelStage(a, st.ID); e != nil {
			t.Fatal(e)
		}
		r, e := s.Execute(a, p.ID, key(2))
		if e != nil || r.Status != "committed" {
			t.Fatalf("exact completion budget %+v %v", r, e)
		}
		if got := retainedGeneration(t, f); got != fb.MaxSafeInteger {
			t.Fatalf("generation %d", got)
		}
		snap, e := s.List(a)
		if e != nil || snap.Blocked {
			t.Fatalf("completed ceiling store %+v %v", snap, e)
		}
		in, e := fb.Inspect(context.Background(), f, testStoreID)
		if e != nil || in.Unresolved != 0 {
			t.Fatalf("completion left intent %+v %v", in, e)
		}
	})
}
func TestFileEachPreviewReservesTerminalGenerations(t *testing.T) {
	s, f, a := nearCeilingCatalog(t, 4)
	first := trashPreview(t, s, a)
	second := trashPreview(t, s, a)
	before, _ := f.Snapshot()
	if _, e := s.Preview(a, fb.Mutation{Operation: "trash", Version: 1, FileID: "f-00000000000000000000000000000001", Revision: 1}); fb.ErrorCode(e) != "files_capacity" {
		t.Fatalf("third preview oversubscribed individual terminal reserves: %v", e)
	}
	after, _ := f.Snapshot()
	if !bytes.Equal(before.Raw, after.Raw) {
		t.Fatal("preview wrote index")
	}
	one, e := s.Execute(a, first.ID, key(2))
	if e != nil || one.Status != "committed" {
		t.Fatalf("first preview %+v %v", one, e)
	}
	two, e := s.Execute(a, second.ID, key(3))
	if e != nil || two.Status != "not_applied" {
		t.Fatalf("second preview lost terminal generation %+v %v", two, e)
	}
	if got := retainedGeneration(t, f); got != fb.MaxSafeInteger-1 {
		t.Fatalf("generation %d", got)
	}
	snap, e := s.List(a)
	if e != nil || snap.Blocked || len(snap.Receipts) != 3 {
		t.Fatalf("terminal history %+v %v", snap, e)
	}
}
func TestFileStageReservesAllRemainingGenerations(t *testing.T) {
	for _, remaining := range []uint64{4, 5} {
		t.Run(fmt.Sprint(remaining), func(t *testing.T) {
			s, f, a := nearCeilingCatalog(t, remaining)
			before, _ := f.Snapshot()
			st, e := s.Reserve(a, "bounded-stage", 0)
			if remaining == 4 {
				if fb.ErrorCode(e) != "files_capacity" {
					t.Fatalf("stage cannot fund upload and discard: %v", e)
				}
				after, _ := f.Snapshot()
				if !bytes.Equal(before.Raw, after.Raw) {
					t.Fatal("unfunded stage changed image")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			if _, e = s.Upload(context.Background(), a, st.ID, bytes.NewReader(nil)); e != nil {
				t.Fatal(e)
			}
			if e = s.CancelStage(a, st.ID); e != nil {
				t.Fatal(e)
			}
			if got := retainedGeneration(t, f); got != fb.MaxSafeInteger {
				t.Fatalf("stage completion generation %d", got)
			}
		})
	}
}
func TestFileReopenCannotSpendUnfundedCleanupGeneration(t *testing.T) {
	s, f, a := opened(t)
	_ = upload(t, s, a, "retained-near-ceiling", []byte("x"))
	im, blobs := f.Snapshot()
	s.Close()
	im = image(withGeneration(t, im.Raw, fb.MaxSafeInteger-1))
	next := ft.NewStorage(im, blobs)
	re, e := fb.Open(next, testStoreID)
	if e != nil {
		t.Fatal(e)
	}
	defer re.Close()
	snap, e := re.List(access("owner", "epoch", "new"))
	if e != nil || !snap.Blocked || snap.Observation != "last_verified" {
		t.Fatalf("unfunded cleanup stayed writable %+v %v", snap, e)
	}
	after, retained := next.Snapshot()
	if !bytes.Equal(im.Raw, after.Raw) || !reflect.DeepEqual(blobs, retained) {
		t.Fatal("unfunded reopened cleanup partially consumed metadata/blob")
	}
}

func TestFileRenameCapacity(t *testing.T) {
	for _, names := range []struct{ label, before, after string }{
		{"maximum-utf8", strings.Repeat("å", 120), strings.Repeat("é", 120)},
		{"json-escaping", strings.Repeat("&", 119) + "a", strings.Repeat("&", 119) + "b"},
	} {
		t.Run("four-previews/"+names.label, func(t *testing.T) {
			s, f, a := opened(t)
			source := publish(t, s, a, names.before, nil, key(1))
			before, _ := f.Snapshot()
			plans := make([]fb.Plan, 4)
			for i := range plans {
				var err error
				plans[i], err = s.Preview(a, renameMutation(t, source.After, 1, names.after))
				if err != nil {
					t.Fatal(err)
				}
			}
			if _, err := s.Preview(a, renameMutation(t, source.After, 1, "fifth")); fb.ErrorCode(err) != "files_busy" {
				t.Fatalf("fifth preview %v", err)
			}
			afterPreview, _ := f.Snapshot()
			if !reflect.DeepEqual(before, afterPreview) {
				t.Fatal("preview reservation wrote index")
			}
			// Full unrelated stage lifecycle cannot spend the four plans'
			// generation or serialized terminal-evidence reservations.
			st := upload(t, s, a, "unrelated-stage", nil)
			if err := s.CancelStage(a, st.ID); err != nil {
				t.Fatal(err)
			}
			for i, p := range plans {
				r, err := s.Execute(a, p.ID, key(i+2))
				if err != nil {
					t.Fatal(err)
				}
				want := "not_applied"
				if i == 0 {
					want = "committed"
				}
				renameExpectedReceipt(t, p, r, want)
			}
			final, _ := f.Snapshot()
			if len(final.Raw) > fb.MaxIndexBytes {
				t.Fatal("reserved serialized index overflow")
			}
			if names.label == "json-escaping" && !bytes.Contains(final.Raw, []byte(`\u0026`)) {
				t.Fatal("fixture did not exercise JSON escaped growth")
			}
			if _, err := fb.ValidateImage(final.Raw, testStoreID); err != nil {
				t.Fatal(err)
			}
			snap, err := s.List(a)
			if err != nil || snap.Blocked || snap.Version != 2 || len(snap.Receipts) != 5 || len(snap.Stages) != 0 {
				t.Fatalf("reserved completion %+v %v", snap, err)
			}
		})
	}
	for _, remaining := range []uint64{1, 2, 4, 6, 7} {
		t.Run(fmt.Sprintf("generations/%d", remaining), func(t *testing.T) {
			s, f, a := nearCeilingCatalog(t, remaining)
			snap, err := s.List(a)
			if err != nil {
				t.Fatal(err)
			}
			before, _ := f.Snapshot()
			p, err := s.Preview(a, renameMutation(t, snap.Items[0], 1, "renamed"))
			if remaining == 1 {
				if fb.ErrorCode(err) != "files_capacity" {
					t.Fatalf("unfunded rename %v", err)
				}
				after, _ := f.Snapshot()
				if !reflect.DeepEqual(before, after) {
					t.Fatal("unfunded preview wrote")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var second *fb.Plan
			if remaining == 4 {
				p2, e := s.Preview(a, renameMutation(t, snap.Items[0], 1, "other-target"))
				if e != nil {
					t.Fatal(e)
				}
				second = &p2
				if _, e = s.Preview(a, renameMutation(t, snap.Items[0], 1, "unfunded-third")); fb.ErrorCode(e) != "files_capacity" {
					t.Fatalf("third preview borrowed completion generations %v", e)
				}
			}
			if remaining == 6 || remaining == 7 {
				st, e := s.Reserve(a, "unrelated", 0)
				if remaining == 6 {
					if fb.ErrorCode(e) != "files_capacity" {
						t.Fatalf("stage borrowed rename completion generations %v", e)
					}
					after, _ := f.Snapshot()
					if !reflect.DeepEqual(before, after) {
						t.Fatal("unfunded stage wrote")
					}
				} else {
					if e != nil {
						t.Fatal(e)
					}
					if _, e = s.Upload(context.Background(), a, st.ID, bytes.NewReader(nil)); e != nil {
						t.Fatal(e)
					}
					if e = s.CancelStage(a, st.ID); e != nil {
						t.Fatal(e)
					}
				}
			}
			r, err := s.Execute(a, p.ID, key(2))
			if err != nil {
				t.Fatal(err)
			}
			renameExpectedReceipt(t, p, r, "committed")
			spent := uint64(2)
			if second != nil {
				r2, e := s.Execute(a, second.ID, key(3))
				if e != nil {
					t.Fatal(e)
				}
				renameExpectedReceipt(t, *second, r2, "not_applied")
				spent++
			}
			if remaining == 7 {
				spent += 5
			}
			if got, want := retainedGeneration(t, f), fb.MaxSafeInteger-remaining+spent; got != want {
				t.Fatalf("generation %d want %d", got, want)
			}
			snap, err = s.List(a)
			if err != nil || snap.Blocked {
				t.Fatalf("funded completion %+v %v", snap, err)
			}
		})
	}
	t.Run("owner-receipt-capacity", func(t *testing.T) {
		raw, blobs := catalogFixture(t, []string{"owner"}, nil, nil, 255)
		s, f := openFixture(t, raw, blobs)
		a := access("owner", "epoch", "session")
		snap, err := s.List(a)
		if err != nil {
			t.Fatal(err)
		}
		before, _ := f.Snapshot()
		if _, err = s.Preview(a, renameMutation(t, snap.Items[0], 1, "renamed")); fb.ErrorCode(err) != "files_capacity" {
			t.Fatalf("receipt257 %v", err)
		}
		after, _ := f.Snapshot()
		if !reflect.DeepEqual(before, after) {
			t.Fatal("receipt capacity wrote")
		}
	})
	t.Run("serialized-escaped-reservation", func(t *testing.T) {
		// Four scoped source records keep this under numeric receipt limits.
		// Long escaped before/after names exhaust actual JSON bytes first.
		owners := []string{"one", "two", "three", "four"}
		names := []string{}
		for i := range owners {
			names = append(names, strings.Repeat("&", 119)+fmt.Sprint(i))
		}
		raw, blobs := catalogFixture(t, owners, nil, names, 0)
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		doc["schema"] = 2
		receipts := doc["receipts"].([]any)
		var last []byte
		for i := 4; i < 1024; i++ {
			var before fb.Item
			encoded, _ := json.Marshal(doc["records"].([]any)[i%4].(map[string]any)["item"])
			if err := json.Unmarshal(encoded, &before); err != nil {
				t.Fatal(err)
			}
			after := before
			after.Name = strings.Repeat("&", 119) + "z"
			after.Revision++
			p := fb.Plan{Operation: "rename", StoreID: testStoreID, IdentityVersion: 1, Version: 4, Before: &before, After: after}
			digest, err := fb.PlanDigest(p)
			if err != nil {
				t.Fatal(err)
			}
			v := uint64(4)
			r := fb.Receipt{ID: fmt.Sprintf("r-%032x", i+1), PlanID: fmt.Sprintf("p-%032x", i+1), Operation: "rename", StoreID: testStoreID, IdentityVersion: 1, PlanDigest: digest, FileID: before.ID, BaseVersion: 4, ResultVersion: &v, Before: &before, After: after, Status: "not_applied", RecordedAt: time.Now().UTC()}
			kh := sha256.Sum256([]byte(key(i + 1)))
			receipts = append(receipts, map[string]any{"ownerId": identityID(owners[i%4]), "ownerEpoch": identityID("epoch"), "keyHash": hex.EncodeToString(kh[:]), "receipt": r})
			doc["receipts"] = receipts
			doc["generation"] = 2*(i+1) + 1
			candidate, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			if len(candidate) > fb.MaxIndexBytes {
				break
			}
			last = candidate
		}
		if len(last) < fb.MaxIndexBytes-4000 || len(receipts) >= 1024 {
			t.Fatalf("fixture not at serialized boundary: %d bytes %d receipts", len(last), len(receipts))
		}
		s, f := openFixture(t, last, blobs)
		a := access("one", "epoch", "session")
		snap, err := s.List(a)
		if err != nil {
			t.Fatal(err)
		}
		before, _ := f.Snapshot()
		if _, err = s.Preview(a, renameMutation(t, snap.Items[0], 4, strings.Repeat("&", 119)+"z")); fb.ErrorCode(err) != "files_capacity" {
			t.Fatalf("serialized reserve %v", err)
		}
		after, _ := f.Snapshot()
		if !reflect.DeepEqual(before, after) {
			t.Fatal("serialized refusal wrote")
		}
	})
}

func TestFileRenameDoesNotConsumeFileCapacity(t *testing.T) {
	owners := make([]string, 256)
	for i := range owners {
		owners[i] = fmt.Sprintf("owner-%d", i/64)
	}
	raw, blobs := catalogFixture(t, owners, nil, nil, 0)
	s, f := openFixture(t, raw, blobs)
	a := access("owner-0", "epoch", "session")
	snap, err := s.List(a)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Items) != 64 {
		t.Fatal("fixture did not fill owner capacity")
	}
	p, err := s.Preview(a, renameMutation(t, snap.Items[0], 256, "renamed-at-full-capacity"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.Execute(a, p.ID, key(257))
	if err != nil {
		t.Fatal(err)
	}
	renameExpectedReceipt(t, p, r, "committed")
	final, retained := f.Snapshot()
	if len(renameImageObject(t, final)["records"].([]any)) != 256 || !reflect.DeepEqual(blobs, retained) {
		t.Fatal("rename consumed record/blob capacity")
	}
}

func TestFileRenameTotalReceiptCapacity(t *testing.T) {
	owners := []string{"one", "two", "three", "four", "five"}
	raw, blobs := catalogFixture(t, owners[:4], nil, nil, 1020)
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for i, r := range doc["receipts"].([]any) {
		if i >= 4 {
			r.(map[string]any)["ownerId"] = identityID(owners[i%5])
		}
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	s, f := openFixture(t, raw, blobs)
	a := access("one", "epoch", "session")
	snap, err := s.List(a)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Receipts) >= fb.MaxReceiptsPerOwner {
		t.Fatal("fixture exhausted scoped receipts instead of total")
	}
	before, _ := f.Snapshot()
	if _, err = s.Preview(a, renameMutation(t, snap.Items[0], 4, "renamed")); fb.ErrorCode(err) != "files_capacity" {
		t.Fatalf("total receipt1025 %v", err)
	}
	after, _ := f.Snapshot()
	if !reflect.DeepEqual(before, after) {
		t.Fatal("total receipt refusal wrote")
	}
}
