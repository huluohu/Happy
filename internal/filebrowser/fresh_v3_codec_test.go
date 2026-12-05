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

type freshV3Observation struct {
	Schema  int `json:"schema"`
	Current struct {
		Records []json.RawMessage `json:"records"`
		Stages  []json.RawMessage `json:"stages"`
	} `json:"current"`
	Evidence   []json.RawMessage `json:"legacyReceiptEvidence"`
	Folders    []json.RawMessage `json:"folders"`
	Placements []json.RawMessage `json:"placements"`
}

func observedV3(t *testing.T, raw []byte) freshV3Observation {
	t.Helper()
	var x freshV3Observation
	if e := json.Unmarshal(raw, &x); e != nil || x.Schema != 3 || x.Folders == nil || len(x.Folders) != 0 || x.Placements == nil || len(x.Placements) != 0 {
		t.Fatalf("not strict fresh test outer schema: %v", e)
	}
	return x
}
func TestFreshV3ThroughLegacyStoreEngine(t *testing.T) {
	ctx := context.Background()
	raw, e := fb.FreshV3TestInitial(testStoreID)
	if e != nil {
		t.Fatal(e)
	}
	observedV3(t, raw)
	adapter := ft.NewStorage(image(raw), nil)
	if in, e := fb.InspectFreshV3TestCodec(ctx, adapter, testStoreID); e != nil || !in.Empty || in.Fingerprint != sha256.Sum256(raw) {
		t.Fatalf("wrong exact outer fingerprint: %+v %v", in, e)
	}
	s, e := fb.OpenFreshV3TestCodec(adapter, testStoreID)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	owner := access("owner", "epoch", "initial-session")
	first := publish(t, s, owner, "first.txt", []byte("first owned content"), key(301))
	firstImage, _ := adapter.Snapshot()
	one := observedV3(t, firstImage.Raw)
	stage, e := s.Reserve(owner, "second.txt", 6)
	if e != nil {
		t.Fatal(e)
	}
	stageImage, _ := adapter.Snapshot()
	staged := observedV3(t, stageImage.Raw)
	if len(staged.Current.Stages) != 1 || len(staged.Current.Records) != 1 || !reflect.DeepEqual(staged.Evidence, one.Evidence) {
		t.Fatal("actual stage snapshot rewrote prior receipt evidence")
	}
	if _, e = s.Upload(ctx, owner, stage.ID, bytes.NewReader([]byte("second"))); e != nil {
		t.Fatal(e)
	}
	p, e := s.Preview(owner, fb.Mutation{Operation: "publish", Version: 1, StageID: stage.ID})
	if e != nil {
		t.Fatal(e)
	}
	second, e := s.Execute(owner, p.ID, key(302))
	if e != nil || second.Status != "committed" {
		t.Fatalf("normal actual Execute: %v", e)
	}
	outcome, e := s.List(owner)
	if e != nil || outcome.Version != 2 || outcome.Schema != 2 || len(outcome.Items) != 2 {
		t.Fatalf("wire projection changed: %v", e)
	}
	final, blobs := adapter.Snapshot()
	published := observedV3(t, final.Raw)
	if len(published.Current.Records) != 2 || len(published.Current.Stages) != 0 || len(published.Evidence) != 2 ||
		!bytes.Equal(published.Evidence[0], one.Evidence[0]) {
		t.Fatal("ordinary current state or original receipt evidence changed")
	}
	if _, e := fb.ValidateImage(final.Raw, testStoreID); e == nil {
		t.Fatal("default decoder accepted v3")
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	next := ft.NewStorage(final, blobs)
	if _, e := fb.Inspect(ctx, next, testStoreID); e == nil {
		t.Fatal("default Inspect accepted v3")
	}
	if o, e := fb.Open(next, testStoreID); e == nil {
		o.Close()
		t.Fatal("default Open accepted v3")
	}
	if in, e := fb.InspectFreshV3TestCodec(ctx, next, testStoreID); e != nil || in.Empty || in.Fingerprint != final.Identity.SHA256 {
		t.Fatalf("incorrect outer inspection: %+v %v", in, e)
	}
	reopened, e := fb.OpenFreshV3TestCodec(next, testStoreID)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	fresh := access("owner", "epoch", "new-session")
	for i, r := range []fb.Receipt{first, second} {
		r2, e := reopened.Receipt(fresh, r.PlanID)
		if e != nil || !reflect.DeepEqual(r, r2) {
			t.Fatalf("original receipt changed %d: %v", i, e)
		}
		var output bytes.Buffer
		want := []byte("first owned content")
		if i == 1 {
			want = []byte("second")
		}
		if e := reopened.Download(ctx, fresh, fb.DownloadRequest{FileID: r.FileID, Revision: r.After.Revision, SHA256: r.After.SHA256}, &output); e != nil || !bytes.Equal(output.Bytes(), want) {
			t.Fatalf("reopened bytes %d: %v", i, e)
		}
	}
	for _, bad := range [][]byte{
		append([]byte(`{"schema":3,`), final.Raw[1:]...),
		bytes.Replace(final.Raw, []byte(`"folders":[]`), []byte(`"folders":[{}]`), 1),
	} {
		if _, e := fb.InspectFreshV3TestCodec(ctx, ft.NewStorage(image(bad), blobs), testStoreID); e == nil {
			t.Fatal("invalid v3 outer admitted")
		}
	}
}
func TestFreshV3ActualEscapedReserveBoundary(t *testing.T) {
	owners := []string{"one", "two", "three", "four"}
	names := []string{}
	for i := range owners {
		names = append(names, strings.Repeat("&", 119)+fmt.Sprint(i))
	}
	raw, blobs := catalogFixture(t, owners, nil, names, 0)
	var doc map[string]any
	if e := json.Unmarshal(raw, &doc); e != nil {
		t.Fatal(e)
	}
	doc["schema"] = 2
	receipts := doc["receipts"].([]any)
	var selected []byte
	for i := 4; i < 1024; i++ {
		var before fb.Item
		original, _ := json.Marshal(doc["records"].([]any)[i%4].(map[string]any)["item"])
		if e := json.Unmarshal(original, &before); e != nil {
			t.Fatal(e)
		}
		after := before
		after.Name = strings.Repeat("&", 119) + "z"
		after.Revision++
		p := fb.Plan{Operation: "rename", StoreID: testStoreID, IdentityVersion: 1, Version: 4, Before: &before, After: after}
		dig, e := fb.PlanDigest(p)
		if e != nil {
			t.Fatal(e)
		}
		v := uint64(4)
		r := fb.Receipt{ID: fmt.Sprintf("r-%032x", i+1), PlanID: fmt.Sprintf("p-%032x", i+1), Operation: "rename", StoreID: testStoreID,
			IdentityVersion: 1, PlanDigest: dig, FileID: before.ID, BaseVersion: 4, ResultVersion: &v, Before: &before, After: after,
			Status: "not_applied", RecordedAt: time.Date(2026, 11, 22, 0, 0, 0, 0, time.UTC)}
		kh := sha256.Sum256([]byte(key(i + 1)))
		receipts = append(receipts, map[string]any{"ownerId": identityID(owners[i%4]), "ownerEpoch": identityID("epoch"), "keyHash": hex.EncodeToString(kh[:]), "receipt": r})
		doc["receipts"] = receipts
		doc["generation"] = 2*(i+1) + 1
		candidate, e := json.Marshal(doc)
		if e != nil {
			t.Fatal(e)
		}
		if len(candidate) > fb.MaxIndexBytes {
			break
		}
		// Only need the lawful near-cap tail; do not validate all preceding copies.
		if len(candidate) < fb.MaxIndexBytes-4000 {
			continue
		}
		framed, e := fb.FreshV3TestEscapedFixture(candidate, testStoreID)
		if e != nil || len(framed) > fb.MaxIndexBytes {
			continue
		}
		selected = framed
	}
	if len(selected) < fb.MaxIndexBytes-4000 || !bytes.Contains(selected, []byte(strings.Repeat(`\u0026`, 119))) {
		t.Fatal("no genuine near-cap escaped v3 image")
	}
	observedV3(t, selected)
	adapter := ft.NewStorage(image(selected), blobs)
	s, e := fb.OpenFreshV3TestCodec(adapter, testStoreID)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	a := access("one", "epoch", "session")
	snap, e := s.List(a)
	if e != nil {
		t.Fatal(e)
	}
	before, custody := adapter.Snapshot()
	if _, e = s.Preview(a, renameMutation(t, snap.Items[0], 4, strings.Repeat("&", 119)+"z")); fb.ErrorCode(e) != "files_capacity" {
		t.Fatalf("actual escaped reserve did not refuse: %v", e)
	}
	after, retained := adapter.Snapshot()
	if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(custody, retained) {
		t.Fatal("near-cap preview changed index or custody")
	}
	t.Logf("lawful encoded candidate=%d bytes cap=%d; same codec reserve refused next preview", len(selected), fb.MaxIndexBytes)
}
