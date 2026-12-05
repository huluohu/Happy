package filebrowser

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestDisabledDirectoryCodecSerialReceipts(t *testing.T) {
	_, legacy, _ := renameDiskFixture(t, "rename-case-only")
	raw := marshal(t, legacy)
	s := dirScope{legacy.Records[0].Owner, legacy.Records[0].Epoch, legacy.StoreID}
	a, b, target, child := dirNodeID("d-"+strings.Repeat("1", 32)), dirNodeID("d-"+strings.Repeat("2", 32)), dirNodeID("d-"+strings.Repeat("3", 32)), dirNodeID("d-"+strings.Repeat("4", 32))

	g := dirGraph{Scope: s, Version: legacy.CatalogVersion, Nodes: map[dirNodeID]dirNode{
		"root": {Name: "root", Rev: 1}, a: {Parent: "root", Name: "来源", Rev: 2},
		b: {Parent: "root", Name: "目的地", Rev: 3}, target: {Parent: a, Name: "目录", Rev: 4},
		child: {Parent: target, Name: "nested", Rev: 5},
	}, Files: map[dirFileID]dirLeaf{}}
	f := legacy.Records[0]
	g.Files[dirFileID(f.Item.ID)] = dirLeaf{Parent: child, Name: f.Item.Name, Hash: f.Item.SHA256, Bytes: int(f.Item.Bytes), Blob: string(f.Blob), Revision: f.Item.Revision, Trashed: f.Item.Trashed}
	base := dirFrame{Schema: 3, Phase: "committed", Generation: legacy.Generation, Legacy: raw, Graph: g, History: []dirEdge{}}
	r1 := dirMoveRequest{Scope: s, Version: g.Version, Generation: legacy.Generation, From: a, To: b, Folder: target, FromRev: 2, ToRev: 3, FolderRev: 4}
	prep, final, e := dirEncodePair(base, r1, "r-"+strings.Repeat("a", 32), "p-"+strings.Repeat("a", 32))
	if e != nil {
		t.Fatal(e)
	}
	observed, e := dirRead(prep, s.Store)
	if e != nil || observed.Catalog != nil || observed.LastVerified == nil || observed.State != "fenced" || observed.Unknown == nil || !reflect.DeepEqual(*observed.LastVerified, g) {
		t.Fatalf("prepared observation not last verified only: %v", e)
	}
	one, e := dirRead(final, s.Store)
	if e != nil || one.Catalog == nil || one.Catalog.Graph.Nodes[target].Parent != b {
		t.Fatalf("first committed move: %v", e)
	}
	r2 := dirMoveRequest{Scope: s, Version: one.Catalog.Graph.Version, Generation: one.Catalog.Generation, From: b, To: a, Folder: target, FromRev: 4, ToRev: 3, FolderRev: 5}
	p2, f2, e := dirEncodePair(*one.Catalog, r2, "r-"+strings.Repeat("b", 32), "p-"+strings.Repeat("b", 32))
	if e != nil {
		t.Fatal(e)
	}
	pending, e := dirRead(p2, s.Store)
	if e != nil || pending.Catalog != nil || pending.LastVerified == nil || pending.LastVerified.Nodes[target].Parent != b || pending.Unknown == nil {
		t.Fatalf("second prepared replaced first graph: %v", e)
	}
	two, e := dirRead(f2, s.Store)
	if e != nil || two.Catalog == nil {
		t.Fatalf("second committed move: %v", e)
	}
	second := two.Catalog
	if len(second.History) != 2 || !reflect.DeepEqual(second.History[0], one.Catalog.History[0]) ||
		second.History[0].ReceiptID == second.History[1].ReceiptID ||
		second.History[1].BaseGeneration != second.History[0].ResultGeneration ||
		second.Generation != legacy.Generation+4 || second.Graph.Nodes[target].Parent != a ||
		!reflect.DeepEqual(second.Graph.Files, g.Files) || !bytes.Equal(second.Legacy, raw) {
		t.Fatal("serial receipts or exact original projection changed")
	}
	if _, _, e = dirEncodePair(*one.Catalog, r2, one.Catalog.History[0].ReceiptID, "p-"+strings.Repeat("b", 32)); e == nil {
		t.Fatal("duplicate receipt id accepted")
	}
	if _, _, e = dirEncodePair(*one.Catalog, r2, "r-"+strings.Repeat("b", 32), one.Catalog.History[0].PlanID); e == nil {
		t.Fatal("duplicate plan id accepted")
	}
	if _, _, e = dirEncodePair(base, r1, legacy.Receipts[0].Receipt.ID, "p-"+strings.Repeat("a", 32)); e == nil {
		t.Fatal("legacy receipt id collision accepted")
	}
	for _, input := range [][]byte{prep, final, p2, f2} {
		if _, e := ValidateImage(input, s.Store); e == nil {
			t.Fatal("existing reader accepted disabled format")
		}
	}
	max := len(f2)
	if len(p2) > max {
		max = len(p2)
	}
	if dirFitsPair(p2, f2, max+255) || !dirFitsPair(p2, f2, max+256) || dirFitsPair(p2, f2, MaxIndexBytes+1) {
		t.Fatal("completion bound changed")
	}

	bad := *second
	bad.History = append([]dirEdge(nil), bad.History...)
	bad.History[0].PlanID = "p-" + strings.Repeat("c", 32)
	for _, input := range [][]byte{marshal(t, bad), append([]byte(" "), f2...), append([]byte("{\"schema\":3,"), f2[1:]...)} {
		v, e := dirRead(input, s.Store)
		if e == nil || v.State != "unavailable" || v.Catalog != nil || v.LastVerified != nil || v.Unknown != nil {
			t.Fatal("parse failure presented data as authoritative")
		}
	}
	incompatible := base
	incompatible.Legacy = append(json.RawMessage(" \n"), raw...)
	if _, _, e := dirEncodePair(incompatible, r1, "r-"+strings.Repeat("a", 32), "p-"+strings.Repeat("a", 32)); e == nil {
		t.Fatal("non-roundtripping old bytes accepted")
	}
}
