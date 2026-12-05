package filebrowser

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestDisabledDirectoryMultiOwnerScope(t *testing.T) {
	legacy, publish := renameHistoryFixture(t)
	owner, epoch := strings.Repeat("1", 64), strings.Repeat("2", 64)
	peer, peerEpoch := strings.Repeat("3", 64), strings.Repeat("4", 64)
	oldEpoch := strings.Repeat("5", 64)
	for n, s := range []dirScope{{owner, epoch, legacy.StoreID}, {peer, peerEpoch, legacy.StoreID}, {owner, oldEpoch, legacy.StoreID}} {
		publish(s.Owner, s.Epoch, "publish", Item{ID: fmt.Sprintf("f-%032x", n+1), Name: "same-name.txt", Bytes: 9, SHA256: strings.Repeat("a", 64), Revision: 1}, nil)
	}
	mineStage, peerStage := "s-"+strings.Repeat("a", 32), "s-"+strings.Repeat("b", 32)
	expires := time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC)
	mkStage := func(o, e, id, blob, name, session string) diskStage {
		return diskStage{Owner: o, Epoch: e, Blob: BlobID(blob), SessionHash: session, Stage: Stage{ID: id, Name: name, Bytes: 5, Status: "reserved", ExpiresAt: expires}}
	}
	legacy.Stages = []diskStage{mkStage(owner, epoch, mineStage, "b-"+strings.Repeat("a", 32), "mine.tmp", strings.Repeat("c", 64)),
		mkStage(peer, peerEpoch, peerStage, "b-"+strings.Repeat("b", 32), "private-foreign-label.tmp", strings.Repeat("d", 64))}
	legacy.Generation += 2
	raw := marshal(t, *legacy)
	if _, e := ValidateImage(raw, legacy.StoreID); e != nil {
		t.Fatalf("fixture not valid legacy: %v", e)
	}
	const a dirNodeID = "d-11111111111111111111111111111111"
	const b dirNodeID = "d-22222222222222222222222222222222"
	const moved dirNodeID = "d-33333333333333333333333333333333"
	const foreign dirNodeID = "d-44444444444444444444444444444444"
	s := dirScope{owner, epoch, legacy.StoreID}
	f := legacy.Records[0]
	g := dirGraph{Scope: s, Version: legacy.CatalogVersion, Nodes: map[dirNodeID]dirNode{
		"root": {Name: "root", Rev: 1}, a: {Parent: "root", Name: "a", Rev: 1},
		b: {Parent: "root", Name: "b", Rev: 1}, moved: {Parent: a, Name: "moved", Rev: 1},
	}, Files: map[dirFileID]dirLeaf{dirFileID(f.Item.ID): {Parent: moved, Blob: string(f.Blob), Name: f.Item.Name, Hash: f.Item.SHA256, Bytes: 9, Revision: 1}},
		Stages: map[dirStageID]string{dirStageID(mineStage): "mine.tmp"}}
	base := dirFrame{Schema: 3, Phase: "committed", Generation: legacy.Generation, Legacy: raw, Graph: g, History: []dirEdge{}}
	req := dirMoveRequest{Scope: s, Version: g.Version, Generation: legacy.Generation, From: a, To: b, Folder: moved, FromRev: 1, ToRev: 1, FolderRev: 1}
	receipt, plan := "r-"+strings.Repeat("a", 32), "p-"+strings.Repeat("a", 32)
	prep, done, e := dirEncodeForCurrent(base, req, legacy.Generation, receipt, plan)
	if e != nil {
		t.Fatalf("current authoritative slice rejected: %v", e)
	}
	internal, e := dirRead(done, s.Store)
	if e != nil || internal.Catalog == nil || !bytes.Equal(raw, internal.Catalog.Legacy) {
		t.Fatal("all raw owner rows/receipts/stages not preserved")
	}
	same, e := dirReadForScope(done, s)
	if e != nil || len(same.Nodes) != 4 || len(same.Names) != 1 || same.Nodes[moved].Parent != b {
		t.Fatalf("mis-scoped committed view: %v", e)
	}
	pending, e := dirReadForScope(prep, s)
	if e == nil || pending.Nodes != nil || pending.Names != nil {
		t.Fatal("prepared exposed an active view")
	}
	for _, target := range []dirScope{{peer, peerEpoch, s.Store}, {owner, oldEpoch, s.Store}} {
		if hidden, e := dirReadForScope(done, target); e == nil || hidden.Nodes != nil || hidden.Names != nil {
			t.Fatal("other owner/epoch obtained a graph")
		}
	}
	req.To = foreign
	if _, _, e = dirEncodeForCurrent(base, req, legacy.Generation, receipt, plan); e == nil {
		t.Fatal("foreign parent resolved")
	}
	req.To = b
	if _, _, e = dirEncodeForCurrent(base, req, legacy.Generation+1, receipt, plan); e == nil {
		t.Fatal("stale generation admitted")
	}
	advanced := cloneDisk(*legacy)
	advanced.Generation++
	advanced.Stages = advanced.Stages[1:]
	advancedRaw := marshal(t, advanced)
	if _, e := ValidateImage(advancedRaw, s.Store); e != nil || advanced.CatalogVersion != legacy.CatalogVersion {
		t.Fatal("actual same-catalog alternate should remain valid")
	}
	changed := base
	changed.Legacy = advancedRaw
	changed.Generation = advanced.Generation
	if _, _, e = dirEncodeForCurrent(changed, req, advanced.Generation, receipt, plan); e == nil {
		t.Fatal("stale reserved stage survived a newer valid image")
	}

	t.Run("stale approved request against freshly rebuilt graph", func(t *testing.T) {
		// Both images are actually validated legacy corpora. The new noncolliding
		// stage belongs to this actor, so the rebuilt graph includes its reservation.
		priorLegacy := cloneDisk(*legacy)
		priorLegacy.Generation--
		priorLegacy.Stages = priorLegacy.Stages[1:]
		oldRaw := marshal(t, priorLegacy)
		newer, err := ValidateImage(raw, s.Store)
		if err != nil || newer.image.Generation != priorLegacy.Generation+1 || newer.image.CatalogVersion != priorLegacy.CatalogVersion {
			t.Fatal("not a strict same-catalog stage write")
		}
		if _, err := ValidateImage(oldRaw, s.Store); err != nil {
			t.Fatal(err)
		}
		prior := base
		prior.Generation = priorLegacy.Generation
		prior.Legacy = oldRaw
		prior.Graph.Stages = nil
		oldApproval := req
		oldApproval.Generation = prior.Generation
		if _, _, e := dirEncodeForCurrent(prior, oldApproval, prior.Generation, receipt, plan); e != nil {
			t.Fatalf("old approval wasn't initially valid: %v", e)
		}
		before := marshal(t, base)
		if p, f, e := dirEncodeForCurrent(base, oldApproval, base.Generation, receipt, plan); e == nil || p != nil || f != nil {
			t.Fatal("old approved Generation admitted against a fresh same-catalog graph")
		}
		if !bytes.Equal(before, marshal(t, base)) || !bytes.Equal(raw, base.Legacy) {
			t.Fatal("stale rejection changed graph or custody bytes")
		}
		renewed := oldApproval
		renewed.Generation = base.Generation
		prepared, committed, e := dirEncodeForCurrent(base, renewed, base.Generation, receipt, plan)
		if e != nil || len(prepared) == 0 || len(committed) == 0 {
			t.Fatalf("new exact generation rejected: %v", e)
		}
		after, e := dirRead(committed, s.Store)
		if e != nil || after.Catalog == nil || after.Catalog.History[0].Request.Generation != base.Generation ||
			after.Catalog.History[0].PlanDigest == "" || !bytes.Equal(after.Catalog.Legacy, raw) {
			t.Fatal("current generation/bytes not bound in terminal")
		}
		// A recomputed digest is not a substitute for predecessor-generation checks.
		forged := *after.Catalog
		forged.History = append([]dirEdge(nil), forged.History...)
		edge := &forged.History[0]
		edge.Request.Generation = oldApproval.Generation
		edge.PlanDigest = dirDigest(*edge, forged.Legacy)
		if o, e := dirRead(marshal(t, forged), s.Store); e == nil || o.Catalog != nil {
			t.Fatal("recomputed digest bypassed historical generation validation")
		}

	})

	stale := base
	stale.Graph.Stages = map[dirStageID]string{}
	if _, _, e = dirEncodeForCurrent(stale, req, legacy.Generation, receipt, plan); e == nil {
		t.Fatal("retained own stage omitted")
	}
	foreignProjection := base
	foreignProjection.Graph.Nodes = map[dirNodeID]dirNode{"root": {Name: "root", Rev: 1}, a: {Parent: foreign, Name: "a", Rev: 1}}
	if _, _, e = dirEncodeForCurrent(foreignProjection, req, legacy.Generation, receipt, plan); e == nil {
		t.Fatal("unresolved foreign parent incorporated")
	}
}
