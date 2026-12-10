package filebrowser

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestColdMountedMediaCatalogNativeCanonicalRoster(t *testing.T) {
	const store = "fs-0123456789abcdef0123456789abcdef"
	const child = "d-0123456789abcdef0123456789abcdef"
	const item = "f-0123456789abcdef0123456789abcdef"
	const blob BlobID = "b-0123456789abcdef0123456789abcdef"
	b := FolderBinding{Store: store, Owner: strings.Repeat("a", 64), Epoch: strings.Repeat("b", 64), LargeMediaProfile: MountedFolderMediaProfile}
	hash := strings.Repeat("c", 64)
	d := diskImage{1, store, 4, 0, []diskRecord{{b.Owner, b.Epoch, blob, Item{ID: item, Name: "owned.wav", Bytes: MaxFileBytes + 4, SHA256: hash, Revision: 1}}}, []diskStage{}, []diskIntent{}, []diskReceipt{}}
	ns := folderNamespace{Binding: b, Version: 3, Nodes: map[dirNodeID]dirNode{dirRoot: {Name: "root", Rev: 2}, child: {Parent: dirRoot, Name: "media", Rev: 2}}, Files: map[string]dirNodeID{item: child}}
	wire, err := encodeFolderFrame(b, d, ns)
	if err != nil {
		t.Fatal(err)
	}
	before := bytes.Clone(wire)
	got, err := ColdMountedMediaCatalog(wire, b)
	if err != nil || len(got) != 1 || got[0] != (ColdMountedMediaBlob{blob, MaxFileBytes + 4, hash}) || !bytes.Equal(wire, before) {
		t.Fatalf("roster %+v %v", got, err)
	}
	mismatch := b
	mismatch.Epoch = strings.Repeat("d", 64)
	if _, err = ColdMountedMediaCatalog(wire, mismatch); err == nil {
		t.Fatal("different application epoch authorized")
	}
	if _, err = ColdMountedMediaCatalog(append(bytes.Clone(wire), ' '), b); err == nil {
		t.Fatal("noncanonical frame admitted")
	}
	d.Generation++
	d.Stages = append(d.Stages, diskStage{Owner: b.Owner, Epoch: b.Epoch, Blob: BlobID("b-" + strings.Repeat("e", 32)), SessionHash: strings.Repeat("f", 64),
		Stage: Stage{ID: "s-" + strings.Repeat("e", 32), Name: "partial.wav", Bytes: MaxFileBytes + 4, Status: "uploading", ExpiresAt: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)}})
	ns.MountedStage = &folderMountedStage{ID: d.Stages[0].Stage.ID, Parent: child, ApprovedSHA256: hash}
	wire, err = encodeFolderFrame(b, d, ns)
	if err != nil {
		t.Fatal("pending fixture is not a valid native stage", err)
	}
	if _, err = ColdMountedMediaCatalog(wire, b); err == nil {
		t.Fatal("unresolved pending stage packaged as cold-ready")
	}
}
