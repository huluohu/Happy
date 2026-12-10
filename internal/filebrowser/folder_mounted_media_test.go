package filebrowser

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestMountedFolderMediaCommittedFrameDoesNotWidenLegacy(t *testing.T) {
	const store = "fs-0123456789abcdef0123456789abcdef"
	const child = "d-0123456789abcdef0123456789abcdef"
	const item = "f-0123456789abcdef0123456789abcdef"
	const blob = "b-0123456789abcdef0123456789abcdef"
	legacy := FolderBinding{Store: store, Owner: strings.Repeat("a", 64), Epoch: strings.Repeat("b", 64)}
	mounted := legacy
	mounted.LargeMediaProfile = MountedFolderMediaProfile
	old, err := InitialFolderMedia(legacy)
	if err != nil {
		t.Fatal(err)
	}
	initial, err := InitialFolderMedia(mounted)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(old, initial) || bytes.Contains(old, []byte(MountedFolderMediaProfile)) {
		t.Fatal("profile changed old encoding or was not independently recorded")
	}
	d := diskImage{1, store, 4, 0, []diskRecord{{legacy.Owner, legacy.Epoch, BlobID(blob), Item{ID: item, Name: "approved.wav", Bytes: MaxFileBytes + 4, SHA256: strings.Repeat("c", 64), Revision: 1}}}, []diskStage{}, []diskIntent{}, []diskReceipt{}}
	ns := folderNamespace{Binding: mounted, Version: 3, Nodes: map[dirNodeID]dirNode{
		dirRoot: {Name: "root", Rev: 2},
		child:   {Parent: dirRoot, Name: "media", Rev: 2},
	}, Files: map[string]dirNodeID{item: child}}
	raw, err := encodeFolderFrame(mounted, d, ns)
	if err != nil {
		t.Fatal(err)
	}
	var wire folderFrame
	if json.Unmarshal(raw, &wire) != nil || wire.Format != ownedFolderMountedMediaFormat {
		t.Fatal("missing exact v9 format")
	}
	for _, binding := range []FolderBinding{legacy, {Store: store, Owner: legacy.Owner, Epoch: legacy.Epoch, LargeMediaProfile: "future"}} {
		if _, e := folderFormat(binding).decode(raw, store); e == nil {
			t.Fatal("profile obtained from wire")
		}
	}
	if _, e := folderFormat(mounted).decode(raw, store); e != nil {
		t.Fatal(e)
	}
	if _, e := folderFormat(mounted).decode(old, store); e == nil {
		t.Fatal("legacy frame silently elevated")
	}
	if n := bytes.Replace(raw, []byte(ownedFolderMountedMediaFormat), []byte(ownedFolderLargeFormat), 1); bytes.Equal(n, raw) {
		t.Fatal("invalid fixture")
	} else if _, e := folderFormat(mounted).decode(n, store); e == nil {
		t.Fatal("v9 downgraded")
	}
	ns.Binding = legacy
	if _, e := encodeFolderFrame(legacy, d, ns); e == nil {
		t.Fatal("legacy record exceeded ordinary cap")
	}
	ns.Binding = mounted
	d.Records[0].Item.Name = "not-media.zip"
	if _, e := encodeFolderFrame(mounted, d, ns); e == nil {
		t.Fatal("non-media record exceeded ordinary cap")
	}
	d.Records[0].Item.Name = "approved.wav"
	if folderItemCeiling(mounted, dirRoot, "approved.wav") != MaxFileBytes || folderItemCeiling(mounted, child, ".wav") != MaxFileBytes {
		t.Fatal("root or extension-only name obtained the larger ceiling")
	}
	d.Records[0].Item.Bytes = MaxMountedFolderMediaBytes + 1
	if _, e := encodeFolderFrame(mounted, d, ns); e == nil {
		t.Fatal("oversize mounted record admitted")
	}
}
