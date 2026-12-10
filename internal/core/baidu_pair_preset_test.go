package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	fb "happy.local/happy/internal/filebrowser"
)

func TestBaiduPairPresetBoundAndLocalOnly(t *testing.T) {
	g, p := fileInitializationGateway(t)
	if _, e := g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	root := filepath.Dir(g.path)
	b := fb.FolderBinding{Store: "fs-0123456789abcdef0123456789abcdef", Owner: p.Actor, Epoch: p.IdentityEpoch}
	if e := os.Mkdir(filepath.Join(root, ownedFolderRootName), 0700); e != nil {
		t.Fatal(e)
	}
	s, e := CreatePrivateFileStorage(filepath.Join(root, ownedFolderRootName, privateFileRootName))
	if e != nil {
		t.Fatal(e)
	}
	raw, e := fb.InitialFolderMedia(b)
	if e != nil {
		t.Fatal(e)
	}
	privateTestCommit(t, s, fb.ImageIdentity{}, raw)
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	reg, e := json.Marshal(b)
	if e != nil {
		t.Fatal(e)
	}
	privateTestWrite(t, filepath.Join(root, ownedFolderRegistrationName), reg)
	ctx := t.Context()
	var folder fb.FolderListing
	if e = g.WithEnrolledFolderMedia(ctx, p, func(v *fb.FolderMedia, a fb.Access) error {
		var e error
		folder, e = v.List(a, "root")
		return e
	}); e != nil {
		t.Fatal(e)
	}
	set := BaiduPresetChange{Action: "save", Remote: "/approved", Binding: strings.Repeat("f", 64), Folder: "root", Revision: folder.Current.Revision, Version: folder.Version, Generation: folder.Generation}
	original, e := g.BaiduPairPreset(ctx, p, set)
	if e != nil || original == nil || original.ID == "" {
		t.Fatal("save", original, e)
	}
	binding, err := g.BaiduRecoveryBinding(ctx, p)
	if err != nil || !binding.Pinned() || !binding.Matches("/approved", set.Binding) || binding.Matches("/elsewhere", set.Binding) || binding.Matches("/approved", strings.Repeat("e", 64)) {
		t.Fatalf("read-only recovery binding did not match the saved application/account/directory: %v", err)
	}
	got, e := g.BaiduPairPreset(ctx, p, BaiduPresetChange{Action: "read"})
	if e != nil || got == nil || *got != *original {
		t.Fatal("read", got, e)
	}
	wire := privateTestBytes(t, filepath.Join(root, baiduPairPresetFile))
	if strings.Contains(string(wire), "token") || strings.Contains(string(wire), "active") {
		t.Fatal("stored authority")
	}
	set.Action, set.Expected = "verify", original.ID
	good, e := g.BaiduPairPreset(ctx, p, set)
	if e != nil || good == nil {
		t.Fatal("legitimate verify", e)
	}
	wrong := set
	wrong.Binding = strings.Repeat("e", 64)
	if x, e := g.BaiduPairPreset(ctx, p, wrong); e == nil || x != nil {
		t.Fatal("wrong account matched")
	}
	for _, edit := range []BaiduPresetChange{
		{Action: "save", Expected: original.ID, Remote: set.Remote, Binding: wrong.Binding, Folder: set.Folder, Revision: set.Revision, Version: set.Version, Generation: set.Generation},
		{Action: "save", Expected: original.ID, Remote: "/elsewhere", Binding: set.Binding, Folder: set.Folder, Revision: set.Revision, Version: set.Version, Generation: set.Generation},
	} {
		if x, e := g.BaiduPairPreset(ctx, p, edit); e == nil || x != nil {
			t.Fatal("existing preset was rebound", x, e)
		}
		if got := privateTestBytes(t, filepath.Join(root, baiduPairPresetFile)); string(got) != string(wire) {
			t.Fatal("rejected edit changed persistent preset")
		}
	}
	stale := set
	stale.Revision++
	if x, e := g.BaiduPairPreset(ctx, p, stale); e == nil || x != nil {
		t.Fatal("stale folder matched")
	}
	if _, e := g.BaiduPairPreset(ctx, p, BaiduPresetChange{Action: "forget", Expected: "old"}); e == nil {
		t.Fatal("stale removal")
	}
	if _, e := g.BaiduPairPreset(ctx, p, BaiduPresetChange{Action: "forget", Expected: original.ID}); e != nil {
		t.Fatal(e)
	}
	if x, e := g.BaiduPairPreset(ctx, p, BaiduPresetChange{Action: "read"}); e != nil || x != nil {
		t.Fatal("forgotten preset retained", e)
	}
	// Provider records must not be accepted in the other provider's fixed file.
	set.Action, set.Expected, set.Remote = "save", "", strings.Repeat("f", 192)
	r115, e := g.StoragePairPreset(ctx, p, PairPresetReference115, set)
	if e != nil || r115 == nil || r115.ID == "" {
		t.Fatal("115 save:", r115, e)
	}
	if got, e = g.BaiduPairPreset(ctx, p, BaiduPresetChange{Action: "read"}); e != nil || got != nil {
		t.Fatal("115 setting changed Baidu settings", got, e)
	}
	set.Action = "verify"
	if got, e = g.StoragePairPreset(ctx, p, PairPresetReference115, set); e == nil || got != nil {
		t.Fatal("missing saved id admitted", got, e)
	}
	set.Expected = r115.ID
	got, e = g.StoragePairPreset(ctx, p, PairPresetReference115, set)
	if e != nil || got == nil || *got != *r115 {
		t.Fatal("115 legitimate verify", got, e)
	}
	on115 := filepath.Join(root, reference115PairPresetFile)
	refWire := privateTestBytes(t, on115)
	if strings.Contains(string(refWire), "token") || strings.Contains(string(refWire), "active") {
		t.Fatal("stored 115 grant or task")
	}
	privateTestWrite(t, filepath.Join(root, baiduPairPresetFile), refWire)
	if got, e = g.BaiduPairPreset(ctx, p, BaiduPresetChange{Action: "read"}); e == nil || got != nil {
		t.Fatal("115 metadata admitted as Baidu", got, e)
	}
	if e = os.Remove(on115); e != nil {
		t.Fatal(e)
	}
	privateTestWrite(t, on115, wire)
	if got, e = g.StoragePairPreset(ctx, p, PairPresetReference115, BaiduPresetChange{Action: "read"}); e == nil || got != nil {
		t.Fatal("Baidu metadata admitted as 115", got, e)
	}

}
