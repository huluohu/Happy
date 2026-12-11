package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	fb "happy.local/happy/internal/filebrowser"
)

func TestBaiduPausedPresetColdSameNameFoldersKeepExactBinding(t *testing.T) {
	g, owner := fileInitializationGateway(t)
	if _, err := g.IssueManagementSession(owner); err != nil {
		t.Fatal(err)
	}
	ctx, path := t.Context(), g.path
	dir := filepath.Dir(path)
	binding := fb.FolderBinding{Store: "fs-0123456789abcdef0123456789abcdef", Owner: owner.Actor, Epoch: owner.IdentityEpoch}
	folderRoot := filepath.Join(dir, ownedFolderRootName)
	if err := os.Mkdir(folderRoot, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := CreatePrivateFileStorage(filepath.Join(folderRoot, privateFileRootName))
	if err != nil {
		t.Fatal(err)
	}
	media, err := fb.InitialFolderMedia(binding)
	if err != nil {
		t.Fatal(err)
	}
	privateTestCommit(t, store, fb.ImageIdentity{}, media)
	if err = store.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(binding)
	if err != nil {
		t.Fatal(err)
	}
	privateTestWrite(t, filepath.Join(dir, ownedFolderRegistrationName), raw)

	var folders [2]fb.FolderListing
	var files [2]fb.Item
	bodies := [2][]byte{[]byte("local file A"), []byte("local file B")}
	err = g.WithEnrolledFolderMedia(ctx, owner, func(v *fb.FolderMedia, a fb.Access) error {
		create := func(parent, name string) (fb.FolderRecord, error) {
			l, err := v.List(a, parent)
			if err != nil {
				return fb.FolderRecord{}, err
			}
			return v.Create(a, fb.FolderCreateRequest{Parent: parent, Name: name,
				ParentRevision: l.Current.Revision, Version: l.Version, Generation: l.Generation})
		}
		for i, label := range []string{"parent-a", "parent-b"} {
			parent, err := create("root", label)
			if err != nil {
				return err
			}
			same, err := create(parent.ID, "same")
			if err != nil {
				return err
			}
			l, err := v.List(a, same.ID)
			if err != nil {
				return err
			}
			files[i], err = v.Upload(a, fb.FolderUploadRequest{Parent: same.ID, Name: "same.txt",
				ParentRevision: l.Current.Revision, Version: l.Version, Generation: l.Generation}, bodies[i])
			if err != nil {
				return err
			}
			folders[i].Current.ID = same.ID
		}
		for i, l := range folders {
			fresh, err := v.List(a, l.Current.ID)
			if err != nil {
				return err
			}
			folders[i] = fresh
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if folders[0].Current.ID == folders[1].Current.ID || folders[0].Current.Name != folders[1].Current.Name ||
		files[0].Name != files[1].Name || files[0].SHA256 == files[1].SHA256 || files[0].Bytes != files[1].Bytes {
		t.Fatal("fixture must represent same displayed folder/file names and distinct equal-length bytes")
	}
	req := func(action, expected string, l fb.FolderListing) BaiduPresetChange {
		return BaiduPresetChange{Action: action, Expected: expected, Remote: "/approved", Binding: strings.Repeat("f", 64),
			Folder: l.Current.ID, Revision: l.Current.Revision, Version: l.Version, Generation: l.Generation}
	}
	original, err := g.BaiduPairPreset(ctx, owner, req("save", "", folders[0]))
	if err != nil || original == nil {
		t.Fatal("save initial pair", err)
	}
	stateBefore := privateTestBytes(t, path)
	edited, err := g.BaiduPairPreset(ctx, owner, req("save", original.ID, folders[1]))
	if err != nil || edited == nil || edited.ID == original.ID || edited.Local.ID != folders[1].Current.ID {
		t.Fatal("edit did not replace the local selection with a fresh preset", err)
	}
	if !bytes.Equal(stateBefore, privateTestBytes(t, path)) {
		t.Fatal("editing paused metadata wrote application state")
	}
	presetPath := filepath.Join(dir, baiduPairPresetFile)
	presetBefore := privateTestBytes(t, presetPath)
	if bytes.Contains(presetBefore, []byte(original.ID)) {
		t.Fatal("the retired preset identity remains in the durable setting")
	}
	g.Close()

	cold, err := Open(path)
	if err != nil {
		t.Fatal("reopen same private files", err)
	}
	defer cold.Close()
	if got, err := cold.BaiduPairPreset(ctx, owner, BaiduPresetChange{Action: "read"}); err == nil || got != nil {
		t.Fatal("closed owner's prior session read the reopened preset")
	}
	fresh, err := cold.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "cold-pair-session")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = cold.IssueManagementSession(fresh); err != nil {
		t.Fatal(err)
	}
	if got, err := cold.BaiduPairPreset(ctx, fresh, BaiduPresetChange{Action: "read"}); err != nil || got == nil || *got != *edited {
		t.Fatal("cold owner did not get only the edited paused preset", err)
	}
	recovery, err := cold.BaiduRecoveryBinding(ctx, fresh)
	if err != nil || recovery.MatchesPresetID(original.ID) || !recovery.MatchesPresetID(edited.ID) {
		t.Fatal("cold recovery retained the retired preset identity", err)
	}
	for _, stale := range []BaiduPresetChange{
		req("verify", original.ID, folders[0]), req("verify", original.ID, folders[1]), req("verify", edited.ID, folders[0]),
	} {
		if got, err := cold.BaiduPairPreset(ctx, fresh, stale); err == nil || got != nil {
			t.Fatal("a retired receipt or wrong same-name folder verified")
		}
	}
	if got, err := cold.BaiduPairPreset(ctx, fresh, req("verify", edited.ID, folders[1])); err != nil || got == nil || *got != *edited {
		t.Fatal("exact fresh folder and preset did not verify", err)
	}
	err = cold.WithEnrolledFolderMedia(ctx, fresh, func(v *fb.FolderMedia, a fb.Access) error {
		for i, f := range files {
			got, err := v.ReadFile(a, folders[i].Current.ID, fb.DownloadRequest{FileID: f.ID, Revision: f.Revision, SHA256: f.SHA256})
			if err != nil || !bytes.Equal(got, bodies[i]) {
				return fmt.Errorf("owned same-name file %d changed or was unreadable: %v", i, err)
			}
		}
		return nil
	})
	if err != nil || !bytes.Equal(presetBefore, privateTestBytes(t, presetPath)) {
		t.Fatal("cold verification changed local files or paused setting", err)
	}
}
