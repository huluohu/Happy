package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"happy.local/happy/internal/dlnaservice"
	"happy.local/happy/internal/filebrowser"
)

func TestDLNAExactMountedMembersRevalidateTheDirectScope(t *testing.T) {
	id := "d-" + strings.Repeat("a", 32)
	other := "d-" + strings.Repeat("c", 32)
	row := filebrowser.Item{ID: "f-" + strings.Repeat("b", 32), Name: "owned.wav", Revision: 1, Bytes: 28 << 20, SHA256: strings.Repeat("c", 64)}
	sel := DLNASelection{FolderID: id, FileID: row.ID, Revision: row.Revision, SHA256: row.SHA256, Title: row.Name, MIME: "audio/wav"}
	scope := DLNAFolderScope{Mode: DLNAExactMembersMode, FolderID: id, FolderRevision: 7}
	list := filebrowser.FolderListing{Version: 7, Generation: 7, MountedMedia: filebrowser.MountedFolderMediaProfile,
		Current: filebrowser.FolderRecord{ID: id, Parent: "root", Name: "Owned media", Revision: 7}, Items: []filebrowser.Item{row}}
	for i := 1; i < 5; i++ {
		item := row
		item.ID, item.Name = fmt.Sprintf("f-%032x", i), fmt.Sprintf("sibling-%d.wav", i)
		list.Items = append(list.Items, item)
	}
	if !dlnaFolderView(list).OverLimit {
		t.Fatal("fixture must exceed whole folder allowance")
	}
	got, err := dlnaExactMountedMembers(list, []DLNASelection{sel}, &scope)
	if err != nil || !reflect.DeepEqual(got, []filebrowser.Item{row}) {
		t.Fatalf("one exact direct member from an oversized roster: %+v %v", got, err)
	}
	reviewed := dlnaservice.Resource{ID: row.ID, Title: row.Name, MIME: "audio/wav", Version: row.SHA256, ETag: row.SHA256, Size: row.Bytes}
	if !dlnaExactMemberResources(got, []dlnaservice.Resource{reviewed}) {
		t.Fatal("exact reviewed size and digest rejected")
	}
	second := list.Items[1]
	secondSel := DLNASelection{FolderID: id, FileID: second.ID, Revision: second.Revision, SHA256: second.SHA256, Title: second.Name, MIME: "audio/wav"}
	secondRes := dlnaservice.Resource{ID: second.ID, Version: second.SHA256, ETag: second.SHA256, Title: second.Name, MIME: secondSel.MIME, Size: second.Bytes}
	requestOrder := []DLNASelection{secondSel, sel}
	resources, e := dlnaOrderExactMemberResources(requestOrder, []dlnaservice.Resource{reviewed, secondRes})
	if e != nil || !reflect.DeepEqual(resources, []dlnaservice.Resource{secondRes, reviewed}) ||
		!dlnaExactMemberResources([]filebrowser.Item{second, row}, resources) ||
		dlnaExactMemberResources([]filebrowser.Item{row, second}, resources) ||
		validDLNAExactMemberResources(requestOrder, []dlnaservice.Resource{reviewed, secondRes}) {
		t.Fatalf("request order was not bound: %+v %v", resources, e)
	}
	reviewed.Size++
	if dlnaExactMemberResources(got, []dlnaservice.Resource{reviewed}) {
		t.Fatal("changed size was not fenced before start")
	}

	for _, tc := range []struct {
		name   string
		change func(*filebrowser.FolderListing, *DLNAFolderScope, *[]DLNASelection)
	}{
		{"directory revision advanced", func(v *filebrowser.FolderListing, _ *DLNAFolderScope, _ *[]DLNASelection) { v.Current.Revision++ }},
		{"unmounted profile", func(v *filebrowser.FolderListing, _ *DLNAFolderScope, _ *[]DLNASelection) { v.MountedMedia = "" }},
		{"different folder", func(v *filebrowser.FolderListing, _ *DLNAFolderScope, _ *[]DLNASelection) { v.Current.ID = other }},
		{"moved out of direct roster", func(v *filebrowser.FolderListing, _ *DLNAFolderScope, _ *[]DLNASelection) { v.Items = v.Items[1:] }},
		{"trashed", func(v *filebrowser.FolderListing, _ *DLNAFolderScope, _ *[]DLNASelection) { v.Items[0].Trashed = true }},
		{"renamed", func(v *filebrowser.FolderListing, _ *DLNAFolderScope, _ *[]DLNASelection) {
			v.Items[0].Name = "renamed.wav"
		}},
		{"identity changed", func(v *filebrowser.FolderListing, _ *DLNAFolderScope, _ *[]DLNASelection) {
			v.Items[0].SHA256 = strings.Repeat("d", 64)
		}},
		{"duplicate selection", func(_ *filebrowser.FolderListing, _ *DLNAFolderScope, s *[]DLNASelection) { *s = append(*s, (*s)[0]) }},
		{"legacy not implicitly subset", func(_ *filebrowser.FolderListing, mode *DLNAFolderScope, _ *[]DLNASelection) { mode.Mode = "" }},
		{"root", func(_ *filebrowser.FolderListing, mode *DLNAFolderScope, s *[]DLNASelection) {
			mode.FolderID, (*s)[0].FolderID = "root", "root"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input, picked, mode := list, []DLNASelection{sel}, scope
			input.Items = append([]filebrowser.Item(nil), list.Items...)
			tc.change(&input, &mode, &picked)
			if items, e := dlnaExactMountedMembers(input, picked, &mode); !errors.Is(e, errDLNAFolderChanged) || len(items) != 0 {
				t.Fatalf("unsafe source provided items: %+v %v", items, e)
			}
		})
	}
}

func TestDLNAExactMountedMembersWireAndLegacyDigest(t *testing.T) {
	id := "d-" + strings.Repeat("a", 32)
	base := []byte(`{"name":"owned","version":0,"selections":[],"config":{}}`)
	var draft DLNADraft
	if err := json.Unmarshal(base, &draft); err != nil || draft.FolderScope != nil {
		t.Fatalf("legacy omitted scope: %+v %v", draft, err)
	}
	for _, raw := range []string{`null`, `{}`, `{"mode":"other"}`, `{"mode":"exact-members","folderId":"root","folderRevision":7}`, `{"mode":"exact-members","folderId":"` + id + `","folderRevision":7,"folderRevision":8}`, `{"mode":"exact-members","folderId":"` + id + `","folderRevision":7,"path":"/not-allowed"}`} {
		payload := append(append([]byte(nil), base[:len(base)-1]...), []byte(`,"folderScope":`+raw+`}`)...)
		if err := json.Unmarshal(payload, &draft); err == nil {
			t.Fatalf("invalid scope accepted: %s", raw)
		}
	}
	raw := `{"mode":"exact-members","folderId":"` + id + `","folderRevision":7}`
	payload := append(append([]byte(nil), base[:len(base)-1]...), []byte(`,"folderScope":`+raw+`}`)...)
	if err := json.Unmarshal(payload, &draft); err != nil || draft.FolderScope == nil {
		t.Fatalf("valid wire scope rejected: %v", err)
	}
	old := DLNARecord{Name: "owned"}
	b, err := json.Marshal(old)
	if err != nil || bytes.Contains(b, []byte("folderScope")) {
		t.Fatalf("legacy bytes changed: %s %v", b, err)
	}
	legacy := struct {
		Name       string                 `json:"name"`
		Revision   uint64                 `json:"revision"`
		Enabled    bool                   `json:"enabled"`
		Selections []DLNASelection        `json:"selections"`
		Resources  []dlnaservice.Resource `json:"resources"`
		Config     dlnaservice.Config     `json:"config"`
		Digest     string                 `json:"digest"`
	}{Name: old.Name}
	legacyBytes, err := json.Marshal(legacy)
	if err != nil || !bytes.Equal(b, legacyBytes) || dlnaHash(legacy) != dlnaRecordDigest(old) {
		t.Fatalf("legacy canonical bytes or digest differ: %s %s (%v)", b, legacyBytes, err)
	}

	newRecord := old
	newRecord.FolderScope = draft.FolderScope
	if dlnaRecordDigest(old) == dlnaRecordDigest(newRecord) {
		t.Fatal("review mode not represented in record digest")
	}
}
