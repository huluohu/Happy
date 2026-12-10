package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"happy.local/happy/internal/core"
	fb "happy.local/happy/internal/filebrowser"
)

func dlnaStockFolderOperations(t *testing.T, f *fileServerFixture) (func(string, string) string, func(string, string, []byte) fb.Item) {
	t.Helper()
	list := func(parent string) fb.FolderListing {
		t.Helper()
		var listing fb.FolderListing
		result := f.call(t, "GET", "/api/files/folders?parent="+parent, nil, "")
		if result.status != 200 || json.Unmarshal(result.body, &listing) != nil {
			t.Fatal("owned folder unavailable", result.status, string(result.body))
		}
		return listing
	}
	mkdir := func(parent, name string) string {
		t.Helper()
		l := list(parent)
		r := f.json(t, "/api/files/folders/create", fb.FolderCreateRequest{Parent: parent, ParentRevision: l.Current.Revision, Name: name, Version: l.Version, Generation: l.Generation})
		var d fb.FolderRecord
		if r.status != 201 || json.Unmarshal(r.body, &d) != nil || d.Parent != parent {
			t.Fatal("owned folder creation unavailable", r.status, string(r.body))
		}
		return d.ID
	}
	put := func(parent, name string, data []byte) fb.Item {
		t.Helper()
		l := list(parent)
		body, err := json.Marshal(fb.FolderUploadRequest{Parent: parent, ParentRevision: l.Current.Revision, Name: name, Version: l.Version, Generation: l.Generation})
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest("POST", f.origin()+"/api/files/folders/upload", bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		req.AddCookie(f.cookie)
		req.Header.Set("Origin", f.origin())
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("X-Happy-Session", f.stamp)
		req.Header.Set("X-Happy-Folder-Upload", base64.RawURLEncoding.EncodeToString(body))
		res := f.send(t, req)
		var item fb.Item
		if res.status != 201 || json.Unmarshal(res.body, &item) != nil || item.Name != name {
			t.Fatal("owned folder upload unavailable", res.status, string(res.body))
		}
		return item
	}
	return mkdir, put
}
func stockDLNAFolderInputs(t *testing.T, f *fileServerFixture, wav, mp4, photo []byte) ([]core.DLNASelection, []string, func() core.DLNASelection) {
	t.Helper()
	mkdir, put := dlnaStockFolderOperations(t, f)
	folder, neighbor := mkdir("root", "Approved Media"), mkdir("root", "Sibling Media")
	child := mkdir(folder, "Nested Media")
	sibling := put(neighbor, "withheld-sibling.wav", []byte("owned sibling withheld"))
	nested := put(child, "withheld-nested.wav", []byte("owned nested media withheld"))
	document := put(folder, "not-media.txt", []byte("not part of publication"))
	audio := put(folder, "approved audio.wav", wav)
	video := put(folder, "approved video.mp4", mp4)
	res := f.json(t, "/api/dlna/folder", map[string]string{"id": folder})
	var pick core.DLNAFolderView
	if res.status != 200 || json.Unmarshal(res.body, &pick) != nil || pick.Current.ID != folder ||
		pick.Excluded != 1 || len(pick.Items) != 2 || len(pick.Children) != 1 || pick.OverLimit {
		t.Fatal("folder picker did not disclose exact eligible direct roster", res.status, string(res.body))
	}
	if res := f.json(t, "/api/dlna/folder", map[string]string{"id": "d-" + strings.Repeat("9", 32)}); res.status != 404 {
		t.Fatal("unregistered folder ID admitted", res.status, string(res.body))
	}
	selection := func(item fb.Item, mime string) core.DLNASelection {
		return core.DLNASelection{FolderID: folder, FileID: item.ID, Revision: item.Revision, SHA256: item.SHA256, Title: item.Name, MIME: mime}
	}
	return []core.DLNASelection{selection(audio, "audio/wav"), selection(video, "video/mp4")}, []string{sibling.ID, nested.ID, document.ID}, func() core.DLNASelection {
		return selection(put(folder, "approved image.png", photo), "image/png")
	}
}
