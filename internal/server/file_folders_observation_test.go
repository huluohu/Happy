//go:build linux || darwin

package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"happy.local/happy/internal/core"
	fb "happy.local/happy/internal/filebrowser"
	"happy.local/happy/internal/identity"
)

func enrolledObservationFixture(t *testing.T) *fileServerFixture {
	t.Helper()
	const user, password = "fixture-owner", "synthetic enrolled server fixture"

	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(dir, 0700) != nil {
		t.Fatal("prepare private app directory", err)
	}
	state := filepath.Join(dir, "state.json")
	policy, err := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"fixture","license":"CC0","entries":["synthetic prohibited value"]}`))
	if err != nil {
		t.Fatal(err)
	}
	local, err := core.OpenLocalIdentity(state, policy)
	if err != nil {
		t.Fatal(err)
	}
	review, err := local.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: user, DisplayName: "Fixture owner"}, password)
	if err == nil {
		_, err = local.Execute(review.ID, true)
	}
	local.Close()
	if err != nil {
		t.Fatal(err)
	}
	enrollBaiduOwnedAppLibrary(t, state, user, password)
	gateway, err := core.Open(state)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gateway.Close)
	h := httptest.NewUnstartedServer(nil)
	t.Cleanup(h.Close)
	s, err := NewWithOrigin(gateway, "owned-unused-bootstrap", "https://"+h.Listener.Addr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	h.Config.Handler = s
	h.StartTLS()
	f := &fileServerFixture{s: s, ts: h}
	f.login(t, user)
	return f
}

func TestFolderObservationHTTPSGrant(t *testing.T) {
	const user = "fixture-owner"
	const header = "X-Happy-Folder-Observation"
	const root = folderListPath + "?parent=root"
	f := enrolledObservationFixture(t)
	list := func(path string) (fb.FolderListing, string) {
		t.Helper()
		res := f.call(t, http.MethodGet, path, nil, "")
		var out fb.FolderListing
		if res.status != http.StatusOK || json.Unmarshal(res.body, &out) != nil {
			t.Fatal("folder listing", res.status)
		}
		id := res.header.Get(header)
		if _, err := hex.DecodeString(id); err != nil || len(id) != 64 || len(res.header.Values(header)) != 1 || res.header.Get("Cache-Control") != "no-store" {
			t.Fatal("expected one private, non-cacheable observation")
		}
		return out, id
	}
	original, first := list(root)
	if _, next := list(root); next != first {
		t.Fatal("observation changed on repeat read")
	}
	write := f.json(t, folderCreatePath, fb.FolderCreateRequest{
		Parent: "root", ParentRevision: original.Current.Revision, Name: "April",
		Version: original.Version, Generation: original.Generation,
	})
	var child fb.FolderRecord
	if write.status != http.StatusCreated || len(write.header.Values(header)) != 0 || json.Unmarshal(write.body, &child) != nil {
		t.Fatal("creation must succeed without listing evidence", write.status)
	}
	if got, next := list(folderListPath + "?parent=" + child.ID); got.Current.ID != child.ID || next != first {
		t.Fatal("another folder in the same enrolled grant must be comparable")
	}
	retired := *f
	if reply := f.json(t, "/api/logout", map[string]any{}); reply.status != http.StatusOK {
		t.Fatal("logout", reply.status)
	}
	f.login(t, user)
	if _, next := list(root); next == first {
		t.Fatal("a fresh login inherited an earlier observation")
	}
	if denied := retired.call(t, http.MethodGet, root, nil, ""); denied.status != http.StatusUnauthorized || len(denied.header.Values(header)) != 0 {
		t.Fatal("retired login must be refused without observation", denied.status)
	}
}

func TestFolderUploadResumeReattachHTTPS(t *testing.T) {
	f := enrolledObservationFixture(t)
	list := func() fb.FolderListing {
		t.Helper()
		res := f.call(t, http.MethodGet, folderListPath+"?parent=root", nil, "")
		var out fb.FolderListing
		if res.status != 200 || json.Unmarshal(res.body, &out) != nil {
			t.Fatal("read folder", res.status)
		}
		return out
	}
	send := func(m folderResumeMeta, body []byte, want int) folderResumeReply {
		t.Helper()
		meta, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest("POST", f.origin()+folderResumePath, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", f.origin())
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("X-Happy-Folder-Resume", base64.RawURLEncoding.EncodeToString(meta))
		req.Header.Set("X-Happy-Session", f.stamp)
		req.AddCookie(f.cookie)
		res := f.send(t, req)
		var out folderResumeReply
		if res.status != want || json.Unmarshal(res.body, &out) != nil || (want >= 400 && out != (folderResumeReply{})) {
			t.Fatalf("%s: got %d want %d", m.Action, res.status, want)
		}
		return out
	}
	initial := list()
	data := []byte("headTAIL")
	sum := sha256.Sum256(data)
	m := folderResumeMeta{Action: "start", Upload: &fb.FolderUploadRequest{Parent: "root", Name: "clip.wav", ParentRevision: initial.Current.Revision, Version: initial.Version, Generation: initial.Generation}, Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:])}
	started := send(m, nil, 201)
	send(folderResumeMeta{Action: "chunk", ID: started.ID}, data[:4], 200)
	m.Action = "continue"
	bad := m
	bad.SHA256 = hex.EncodeToString(make([]byte, 32))
	send(bad, nil, 404)
	next := send(m, nil, 200)
	if next.ID == started.ID || next.Offset != 4 || next.Size != int64(len(data)) || len(list().Items) != 0 {
		t.Fatal("bad handoff")
	}
	send(folderResumeMeta{Action: "cancel", ID: started.ID}, nil, 404)
	send(folderResumeMeta{Action: "chunk", ID: next.ID, Offset: 4}, data[4:], 200)
	send(m, nil, 404)
	finish := folderResumeMeta{Action: "finish", ID: next.ID}
	final := send(finish, nil, 201)
	if final.Item == nil || final.Item.SHA256 != m.SHA256 || final.Item.Name != m.Upload.Name {
		t.Fatal("wrong content")
	}
	send(finish, nil, 404)
	if got := list(); len(got.Items) != 1 || got.Items[0].ID != final.Item.ID {
		t.Fatal("not published once")
	}
}
