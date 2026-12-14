//go:build linux || darwin

package server

import (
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

func TestFolderObservationHTTPSGrant(t *testing.T) {
	const user, password = "fixture-owner", "synthetic enrolled server fixture"
	const header = "X-Happy-Folder-Observation"
	const root = folderListPath + "?parent=root"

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
