//go:build linux || darwin

package server

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
	fb "happy.local/happy/internal/filebrowser"
	"happy.local/happy/internal/identity"
)

// Happy and the owned provider both run over loopback TLS; no external application is used.
func TestOfficialAlipanReviewedImportHTTPS(t *testing.T) {
	const user, password = "fixture-owner", "synthetic enrolled server fixture"
	const base = "/api/cloud-storage/alipan-open/"
	const route = "import-reviewed"
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(dir, 0700) != nil {
		t.Fatal("make private owned app root", err)
	}
	originalState := filepath.Join(dir, "state.json")
	policy, err := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"fixture","license":"CC0","entries":["synthetic prohibited value"]}`))
	if err != nil {
		t.Fatal(err)
	}
	initialize, err := core.OpenLocalIdentity(originalState, policy)
	if err != nil {
		t.Fatal(err)
	}
	review, err := initialize.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: user, DisplayName: "Fixture owner"}, password)
	if err == nil {
		_, err = initialize.Execute(review.ID, true)
	}
	initialize.Close()
	if err != nil {
		t.Fatal(err)
	}
	enrollBaiduOwnedAppLibrary(t, originalState, user, password)
	gateway, err := core.Open(originalState)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gateway.Close)
	h := httptest.NewUnstartedServer(nil)
	t.Cleanup(h.Close)
	origin := "https://" + h.Listener.Addr().String()
	s, err := NewWithOrigin(gateway, "owned-unused-bootstrap", origin, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := configureOwnedAlipanOpen(t, s)
	h.Config.Handler = s
	h.StartTLS()
	client := h.Client()
	client.Jar, _ = cookiejar.New(nil)
	client.Timeout = 5 * time.Second
	c := &deviceHTTPSClient{client: client, origin: origin}
	if c.call(t, "/api/auth/mode", nil).status != 200 || c.call(t, "/api/login", map[string]string{"username": user, "password": password}).status != 200 {
		t.Fatal("owner login")
	}
	c.refresh(t)
	call := func(action string, in any, status int) []byte {
		t.Helper()
		w := c.call(t, base+action, in)
		if w.tls == 0 || w.status != status {
			t.Fatalf("%s: want HTTPS %d, got %d", action, status, w.status)
		}
		return w.body
	}
	connect := func() (cloudstorage.AlipanImportReview, cloudstorage.Entry) {
		t.Helper()
		var start cloudstorage.BrowserStart
		if json.Unmarshal(call("begin", struct{}{}, 200), &start) != nil || start.Folder != alipanOpenFolder {
			t.Fatal("challenge")
		}
		u, err := url.Parse(start.URL)
		if err != nil || u.Host != alipanOpenAPIHost || len(u.Query().Get("state")) != 43 {
			t.Fatal("consent")
		}
		state := u.Query().Get("state")
		f.consent(t, httptest.NewRequest(http.MethodGet, start.URL, nil), httptest.NewRecorder())
		call("complete", map[string]string{"state": state, "code": "owned-" + state[:12]}, 200)
		var st cloudstorage.BrowserStatus
		if json.Unmarshal(call("status", nil, 200), &st) != nil || !st.Connected || st.Folder != alipanOpenFolder || len(st.OfficialAlipanReadRevision) != 64 {
			t.Fatal("grant")
		}
		var cat cloudstorage.Catalog
		if json.Unmarshal(call("list", nil, 200), &cat) != nil {
			t.Fatal("catalog")
		}
		for _, row := range cat.Entries {
			if row.ID == "owned-file" && row.Name == alipanOpenFile && row.Version != "" {
				return cloudstorage.AlipanImportReview{Folder: st.Folder, Revision: st.OfficialAlipanReadRevision}, row
			}
		}
		t.Fatal("missing reviewed binary")
		return cloudstorage.AlipanImportReview{}, cloudstorage.Entry{}
	}
	target := func(name string) fb.FolderUploadRequest {
		t.Helper()
		root := listBaiduOwnedPairFolder(t, c, "root", "")
		w := c.call(t, "/api/files/folders/create", fb.FolderCreateRequest{Parent: "root", ParentRevision: root.Current.Revision, Name: name, Version: root.Version, Generation: root.Generation})
		var folder fb.FolderRecord
		if w.status != 201 || json.Unmarshal(w.body, &folder) != nil {
			t.Fatal("target", w.status)
		}
		l := listBaiduOwnedPairFolder(t, c, folder.ID, "")
		return fb.FolderUploadRequest{Parent: folder.ID, Name: alipanOpenFile, ParentRevision: l.Current.Revision, Version: l.Version, Generation: l.Generation}
	}
	dst := target("reviewed")
	old, row := connect()
	call("disconnect", struct{}{}, 200)
	fresh, same := connect()
	if old == fresh || row != same || f.exchanges.Load() != 2 {
		t.Fatal("expected identical entry under a different lease")
	}
	request := map[string]any{"selected": row, "destination": dst, "confirm": true}
	before := f.calls.Load()
	for _, review := range []any{nil, old, cloudstorage.AlipanImportReview{Folder: "other", Revision: fresh.Revision}} {
		if review != nil {
			request["review"] = review
		}
		var problem map[string]string
		if json.Unmarshal(call(route, request, 412), &problem) != nil || problem["code"] != "alipan_import_review_changed" {
			t.Fatal("wrong review refusal")
		}
	}
	request["review"] = map[string]string{"folder": fresh.Folder, "revision": fresh.Revision, "grant": "unexpected"}
	call(route, request, 400)
	request["review"] = fresh
	call("import", request, 400)
	if f.calls.Load() != before || len(listBaiduOwnedPairFolder(t, c, dst.Parent, "").Items) != 0 {
		t.Fatal("stale request reached provider or disk")
	}
	previous := dst
	dst = target("current")
	call(route, request, 409)
	if f.calls.Load() != before || len(listBaiduOwnedPairFolder(t, c, previous.Parent, "").Items) != 0 {
		t.Fatal("changed local destination used")
	}
	check := func(action string, count int32) {
		t.Helper()
		request["destination"] = dst
		var item fb.Item
		if json.Unmarshal(call(action, request, 201), &item) != nil || item.Name != row.Name || item.SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(alipanOpenBody))) || f.bytes.Load() != count {
			t.Fatal("unexpected copy")
		}
		l := listBaiduOwnedPairFolder(t, c, dst.Parent, "")
		if len(l.Items) != 1 || l.Items[0] != item {
			t.Fatal("missing retained item")
		}
	}
	check(route, 1)
	dst = target("legacy")
	delete(request, "review")
	check("import", 2)
	call("disconnect", struct{}{}, 200)
}
