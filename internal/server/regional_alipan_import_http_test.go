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
	"strings"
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
	// Two independently enrolled stores have identical fresh root counters.
	move := func(from, to string) {
		t.Helper()
		for _, name := range []string{"file-folders-enrolled-v1.json", "private-folders-v1"} {
			if err := os.Rename(filepath.Join(dir, from+name), filepath.Join(dir, to+name)); err != nil {
				t.Fatal(err)
			}
		}
	}
	move("", "spare-")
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
	// Real reauthorization and import must survive a harmless reorder between
	// the two complete pages, without relaxing the reviewed bytes or target.
	f.rosterMode.Store(1)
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

	old, row := connect()
	// This is exactly the old client's request. Neither its current owner
	// nor identical rows and counters identify the original grant and store.
	listed := listBaiduOwnedPairFolder(t, c, "root", "")
	legacy := map[string]any{"selected": row, "confirm": true, "destination": fb.FolderUploadRequest{
		Parent: "root", Name: row.Name, ParentRevision: listed.Current.Revision, Version: listed.Version, Generation: listed.Generation,
	}}
	rejectLegacy := func(request any, parent string) {
		t.Helper()
		before := f.calls.Load()
		response := c.call(t, base+"import", request)
		current := listBaiduOwnedPairFolder(t, c, parent, "")
		var failure map[string]string
		if response.tls == 0 || response.status != 412 || json.Unmarshal(response.body, &failure) != nil || len(failure) != 1 ||
			failure["code"] != "alipan_import_review_changed" || f.calls.Load() != before || len(current.Items) != 0 {
			t.Fatal("unreviewed Alipan import", response.status, "provider requests", f.calls.Load()-before, "saved files", len(current.Items))
		}
	}
	call("disconnect", old, 200)
	fresh, same := connect()
	if old == fresh || row != same || f.exchanges.Load() != 2 {
		t.Fatal("expected identical entry under a different lease")
	}

	before := f.calls.Load()
	preview := func(review cloudstorage.AlipanImportReview, selected cloudstorage.Entry, parent string) string {
		t.Helper()
		var view struct {
			fb.FolderListing
			Target  string `json:"target"`
			Library string `json:"library"`
		}
		if json.Unmarshal(call("import-target", map[string]any{"selected": selected, "review": review, "parent": parent}, 200), &view) != nil || view.Current.ID != parent || len(view.Target) != 64 || len(view.Library) != 64 || len(view.Items) != 0 || len(view.Trash) != 0 {
			t.Fatal("missing local review")
		}
		return view.Target
	}
	initial := listBaiduOwnedPairFolder(t, c, "root", "")
	root := fb.FolderUploadRequest{Parent: "root", Name: row.Name, ParentRevision: initial.Current.Revision, Version: initial.Version, Generation: initial.Generation}
	original := preview(fresh, row, "root")
	rootRequest := map[string]any{"selected": row, "review": fresh, "target": original, "destination": root, "confirm": true}
	switchStore := func(from, to string) { t.Helper(); move("", to); move(from, "") }
	const observe = "import-observe"
	lookup := func(grant cloudstorage.AlipanImportReview, target any, dest fb.FolderUploadRequest) map[string]any {
		return map[string]any{"review": grant, "target": target, "destination": dest, "selected": row}
	}
	firstProbe := lookup(fresh, original, root)
	var empty map[string]any
	if json.Unmarshal(call(observe, firstProbe, 200), &empty) != nil || len(empty) != 1 || empty["target"] != original {
		t.Fatal("empty folder is not a negative receipt")
	}
	call(observe, rootRequest, 400)
	call(observe, lookup(old, original, root), 412)
	switchStore("spare-", "first-")
	call(observe, firstProbe, 409)
	other := listBaiduOwnedPairFolder(t, c, "root", "")
	if initial.Current != other.Current || initial.Generation != other.Generation || initial.Version != other.Version || preview(fresh, row, "root") == original {
		t.Fatal("same counters must not authorize a different library")
	}
	rejectLegacy(legacy, "root")
	call(route, rootRequest, 409)
	if f.calls.Load() != before {
		t.Fatal("wrong library reached provider")
	}
	switchStore("first-", "spare-")
	rejectLegacy(legacy, "root")
	func() {
		barrier := &alipanReadBarrier{make(chan struct{}), make(chan struct{})}
		f.bodyBarrier.Store(barrier)
		done := make(chan int, 1)
		go func() { done <- c.call(t, base+route, rootRequest).status }()
		func() {
			defer close(barrier.resume)
			select {
			case <-barrier.started:
				switchStore("spare-", "first-")
			case code := <-done:
				t.Fatalf("unexpected early return %d", code)
			case <-time.After(4 * time.Second):
				t.Fatal("body did not start")
			}
		}()
		select {
		case code := <-done:
			if code != 409 {
				t.Fatalf("mid-read replacement: %d", code)
			}
		case <-time.After(6 * time.Second):
			t.Fatal("missing result")
		}
	}()
	if len(listBaiduOwnedPairFolder(t, c, "root", "").Items) != 0 || f.bytes.Load() != 1 {
		t.Fatal("changed destination received data")
	}
	switchStore("first-", "spare-")
	if len(listBaiduOwnedPairFolder(t, c, "root", "").Items) != 0 {
		t.Fatal("original destination received data")
	}
	before = f.calls.Load()
	dst := target("reviewed")
	request := map[string]any{"selected": row, "destination": dst, "confirm": true}
	call("import-target", map[string]any{"selected": row, "review": old, "parent": dst.Parent}, 412)
	request["target"] = preview(fresh, row, dst.Parent)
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
	rejectLegacy(request, dst.Parent)
	if f.calls.Load() != before || len(listBaiduOwnedPairFolder(t, c, dst.Parent, "").Items) != 0 {
		t.Fatal("stale request reached provider or disk")
	}
	targetSeal := request["target"]
	delete(request, "target")
	call(route, request, 400)
	request["target"] = preview(fresh, row, "root")
	call(route, request, 409)
	request["target"] = targetSeal
	changed := row
	changed.Version = "ali-v1." + fmt.Sprintf("%064x", 123)
	request["selected"] = changed
	call(route, request, 409)
	request["selected"] = row
	if f.calls.Load() != before {
		t.Fatal("invalid target reached provider")
	}
	call("disconnect", fresh, 200)
	next, again := connect()
	if next == fresh || again != row {
		t.Fatal("renewal")
	}
	before = f.calls.Load()
	call(observe, lookup(fresh, targetSeal, dst), 412)
	call(observe, lookup(next, targetSeal, dst), 409)
	request["review"] = next
	call(route, request, 409)
	request["target"] = preview(next, row, dst.Parent)
	fresh = next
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
		body := call(action, request, 201)
		var receipt struct {
			Target string `json:"target"`
		}
		if json.Unmarshal(body, &receipt) != nil || action == route && receipt.Target != request["target"] {
			t.Fatal("wrong local receipt")
		}
		if json.Unmarshal(body, &item) != nil || item.Name != row.Name || item.SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(alipanOpenBody))) || f.bytes.Load() != count {
			t.Fatal("unexpected copy")
		}
		l := listBaiduOwnedPairFolder(t, c, dst.Parent, "")
		if len(l.Items) != 1 || l.Items[0] != item {
			t.Fatal("missing retained item")
		}
	}
	request["target"] = preview(fresh, row, dst.Parent)
	check(route, 2)
	// Reusing a consumed target must not fetch the object a second time.
	before = f.calls.Load()
	probe := lookup(fresh, request["target"], dst)
	var result struct {
		Target    string  `json:"target"`
		Candidate fb.Item `json:"candidate"`
	}
	// A separate owner login has no authority to inspect this grant.
	otherClient := *client
	otherClient.Jar, _ = cookiejar.New(nil)
	separate := &deviceHTTPSClient{client: &otherClient, origin: origin}
	if separate.call(t, "/api/auth/mode", nil).status != 200 || separate.call(t, "/api/login", map[string]string{"username": user, "password": password}).status != 200 {
		t.Fatal("second owner login")
	}
	separate.refresh(t)
	if got := separate.call(t, base+"disconnect", fresh); got.status != 412 {
		t.Fatalf("other session disconnected grant: %d", got.status)
	}
	if got := separate.call(t, base+observe, probe); got.status != 412 {
		t.Fatalf("separate session got %d", got.status)
	}
	for i := 0; i < 2; i++ {
		result.Candidate = fb.Item{}
		result.Target = ""
		if json.Unmarshal(call(observe, probe, 200), &result) != nil || result.Target != request["target"] || result.Candidate != listBaiduOwnedPairFolder(t, c, dst.Parent, "").Items[0] {
			t.Fatal("wrong local observation")
		}
	}
	// Same ID/name/size and unchanged catalog are not evidence after the
	// original on-disk bytes have changed.
	var blob string
	if err := filepath.WalkDir(filepath.Join(dir, "private-folders-v1"), func(path string, entry os.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() {
			return err
		}
		raw, err := os.ReadFile(path)
		if err == nil && string(raw) == alipanOpenBody {
			if blob != "" {
				t.Fatal("more than one original fixture blob")
			}
			blob = path
		}
		return err
	}); err != nil || blob == "" {
		t.Fatal("find original fixture blob", err)
	}
	if err := os.WriteFile(blob, []byte(strings.Repeat("x", len(alipanOpenBody))), 0600); err != nil {
		t.Fatal(err)
	}
	call(observe, probe, 503)
	if err := os.WriteFile(blob, []byte(alipanOpenBody), 0600); err != nil {
		t.Fatal(err)
	}
	call(route, request, 409)
	if f.calls.Load() != before {
		t.Fatal("stale confirmation redownloaded object")
	}
	if preview(fresh, row, dst.Parent) == request["target"] {
		t.Fatal("unchanged target after local write")
	}
	delete(request, "target")
	dst = target("legacy")
	call(observe, probe, 409)
	if f.calls.Load() != before {
		t.Fatal("local lookup contacted the provider")
	}
	// Local uploads can produce the exact generation bump, name, size, and
	// even bytes of an Alibaba import. They are not it.
	for i, body := range []string{strings.Repeat("x", int(row.Bytes)), alipanOpenBody} {
		fake := target(fmt.Sprintf("foreign-%d", i))
		pin := preview(fresh, row, fake.Parent)
		listing := listBaiduOwnedPairFolder(t, c, fake.Parent, "")
		seedBaiduLocalFile(t, c, listing, row.Name, body)
		var observed map[string]any
		if json.Unmarshal(call(observe, lookup(fresh, pin, fake), 200), &observed) != nil ||
			len(observed) != 1 || observed["target"] != pin {
			t.Fatal("unrelated local upload was presented as the original import")
		}
	}
	if f.calls.Load() != before {
		t.Fatal("unconfirmed copy contacted the provider")
	}
	delete(request, "review")
	dst = target("after-foreign")
	request["destination"] = dst
	rejectLegacy(request, dst.Parent)
	request["review"] = fresh
	request["target"] = preview(fresh, row, dst.Parent)
	check(route, 3)
	call("disconnect", fresh, 200)
	before = f.calls.Load()
	call(observe, probe, 412)
	if f.calls.Load() != before {
		t.Fatal("ended lease reached provider")
	}
}
