//go:build linux || darwin

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
	fb "happy.local/happy/internal/filebrowser"
	"happy.local/happy/internal/identity"
)

// Happy and the owned provider both run over loopback TLS; no external application is used.
func TestOfficial115LibraryHTTPS(t *testing.T) {
	const user, password = "fixture-owner", "synthetic enrolled server fixture"
	const base = "/api/cloud-storage/115-open/"
	const route = "import-reviewed"
	const device = false
	t.Setenv("HAPPY_TEST_115_OFFICIAL_DEVICE", "0")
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
	f := configureOwnedOfficial115(t, s)
	var dropReply atomic.Bool
	lost := make(chan *httptest.ResponseRecorder, 1)
	h.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == base+route && dropReply.Swap(false) {
			rec := httptest.NewRecorder()
			s.ServeHTTP(rec, r)
			lost <- rec
			panic(http.ErrAbortHandler)
		}
		s.ServeHTTP(w, r)
	})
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
	connect := func() string {
		t.Helper()
		var start cloudstorage.BrowserStart
		if json.Unmarshal(call("begin", struct{}{}, 200), &start) != nil || start.Folder != test115OfficialFolder {
			t.Fatal("challenge")
		}
		if device {
			f.deviceState.Store(2)
			call("device/poll", map[string]string{"handle": start.Handle}, 200)
		} else {
			u, err := url.Parse(start.URL)
			if err != nil || u.Host != "passportapi.115.com" {
				t.Fatal("approval")
			}
			call("complete", map[string]string{"state": u.Query().Get("state"), "code": "owned-code"}, 200)
		}
		var status cloudstorage.BrowserStatus
		if json.Unmarshal(call("status", nil, 200), &status) != nil || !status.Connected || status.Official115Device != device || len(status.Official115ReadRevision) != 64 {
			t.Fatal("review status")
		}
		return status.Official115ReadRevision
	}
	old := connect()
	call("disconnect", map[string]string{"readRevision": old}, 200)
	revision := connect()
	var catalog cloudstorage.Catalog
	if json.Unmarshal(call("list", nil, 200), &catalog) != nil || len(catalog.Entries) != 2 {
		t.Fatal("directory listing")
	}
	var selected cloudstorage.Entry
	for _, e := range catalog.Entries {
		if e.Name == test115OfficialFile {
			selected = e
		}
	}
	if selected.ID != "51" || selected.Version == "" {
		t.Fatal("selected entry")
	}
	src := official115Selection{Folder: test115OfficialFolder, ReadRevision: revision, Selected: selected}
	preview := func() string {
		t.Helper()
		var v struct {
			Target string `json:"target"`
		}
		if json.Unmarshal(call("import-target", map[string]any{"source": src, "parent": "root"}, 200), &v) != nil || len(v.Target) != 64 {
			t.Fatal("target review")
		}
		return v.Target
	}
	observeFor := func(c *deviceHTTPSClient) string {
		t.Helper()
		req, err := http.NewRequest("GET", origin+"/api/files/folders?parent=root", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Happy-Session", c.stamp)
		req.Header.Set("Origin", origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		rsp, err := c.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer rsp.Body.Close()
		id := rsp.Header.Get("X-Happy-Folder-Observation")
		if rsp.StatusCode != 200 || len(id) != 64 {
			t.Fatal("missing local observation", rsp.StatusCode)
		}
		return id
	}
	observe := func() string { return observeFor(c) }
	swap := func(from, to string) { t.Helper(); move("", to); move(from, "") }
	list := func() fb.FolderListing { return listBaiduOwnedPairFolder(t, c, "root", "") }
	initial := list()
	registration, seal := observe(), preview()
	local := cloudBatchTarget{Parent: "root", Revision: initial.Current.Revision, Version: initial.Version, Generation: initial.Generation}
	destination := fb.FolderUploadRequest{Parent: local.Parent, Name: selected.Name, ParentRevision: local.Revision, Version: local.Version, Generation: local.Generation}
	manual := map[string]any{"source": src, "target": seal, "destination": destination, "confirm": true}
	checkOriginal := map[string]any{"source": src, "target": seal, "destination": destination}
	type localObservation struct {
		Target    string   `json:"target"`
		Candidate *fb.Item `json:"candidate"`
	}
	var pending localObservation
	localOnly := f.calls.Load()
	if e := json.Unmarshal(call("import-observe", checkOriginal, 200), &pending); e != nil ||
		pending.Target != seal || pending.Candidate != nil || f.calls.Load() != localOnly {
		t.Fatal("a pre-import observation contacted 115 or invented a candidate", e)
	}
	start := map[string]any{"confirm": true, "sourceFolder": src.Folder, "destination": local, "readRevision": revision, "previousJob": "idle"}
	before := f.calls.Load()
	call("import", map[string]any{"confirm": true, "selected": selected, "destination": destination}, 412)
	call("schedule/start", start, 409)
	start["localObservation"] = strings.Repeat("0", 64)
	call("schedule/start", start, 409)
	otherClient := *client
	otherClient.Jar, _ = cookiejar.New(nil)
	other := &deviceHTTPSClient{client: &otherClient, origin: origin}
	if other.call(t, "/api/auth/mode", nil).status != 200 || other.call(t, "/api/login", map[string]string{"username": user, "password": password}).status != 200 {
		t.Fatal("second login")
	}
	other.refresh(t)
	if w := other.call(t, base+"disconnect", map[string]string{"readRevision": revision}); w.status != 412 {
		t.Fatal("other session disconnected the read grant", w.status)
	}
	foreign := observeFor(other)
	if foreign == registration {
		t.Fatal("inherited local observation")
	}
	start["localObservation"] = foreign
	call("schedule/start", start, 409)
	start["localObservation"] = registration
	if other.call(t, base+route, manual).status != 412 || other.call(t, base+"schedule/start", start).status != 409 ||
		other.call(t, base+"import-observe", checkOriginal).status != 412 {
		t.Fatal("other session inherited approval")
	}
	swap("spare-", "first-")
	alt := list()
	if initial.Current != alt.Current || initial.Generation != alt.Generation || initial.Version != alt.Version || observe() == registration || preview() == seal {
		t.Fatal("independent registration identity")
	}
	call(route, manual, 409)
	call("import-observe", checkOriginal, 409)
	call("schedule/start", start, 409)
	if f.calls.Load() != before || len(list().Items) != 0 {
		t.Fatal("changed registration reached provider or local storage")
	}
	swap("first-", "spare-")
	if observe() != registration || preview() != seal {
		t.Fatal("original enrollment changed")
	}
	for _, scheduled := range []bool{false, true} {
		func() {
			t.Helper()
			barrier := &official115BodyBarrier{make(chan struct{}), make(chan struct{})}
			f.bodyBarrier.Store(barrier)
			done := make(chan int, 1)
			func() {
				defer close(barrier.resume)
				if scheduled {
					call("schedule/start", start, 200)
				} else {
					go func() { done <- c.call(t, base+route, manual).status }()
				}
				select {
				case <-barrier.started:
					swap("spare-", "first-")
				case code := <-done:
					t.Fatalf("unexpected early response %d", code)
				case <-time.After(4 * time.Second):
					t.Fatal("no owned download")
				}
			}()
			if scheduled {
				s.storageScheduleMu.Lock()
				job := s.storageSchedule
				s.storageScheduleMu.Unlock()
				select {
				case <-job.done:
				case <-time.After(5 * time.Second):
					t.Fatal("job did not stop")
				}
				if job.status.State != "check-local" || job.official115Observation != "" || job.status.TotalCopied != 0 {
					t.Fatal("job did not retire local evidence", job.status.State)
				}
				start["previousJob"] = job.status.Official115Job
			} else {
				select {
				case status := <-done:
					if status != 409 {
						t.Fatal("manual registration change", status)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("missing manual response")
				}
			}
			if len(list().Items) != 0 {
				t.Fatal("replacement received data")
			}
			swap("first-", "spare-")
			if len(list().Items) != 0 {
				t.Fatal("original received data")
			}
		}()
	}
	// Independent positive controls: let the same enrolled library advance its
	// counters on successful publication, never change its registration.
	raw, err := json.Marshal(manual)
	if err != nil {
		t.Fatal(err)
	}
	post, err := http.NewRequest(http.MethodPost, origin+base+route, strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	post.Header.Set("X-Happy-Session", c.stamp)
	post.Header.Set("Origin", origin)
	post.Header.Set("Sec-Fetch-Site", "same-origin")
	post.Header.Set("Content-Type", "application/json")
	dropReply.Store(true)
	if response, err := c.client.Do(post); err == nil {
		response.Body.Close()
		t.Fatal("the original HTTP reply was not interrupted")
	}
	var item fb.Item
	select {
	case recorded := <-lost:
		if recorded.Code != http.StatusCreated || json.Unmarshal(recorded.Body.Bytes(), &item) != nil ||
			item.Name != selected.Name || len(list().Items) != 1 || observe() != registration {
			t.Fatal("owned submission did not commit before losing its 201", recorded.Code, recorded.Body.String())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no interrupted owned import")
	}
	localOnly = f.calls.Load()
	var candidate localObservation
	if e := json.Unmarshal(call("import-observe", checkOriginal, 200), &candidate); e != nil ||
		candidate.Target != seal || candidate.Candidate == nil || *candidate.Candidate != item {
		t.Fatal("read-only candidate did not match exact original content", e, candidate)
	}
	if f.calls.Load() != localOnly || len(list().Items) != 1 {
		t.Fatal("local observation contacted 115 or repeated the import")
	}
	// The actual native storage acknowledgement fault is independently
	// exercised in TestObservedFolderUploadRetainsExactTerminalAttempt.
	// Here feed the same private proof from a real owned HTTPS publication
	// to the finished worker and prove the production management contract.
	s.storageScheduleMu.Lock()
	stopped := s.storageSchedule
	baseStatus := stopped.status
	s.storageScheduleMu.Unlock()
	checkJob := map[string]string{"job": baseStatus.Official115Job, "readRevision": revision}
	call("schedule/check-import", checkJob, 412)
	var scope core.MountedFolderMediaReviewScope
	err = gateway.WithEnrolledFolderMedia(context.Background(), stopped.owner, func(_ *fb.FolderMedia, a fb.Access) error {
		var e error
		scope, e = gateway.PairedFolderMediaScope(a)
		return e
	})
	if err != nil {
		t.Fatal("owned storage scope", err)
	}
	explicit := &officialInboundImportAttempt{item: item, checksum: selected.Version[:40], registration: registration,
		before: initial.Current, version: initial.Version, generation: initial.Generation, scope: scope}
	setProof := func(proof *officialInboundImportAttempt) {
		s.storageScheduleMu.Lock()
		stopped.status.officialInboundImportAttempt = proof
		s.storageScheduleMu.Unlock()
	}
	setProof(explicit)
	var receipt storageScheduleStatus
	if json.Unmarshal(call("schedule/status", nil, 200), &receipt) != nil || receipt.Official115CheckImportName != item.Name ||
		receipt.TotalCopied != baseStatus.TotalCopied || receipt.Active || receipt.State != "check-local" {
		t.Fatal("terminal status did not retain the exact check", receipt)
	}
	var checked struct {
		Job       string   `json:"job"`
		Candidate *fb.Item `json:"candidate"`
	}
	if json.Unmarshal(call("schedule/check-import", checkJob, 200), &checked) != nil ||
		checked.Job != baseStatus.Official115Job || checked.Candidate == nil || *checked.Candidate != item {
		t.Fatal("only the original local object should be returned", checked)
	}
	call("schedule/check-import", map[string]string{"job": strings.Repeat("0", 48), "readRevision": revision}, 412)
	call("schedule/check-import", map[string]string{"job": baseStatus.Official115Job, "readRevision": old}, 412)
	if other.call(t, base+"schedule/check-import", checkJob).status != 412 {
		t.Fatal("another session inherited the stopped job check")
	}
	lookalike := *explicit
	lookalike.item.ID = "f-" + strings.Repeat("0", 32)
	setProof(&lookalike)
	checked.Candidate = nil
	if json.Unmarshal(call("schedule/check-import", checkJob, 200), &checked) != nil || checked.Candidate != nil {
		t.Fatal("same-name, same-byte object with different publication identity was accepted", checked)
	}
	setProof(explicit)
	swap("spare-", "first-")
	call("schedule/check-import", checkJob, 409)
	swap("first-", "spare-")
	if f.calls.Load() != localOnly || len(list().Items) != 1 {
		t.Fatal("local check made a provider request or changed file storage")
	}

	updated := list()
	start["destination"] = cloudBatchTarget{Parent: "root", Revision: updated.Current.Revision, Version: updated.Version, Generation: updated.Generation}
	f.scheduleNew.Store(true)
	var ack storageScheduleStatus
	if json.Unmarshal(call("schedule/start", start, 200), &ack) != nil || ack.Official115Job == "" {
		t.Fatal("job acknowledgement")
	}
	until := time.Now().Add(5 * time.Second)
	for {
		var state storageScheduleStatus
		if json.Unmarshal(call("schedule/status", nil, 200), &state) != nil {
			t.Fatal("job status")
		}
		if state.State == "complete" && state.TotalCopied == 1 {
			break
		}
		if !state.Active || time.Now().After(until) {
			t.Fatal("positive job", state.State)
		}
		time.Sleep(15 * time.Millisecond)
	}
	call("schedule/check-import", checkJob, 412)
	call("disconnect", map[string]string{"readRevision": old}, 412)
	call("disconnect", struct{}{}, 412)
	var live, retired storageScheduleStatus
	if json.Unmarshal(call("schedule/status", nil, 200), &live) != nil || !live.Active || live.Official115Job != ack.Official115Job || live.Official115ReadRevision != revision {
		t.Fatal("stale disconnect retired the replacement job")
	}
	call("disconnect", map[string]string{"readRevision": revision}, 200)
	localOnly = f.calls.Load()
	call("import-observe", checkOriginal, 412)
	if f.calls.Load() != localOnly {
		t.Fatal("retired read grant reached 115")
	}
	if json.Unmarshal(call("schedule/status", nil, 200), &retired) != nil || retired.Active || retired.Official115Job != ack.Official115Job || retired.TotalCopied != 1 || retired.Official115ReadRevision != "" {
		t.Fatal("original task did not drain")
	}
	if len(list().Items) != 2 || observe() != registration {
		t.Fatal("valid scheduled save")
	}
}
