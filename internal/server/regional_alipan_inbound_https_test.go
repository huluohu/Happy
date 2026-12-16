//go:build linux || darwin

package server

import (
	"context"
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

type officialAlipanInboundReceiptFixture struct {
	storageScheduleStatus
	OfficialAlipanJob          string `json:"officialAlipanJob"`
	OfficialAlipanReadRevision string `json:"officialAlipanReadRevision"`
}

func TestOfficialAlipanScheduledInboundColdHTTPS(t *testing.T) {
	const user, password = "fixture-owner", "synthetic enrolled server fixture"
	const base = "/api/cloud-storage/alipan-open/"
	dir, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil || os.Chmod(dir, 0700) != nil {
		t.Fatal("private owned app root", e)
	}
	stateFile := filepath.Join(dir, "state.json")
	policy, e := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"fixture","license":"CC0","entries":["synthetic prohibited value"]}`))
	if e != nil {
		t.Fatal(e)
	}
	id, e := core.OpenLocalIdentity(stateFile, policy)
	if e != nil {
		t.Fatal(e)
	}
	init, e := id.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: user, DisplayName: "Owned fixture"}, password)
	if e == nil {
		_, e = id.Execute(init.ID, true)
	}
	id.Close()
	if e != nil {
		t.Fatal(e)
	}
	enrollBaiduOwnedAppLibrary(t, stateFile, user, password)
	open := func() (*Server, *deviceHTTPSClient, *ownedAlipanOpen, func()) {
		t.Helper()
		gate, e := core.Open(stateFile)
		if e != nil {
			t.Fatal(e)
		}
		h := httptest.NewUnstartedServer(nil)
		origin := "https://" + h.Listener.Addr().String()
		s, e := NewWithOrigin(gate, "owned-unused-bootstrap", origin, nil)
		if e != nil {
			h.Close()
			gate.Close()
			t.Fatal(e)
		}
		s.storageScheduleInterval = 120 * time.Millisecond
		f := configureOwnedAlipanOpen(t, s)
		h.Config.Handler = s
		h.StartTLS()
		jar, _ := cookiejar.New(nil)
		client := h.Client()
		client.Jar = jar
		client.Timeout = 5 * time.Second
		c := &deviceHTTPSClient{client: client, origin: origin}
		if c.call(t, "/api/auth/mode", nil).status != 200 || c.call(t, "/api/login", map[string]string{"username": user, "password": password}).status != 200 {
			t.Fatal("owner login")
		}
		c.refresh(t)
		var shutdown bool
		closeStage := func() {
			t.Helper()
			if shutdown {
				return
			}
			shutdown = true
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if e := s.DrainStorageSchedules(ctx); e != nil {
				t.Error("schedule didn't drain", e)
			}
			h.Close()
			gate.Close()
		}
		t.Cleanup(closeStage)
		return s, c, f, closeStage
	}
	call := func(c *deviceHTTPSClient, action string, in any, want int) []byte {
		t.Helper()
		w := c.call(t, base+action, in)
		if w.tls == 0 || w.status != want {
			t.Fatalf("%s: want owned HTTPS %d, got %d: %s", action, want, w.status, w.body)
		}
		return w.body
	}
	consent := func(c *deviceHTTPSClient, f *ownedAlipanOpen) (r cloudstorage.AlipanImportReview) {
		t.Helper()
		var start cloudstorage.BrowserStart
		if json.Unmarshal(call(c, "begin", struct{}{}, 200), &start) != nil {
			t.Fatal("consent start")
		}
		u, e := url.Parse(start.URL)
		if e != nil || u.Host != alipanOpenAPIHost {
			t.Fatal("consent origin", e)
		}
		nonce := u.Query().Get("state")
		if len(nonce) != 43 {
			t.Fatal("consent nonce")
		}
		f.consent(t, httptest.NewRequest(http.MethodGet, start.URL, nil), httptest.NewRecorder())
		call(c, "complete", map[string]string{"state": nonce, "code": "owned-" + nonce[:12]}, 200)
		var st cloudstorage.BrowserStatus
		if json.Unmarshal(call(c, "status", nil, 200), &st) != nil || !st.Connected || st.Folder != alipanOpenFolder || len(st.OfficialAlipanReadRevision) != 64 {
			t.Fatal("scoped lease")
		}
		return cloudstorage.AlipanImportReview{Folder: st.Folder, Revision: st.OfficialAlipanReadRevision}
	}
	_, c, f, closeOriginal := open()
	original := consent(c, f)
	create := func(c *deviceHTTPSClient, name string) string {
		t.Helper()
		root := listBaiduOwnedPairFolder(t, c, "root", "")
		w := c.call(t, "/api/files/folders/create", fb.FolderCreateRequest{Parent: "root", ParentRevision: root.Current.Revision, Name: name, Version: root.Version, Generation: root.Generation})
		var folder fb.FolderRecord
		if w.status != 201 || json.Unmarshal(w.body, &folder) != nil {
			t.Fatal("create local destination", w.status)
		}
		return folder.ID
	}
	target := func(c *deviceHTTPSClient, id, revision, previous string) map[string]any {
		t.Helper()
		local := listBaiduOwnedPairFolder(t, c, id, "")
		req, e := http.NewRequest("GET", c.origin+"/api/files/folders?parent="+id, nil)
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("X-Happy-Session", c.stamp)
		req.Header.Set("Origin", c.origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		res, e := c.client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		observation := res.Header.Get("X-Happy-Folder-Observation")
		if res.StatusCode != 200 || len(observation) != 64 {
			t.Fatal("local folder observation")
		}
		return map[string]any{"confirm": true, "sourceFolder": alipanOpenFolder, "destination": cloudBatchTarget{Parent: id, Revision: local.Current.Revision, Version: local.Version, Generation: local.Generation}, "readRevision": revision, "previousJob": previous, "localObservation": observation}
	}
	first, second := create(c, "before-restart"), create(c, "after-restart")
	start := func(c *deviceHTTPSClient, body map[string]any) (ack officialAlipanInboundReceiptFixture) {
		t.Helper()
		if json.Unmarshal(call(c, "schedule/start", body, 200), &ack) != nil || !ack.Active || ack.State != "waiting" || len(ack.OfficialAlipanJob) != 48 || ack.Source != alipanOpenFolder || ack.WindowEnds == nil {
			t.Fatal("exact startup receipt")
		}
		return
	}
	read := func(c *deviceHTTPSClient) (state officialAlipanInboundReceiptFixture) {
		t.Helper()
		if json.Unmarshal(call(c, "schedule/status", nil, 200), &state) != nil {
			t.Fatal("local job receipt")
		}
		return
	}
	wait := func(c *deviceHTTPSClient, job string, minimum int) {
		t.Helper()
		for until := time.Now().Add(5 * time.Second); ; {
			got := read(c)
			if got.OfficialAlipanJob == job && got.Rounds >= minimum && got.TotalCopied == 1 && got.State == "complete" {
				return
			}
			if !got.Active || time.Now().After(until) {
				t.Fatalf("did not verify exact job: %+v", got)
			}
			time.Sleep(15 * time.Millisecond)
		}
	}
	bytes := func(c *deviceHTTPSClient, folder string) {
		t.Helper()
		got := listBaiduOwnedPairFolder(t, c, folder, "")
		if len(got.Items) != 1 || got.Items[0].Name != alipanOpenFile || got.Items[0].SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(alipanOpenBody))) {
			t.Fatalf("wrong persisted local data: %+v", got.Items)
		}
	}
	initial := target(c, first, original.Revision, "idle")
	stale := target(c, second, original.Revision, "idle")
	firstRun := start(c, initial)
	wait(c, firstRun.OfficialAlipanJob, 2)
	if f.bytes.Load() != 1 {
		t.Fatal("already-imported file contacted content host again")
	}
	bytes(c, first)
	closeOriginal()
	coldServer, cold, next, _ := open()
	if x := read(cold); x.State != "idle" || x.Active || x.OfficialAlipanJob != "" || next.calls.Load() != 0 {
		t.Fatal("a cold process resumed old provider work")
	}
	call(cold, "schedule/start", stale, 409)
	if st := read(cold); st.State != "idle" || next.calls.Load() != 0 {
		t.Fatal("stale authorization reached provider after restart")
	}
	bytes(cold, first)
	if len(listBaiduOwnedPairFolder(t, cold, second, "").Items) != 0 {
		t.Fatal("planned target received an automatic write")
	}
	fresh := consent(cold, next)
	if fresh == original {
		t.Fatal("old grant revived")
	}
	before := next.calls.Load()
	after := target(cold, second, fresh.Revision, "idle")
	bad := target(cold, second, original.Revision, "idle")
	call(cold, "schedule/start", bad, 409)
	after["previousJob"] = firstRun.OfficialAlipanJob
	call(cold, "schedule/start", after, 409)
	invalidLocal := target(cold, second, fresh.Revision, "idle")
	invalidLocal["localObservation"] = strings.Repeat("0", 64)
	call(cold, "schedule/start", invalidLocal, 409)
	wrongRemote := target(cold, second, fresh.Revision, "idle")
	wrongRemote["sourceFolder"] = "other-folder"
	call(cold, "schedule/start", wrongRemote, 409)

	if next.calls.Load() != before || len(listBaiduOwnedPairFolder(t, cold, second, "").Items) != 0 {
		t.Fatal("old grants or cold slot reached provider")
	}
	after["previousJob"] = "idle"
	beforeSecond := listBaiduOwnedPairFolder(t, cold, second, "")
	nextRun := start(cold, after)
	if nextRun.OfficialAlipanJob == firstRun.OfficialAlipanJob {
		t.Fatal("old job receipt reused")
	}
	wait(cold, nextRun.OfficialAlipanJob, 1)
	call(cold, "schedule/stop", map[string]string{"job": firstRun.OfficialAlipanJob}, 409)
	call(cold, "schedule/stop", map[string]string{"job": nextRun.OfficialAlipanJob}, 200)

	// The actual after-rename lost result of the guarded writer is tested
	// at the storage layer. Inject its exact private receipt here for the
	// management TLS contract, using this real scheduled folder and item.
	func() {
		found := listBaiduOwnedPairFolder(t, cold, second, "")
		if len(found.Items) != 1 {
			t.Fatal("actual scheduled item missing")
		}
		item := found.Items[0]
		coldServer.storageScheduleMu.Lock()
		job := coldServer.storageSchedule
		old := job.status
		coldServer.storageScheduleMu.Unlock()
		selector := map[string]string{"job": nextRun.OfficialAlipanJob, "readRevision": fresh.Revision}
		call(cold, "schedule/check-import", selector, 412)
		var scope core.MountedFolderMediaReviewScope
		err := coldServer.gateway.WithEnrolledFolderMedia(t.Context(), job.owner, func(_ *fb.FolderMedia, a fb.Access) error {
			var e error
			scope, e = coldServer.gateway.PairedFolderMediaScope(a)
			return e
		})
		if err != nil {
			t.Fatal("native scope", err)
		}
		set := func(proof *officialInboundImportAttempt) {
			coldServer.storageScheduleMu.Lock()
			defer coldServer.storageScheduleMu.Unlock()
			job.status = old
			job.status.State = "check-local"
			job.status.officialInboundImportAttempt = proof
			job.status.Copied, job.status.TotalCopied = 0, 0
		}
		defer func() {
			coldServer.storageScheduleMu.Lock()
			defer coldServer.storageScheduleMu.Unlock()
			job.status = old
		}()
		proof := &officialInboundImportAttempt{item: item, registration: after["localObservation"].(string),
			before: beforeSecond.Current, version: beforeSecond.Version, generation: beforeSecond.Generation, scope: scope}
		set(proof)
		n := next.calls.Load()
		got := read(cold)
		if got.State != "check-local" || got.TotalCopied != 0 || got.OfficialAlipanCheckImportName != item.Name || got.Official115CheckImportName != "" {
			t.Fatal("wrong public receipt", got)
		}
		var r struct {
			Job       string   `json:"job"`
			Candidate *fb.Item `json:"candidate"`
		}
		if json.Unmarshal(call(cold, "schedule/check-import", selector, 200), &r) != nil || r.Job != nextRun.OfficialAlipanJob ||
			r.Candidate == nil || *r.Candidate != item {
			t.Fatal("exact local candidate missing", r)
		}
		lookalike := *proof
		lookalike.item.ID = "f-" + strings.Repeat("0", 32)
		set(&lookalike)
		r.Candidate = nil
		if json.Unmarshal(call(cold, "schedule/check-import", selector, 200), &r) != nil || r.Candidate != nil {
			t.Fatal("same-name/same-bytes different publication identity exposed", r)
		}
		set(proof)
		call(cold, "schedule/check-import", map[string]string{"job": firstRun.OfficialAlipanJob, "readRevision": fresh.Revision}, 412)
		call(cold, "schedule/check-import", map[string]string{"job": nextRun.OfficialAlipanJob, "readRevision": original.Revision}, 412)
		if next.calls.Load() != n || read(cold).TotalCopied != 0 || len(listBaiduOwnedPairFolder(t, cold, second, "").Items) != 1 {
			t.Fatal("the local check called the provider, changed totals, or saved another copy")
		}
	}()
	call(cold, "disconnect", fresh, 200)
	call(cold, "schedule/check-import", map[string]string{"job": nextRun.OfficialAlipanJob, "readRevision": fresh.Revision}, 412)
	got := read(cold)
	if got.Active || got.State != "stopped" || got.OfficialAlipanJob != nextRun.OfficialAlipanJob || got.OfficialAlipanReadRevision != "" || got.TotalCopied != 1 || next.bytes.Load() != 1 {
		t.Fatalf("original grant did not drain into its exact receipt: %+v", got)
	}
	bytes(cold, second)
	before = next.calls.Load()
	call(cold, "schedule/start", after, 409)
	for _, r := range []string{"upload-schedule/start", "pair-schedule/start", "write/commit"} {
		call(cold, r, struct{}{}, 404)
	}
	if next.calls.Load() != before {
		t.Fatal("retired or forbidden path contacted provider")
	}
}

// A worker that has acknowledged cancellation may still be waiting for the
// final filesystem step. Both HTTPS controls must return without claiming that
// the original job drained, and still report its real outcome when it does.
func TestOfficialAlipanTimedStopAndDisconnectDeadlineHTTPS(t *testing.T) {
	for _, action := range []string{"schedule/stop", "disconnect"} {
		t.Run(action, func(t *testing.T) {
			t.Parallel()
			const base = "/api/cloud-storage/alipan-open/"
			s, c, _ := deviceHTTPSFixture(t, false)
			provider := configureOwnedAlipanOpen(t, s)
			if c.call(t, "/api/auth/mode", nil).status != 200 || c.call(t, "/api/login", map[string]string{"username": "fixture-owner", "password": "synthetic enrolled server fixture"}).status != 200 {
				t.Fatal("owner login")
			}
			c.refresh(t)
			var begin cloudstorage.BrowserStart
			if w := c.call(t, base+"begin", struct{}{}); w.status != 200 || json.Unmarshal(w.body, &begin) != nil {
				t.Fatal("begin", w.status)
			}
			u, err := url.Parse(begin.URL)
			if err != nil || u.Host != alipanOpenAPIHost || len(u.Query().Get("state")) != 43 {
				t.Fatal("challenge", err)
			}
			nonce := u.Query().Get("state")
			provider.consent(t, httptest.NewRequest("GET", begin.URL, nil), httptest.NewRecorder())
			if w := c.call(t, base+"complete", map[string]string{"state": nonce, "code": "owned-" + nonce[:12]}); w.status != 200 {
				t.Fatal("complete", w.status)
			}
			var auth cloudstorage.BrowserStatus
			if w := c.call(t, base+"status", nil); w.status != 200 || json.Unmarshal(w.body, &auth) != nil || len(auth.OfficialAlipanReadRevision) != 64 {
				t.Fatal("current grant", w.status)
			}
			cookie := c.cookie(t)
			s.mu.Lock()
			owner := s.sessions[cookie].principal
			s.mu.Unlock()
			worker, cancel := context.WithCancel(t.Context())
			defer cancel()
			release := make(chan struct{})
			released := false
			defer func() {
				if !released {
					close(release)
				}
			}()
			jobID := strings.Repeat("a", 48)
			hold := &storageScheduleJob{provider: cloudstorage.OfficialAlipanProvider, owner: owner, cancel: cancel, done: make(chan struct{}),
				status: storageScheduleStatus{Active: true, State: "complete", Source: alipanOpenFolder, Target: "fixture", Rounds: 1, Copied: 1, TotalCopied: 1,
					OfficialAlipanJob: jobID, OfficialAlipanReadRevision: auth.OfficialAlipanReadRevision}}
			s.storageScheduleMu.Lock()
			s.storageSchedule = hold
			s.storageScheduleMu.Unlock()
			go func() {
				<-worker.Done()
				<-release
				s.storageScheduleMu.Lock()
				hold.status.Active, hold.status.State = false, "stopped"
				s.storageScheduleMu.Unlock()
				close(hold.done)
			}()
			var payload any = map[string]string{"job": jobID}
			if action == "disconnect" {
				payload = cloudstorage.AlipanImportReview{Folder: alipanOpenFolder, Revision: auth.OfficialAlipanReadRevision}
			}
			before := provider.calls.Load()
			w := c.call(t, base+action, payload)
			var problem map[string]string
			if w.tls == 0 || w.status != 409 || json.Unmarshal(w.body, &problem) != nil || problem["code"] != "cloud_storage_busy" {
				t.Fatal("original drain still pending", w.status, string(w.body))
			}
			if worker.Err() == nil {
				t.Fatal("original worker wasn't canceled")
			}
			select {
			case <-hold.done:
				t.Fatal("reported a held stage as drained")
			default:
			}
			status := func() (got officialAlipanInboundReceiptFixture) {
				t.Helper()
				if w := c.call(t, base+"schedule/status", nil); w.status != 200 || json.Unmarshal(w.body, &got) != nil {
					t.Fatal("local job status", w.status)
				}
				if got.OfficialAlipanJob != jobID || got.TotalCopied != 1 || provider.calls.Load() != before {
					t.Fatal("lost receipt or dispatched new provider work")
				}
				return
			}
			pending := status()
			if !pending.Active || pending.State != "complete" {
				t.Fatal("pending old job replaced")
			}
			if (pending.OfficialAlipanReadRevision == "") != (action == "disconnect") {
				t.Fatal("wrong grant retirement")
			}
			close(release)
			released = true
			select {
			case <-hold.done:
			case <-time.After(time.Second):
				t.Fatal("original worker did not drain after release")
			}
			if got := status(); got.Active || got.State != "stopped" {
				t.Fatal("wrong actual drain", got.State)
			}
		})
	}
}
