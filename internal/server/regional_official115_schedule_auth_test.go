//go:build linux || darwin

package server

import (
	"encoding/json"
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

// Happy's real Start and status endpoints use independent owned HTTPS
// provider and byte hosts. A byte-host 401 is not a bearer-grant failure.
func TestOfficial115ScheduleGrantExpiryHTTPS(t *testing.T) {
	for _, tc := range []struct {
		name    string
		phase   int32
		bytes   int32
		want    string
		expired bool
	}{
		{"list", 1, 0, "auth-failed", true},
		{"signed lookup", 2, 0, "auth-failed", true},
		{"post-body roster", 3, 1, "auth-failed", true},
		{"signed byte origin", 4, 1, "check-remote-roster", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const user, password = "fixture-owner", "synthetic enrolled server fixture"
			const base = "/api/cloud-storage/115-open/"
			t.Setenv("HAPPY_TEST_115_OFFICIAL_DEVICE", "0")
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil || os.Chmod(dir, 0700) != nil {
				t.Fatal("private owned app root", err)
			}
			stateFile := filepath.Join(dir, "state.json")
			policy, err := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"fixture","license":"CC0","entries":["synthetic prohibited value"]}`))
			if err != nil {
				t.Fatal(err)
			}
			initialize, err := core.OpenLocalIdentity(stateFile, policy)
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
			enrollBaiduOwnedAppLibrary(t, stateFile, user, password)
			gateway, err := core.Open(stateFile)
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
			status := func() (st cloudstorage.BrowserStatus) {
				t.Helper()
				if json.Unmarshal(call("status", nil, 200), &st) != nil {
					t.Fatal("connection status")
				}
				return
			}
			connect := func() string {
				t.Helper()
				var start cloudstorage.BrowserStart
				if json.Unmarshal(call("begin", struct{}{}, 200), &start) != nil || start.Folder != test115OfficialFolder {
					t.Fatal("consent start")
				}
				u, err := url.Parse(start.URL)
				if err != nil || u.Host != "passportapi.115.com" {
					t.Fatal("approval challenge", err)
				}
				call("complete", map[string]string{"state": u.Query().Get("state"), "code": "owned-code"}, 200)
				st := status()
				if !st.Connected || len(st.Official115ReadRevision) != 64 {
					t.Fatal("owned grant")
				}
				return st.Official115ReadRevision
			}
			rev := connect()
			list := func() fb.FolderListing { return listBaiduOwnedPairFolder(t, c, "root", "") }
			initial := list()
			req, err := http.NewRequest("GET", origin+"/api/files/folders?parent=root", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("X-Happy-Session", c.stamp)
			req.Header.Set("Origin", origin)
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			res, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			observation := res.Header.Get("X-Happy-Folder-Observation")
			res.Body.Close()
			if res.StatusCode != 200 || len(observation) != 64 || len(initial.Items) != 0 {
				t.Fatal("owned local target")
			}
			start := map[string]any{"confirm": true, "sourceFolder": test115OfficialFolder,
				"destination":  cloudBatchTarget{Parent: "root", Revision: initial.Current.Revision, Version: initial.Version, Generation: initial.Generation},
				"readRevision": rev, "previousJob": "idle", "localObservation": observation}
			wait := func() (got storageScheduleStatus) {
				t.Helper()
				s.storageScheduleMu.Lock()
				job := s.storageSchedule
				s.storageScheduleMu.Unlock()
				if job == nil {
					t.Fatal("missing admitted schedule")
				}
				select {
				case <-job.done:
				case <-time.After(5 * time.Second):
					t.Fatal("terminal schedule did not drain")
				}
				if json.Unmarshal(call("schedule/status", nil, 200), &got) != nil {
					t.Fatal("job status receipt")
				}
				return
			}
			f.unauthorized.Store(tc.phase)
			call("schedule/start", start, 200)
			job := wait()
			if job.State != tc.want || job.Active || job.TotalCopied != 0 || job.Official115Job == "" || f.bytes.Load() != tc.bytes || len(list().Items) != 0 {
				t.Fatalf("wrong terminal receipt: %+v, bytes requests %d", job, f.bytes.Load())
			}
			st := status()
			if st.Connected == tc.expired || tc.expired && (st.Official115ReadRevision != "" || job.Official115ReadRevision != "") || !tc.expired && (st.Official115ReadRevision != rev || job.Official115ReadRevision != rev) {
				t.Fatal("wrong current grant or retired receipt selector")
			}
			stoppedCalls := f.calls.Load()
			start["previousJob"] = job.Official115Job
			if tc.expired {
				call("schedule/start", start, 409)
				if f.calls.Load() != stoppedCalls {
					t.Fatal("expired grant contacted provider again")
				}
			} else {
				call("disconnect", map[string]string{"readRevision": rev}, 200)
			}
			f.unauthorized.Store(0)
			fresh := connect()
			if fresh == rev {
				t.Fatal("old selector retained after explicit authorization")
			}
			calls := f.calls.Load()
			call("schedule/start", start, 409)
			if f.calls.Load() != calls || len(list().Items) != 0 {
				t.Fatal("old reviewed start reached new authorization")
			}
			start["readRevision"] = fresh
			var ack storageScheduleStatus
			if json.Unmarshal(call("schedule/start", start, 200), &ack) != nil || ack.Official115Job == job.Official115Job {
				t.Fatal("fresh explicit schedule missing")
			}
			until := time.Now().Add(5 * time.Second)
			for {
				var live storageScheduleStatus
				if json.Unmarshal(call("schedule/status", nil, 200), &live) != nil {
					t.Fatal("new job status")
				}
				if live.State == "complete" && live.TotalCopied == 1 {
					break
				}
				if !live.Active || time.Now().After(until) {
					t.Fatalf("fresh schedule did not import: %+v", live)
				}
				time.Sleep(15 * time.Millisecond)
			}
			call("disconnect", map[string]string{"readRevision": fresh}, 200)
			if found := list().Items; len(found) != 1 || found[0].Name != test115OfficialFile {
				t.Fatalf("wrong admitted file: %+v", found)
			}
		})
	}
}
