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
	"testing"
	"time"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

// Only loopback management HTTPS and the owned 115 contract fixture. The
// second gateway reopens the original persisted local files, not the job.
func TestOfficial115StoppedReceiptColdHTTPS(t *testing.T) {
	const user, password = "fixture-owner", "synthetic enrolled server fixture"
	const base = "/api/cloud-storage/115-open/"
	t.Setenv("HAPPY_TEST_115_OFFICIAL_DEVICE", "0")
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(dir, 0700) != nil {
		t.Fatal("private fixture root", err)
	}
	state := filepath.Join(dir, "state.json")
	policy, err := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"fixture","license":"CC0","entries":["synthetic prohibited value"]}`))
	if err != nil {
		t.Fatal(err)
	}
	setup, err := core.OpenLocalIdentity(state, policy)
	if err != nil {
		t.Fatal(err)
	}
	review, err := setup.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: user, DisplayName: "Owned fixture"}, password)
	if err == nil {
		_, err = setup.Execute(review.ID, true)
	}
	setup.Close()
	if err != nil {
		t.Fatal(err)
	}
	enrollBaiduOwnedAppLibrary(t, state, user, password)

	open := func() (*deviceHTTPSClient, *official115OwnedFixture, func()) {
		t.Helper()
		g, err := core.Open(state)
		if err != nil {
			t.Fatal(err)
		}
		h := httptest.NewUnstartedServer(nil)
		origin := "https://" + h.Listener.Addr().String()
		s, err := NewWithOrigin(g, "owned-unused-bootstrap", origin, nil)
		if err != nil {
			h.Close()
			g.Close()
			t.Fatal(err)
		}
		f := configureOwnedOfficial115(t, s)
		h.Config.Handler = s
		h.StartTLS()
		client := h.Client()
		client.Jar, _ = cookiejar.New(nil)
		client.Timeout = 5 * time.Second
		c := &deviceHTTPSClient{client: client, origin: origin}
		var closed bool
		finish := func() {
			if closed {
				return
			}
			closed = true
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if e := s.DrainStorageSchedules(ctx); e != nil {
				t.Error("fixture did not drain", e)
			}
			h.Close()
			g.Close()
		}
		t.Cleanup(finish)
		if c.call(t, "/api/auth/mode", nil).status != 200 ||
			c.call(t, "/api/login", map[string]string{"username": user, "password": password}).status != 200 {
			t.Fatal("owner login")
		}
		c.refresh(t)
		return c, f, finish
	}
	call := func(c *deviceHTTPSClient, route string, in any, want int) []byte {
		t.Helper()
		w := c.call(t, base+route, in)
		if w.tls == 0 || w.status != want {
			t.Fatalf("%s: wanted TLS %d, got %d %s", route, want, w.status, w.body)
		}
		return w.body
	}
	decode := func(data []byte, out any) {
		t.Helper()
		if err := json.Unmarshal(data, out); err != nil {
			t.Fatal(err)
		}
	}
	browserStatus := func(c *deviceHTTPSClient) (s cloudstorage.BrowserStatus) {
		t.Helper()
		decode(call(c, "status", nil, 200), &s)
		return
	}
	approval := func(c *deviceHTTPSClient) string {
		t.Helper()
		var start cloudstorage.BrowserStart
		decode(call(c, "begin", struct{}{}, 200), &start)
		u, err := url.Parse(start.URL)
		if err != nil || u.Host != "passportapi.115.com" || start.Folder != test115OfficialFolder {
			t.Fatal("unexpected owned consent", err)
		}
		call(c, "complete", map[string]string{"state": u.Query().Get("state"), "code": "owned-code"}, 200)
		s := browserStatus(c)
		if !s.Connected || s.Folder != test115OfficialFolder || len(s.Official115ReadRevision) != 64 {
			t.Fatal("original folder approval missing")
		}
		return s.Official115ReadRevision
	}
	choose := func(c *deviceHTTPSClient) cloudstorage.Entry {
		t.Helper()
		var cat cloudstorage.Catalog
		decode(call(c, "list", nil, 200), &cat)
		for _, r := range cat.Entries {
			if r.ID == "51" && r.Name == test115OfficialFile && r.Version != "" {
				return r
			}
		}
		t.Fatal("exact listed source not present")
		return cloudstorage.Entry{}
	}
	schedule := func(c *deviceHTTPSClient) (s storageScheduleStatus) {
		t.Helper()
		decode(call(c, "schedule/status", nil, 200), &s)
		return
	}
	original, f, closeOriginal := open()
	grant := approval(original)
	row := choose(original)
	local := listBaiduOwnedPairFolder(t, original, "root", "")
	req, err := http.NewRequest(http.MethodGet, original.origin+"/api/files/folders?parent=root", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Happy-Session", original.stamp)
	req.Header.Set("Origin", original.origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	res, err := original.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	observation := res.Header.Get("X-Happy-Folder-Observation")
	res.Body.Close()
	if res.TLS == nil || res.StatusCode != 200 || len(observation) != 64 {
		t.Fatal("locked folder read", res.StatusCode)
	}
	start := map[string]any{"confirm": true, "sourceFolder": test115OfficialFolder, "readRevision": grant, "previousJob": "idle",
		"destination":      cloudBatchTarget{Parent: "root", Revision: local.Current.Revision, Version: local.Version, Generation: local.Generation},
		"localObservation": observation}
	var ack storageScheduleStatus
	decode(call(original, "schedule/start", start, 200), &ack)
	if len(ack.Official115Job) != 48 || !ack.Active || ack.Official115ReadRevision != grant {
		t.Fatal("exact original job not started")
	}
	for until := time.Now().Add(5 * time.Second); ; {
		got := schedule(original)
		if got.Official115Job == ack.Official115Job && got.State == "complete" && got.TotalCopied == 1 {
			break
		}
		if !got.Active || time.Now().After(until) {
			t.Fatalf("owned scheduled copy did not settle: %+v", got)
		}
		time.Sleep(15 * time.Millisecond)
	}
	stop := map[string]string{"job": ack.Official115Job}
	call(original, "schedule/stop", stop, 200)
	if got := schedule(original); got.Active || got.State != "stopped" || got.Official115Job != ack.Official115Job ||
		got.TotalCopied != 1 || f.bytes.Load() != 1 {
		t.Fatalf("exact stop receipt: %+v", got)
	}
	wire := official115Selection{Folder: test115OfficialFolder, ReadRevision: grant, Selected: row}
	closeOriginal()

	cold, next, _ := open()
	if s := browserStatus(cold); s.Connected || s.Awaiting || s.Official115ReadRevision != "" {
		t.Fatal("old grant revived")
	}
	if got := schedule(cold); got.Active || got.State != "idle" || got.Official115Job != "" || got.TotalCopied != 0 {
		t.Fatal("stopped receipt revived")
	}
	call(cold, "schedule/stop", stop, 409)
	call(cold, "schedule/check-import", map[string]string{"job": ack.Official115Job, "readRevision": grant}, 412)
	call(cold, "download-pinned", wire, 409)
	if next.calls.Load() != 0 {
		t.Fatal("cold read contacted provider without a new approval")
	}
	restored := listBaiduOwnedPairFolder(t, cold, "root", "")
	if len(restored.Items) != 1 || restored.Items[0].Name != row.Name ||
		restored.Items[0].SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(test115OfficialBody))) {
		t.Fatal("cold restart lost the already-confirmed imported file", restored.Items)
	}

	fresh := approval(cold)
	if fresh == grant {
		t.Fatal("prior grant was reused")
	}
	before := next.calls.Load()
	call(cold, "download-pinned", wire, 409)
	if next.calls.Load() != before {
		t.Fatal("old download review borrowed the fresh connection")
	}
	current := official115Selection{Folder: test115OfficialFolder, ReadRevision: fresh, Selected: choose(cold)}
	if string(call(cold, "download-pinned", current, 200)) != test115OfficialBody || next.bytes.Load() != 1 {
		t.Fatal("fresh explicit selection did not download exact signed-link bytes")
	}
	if got := schedule(cold); got.Active || got.State != "idle" || got.Official115Job != "" {
		t.Fatal("explicit download created a timer")
	}
}
