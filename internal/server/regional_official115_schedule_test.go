package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"happy.local/happy/internal/cloudstorage"
)

type official115AdmissionTransport func(*http.Request) (*http.Response, error)

func (f official115AdmissionTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

// The enrolled owner has no local file library. A current review must reach
// that separate local check; stale selections must fail before it, with no
// background job or new calls to the provider.
func TestOfficial115ScheduledSameDirectoryHTTPS(t *testing.T) {
	const base = "/api/cloud-storage/115-open/"
	const folder = "9007199254740993"
	s, c, _ := deviceHTTPSFixture(t, false)
	var requests, exchanges atomic.Int32
	tr := official115AdmissionTransport(func(r *http.Request) (*http.Response, error) {
		requests.Add(1)
		var body string
		switch {
		case r.Method == "POST" && r.URL.String() == "https://passportapi.115.com/open/authCodeToToken":
			body = fmt.Sprintf(`{"state":1,"code":0,"data":{"access_token":"owned-%d","expires_in":600}}`, exchanges.Add(1))
		case r.Method == "GET" && r.URL.Scheme == "https" && r.URL.Host == "proapi.115.com" && r.URL.Path == "/open/ufile/files" && r.URL.Query().Get("cid") == folder && r.Header.Get("Authorization") == fmt.Sprintf("Bearer owned-%d", exchanges.Load()):
			body = `{"state":true,"code":0,"data":[],"cid":9007199254740993,"offset":0,"limit":1,"count":0,"cur":1}`
		default:
			t.Error("unexpected provider operation")
			return nil, cloudstorage.ErrScope
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	if err := s.ConfigureRegionalOfficial115("owned115", "owned-secret", folder, "https://files115.example", tr); err != nil {
		t.Fatal(err)
	}
	if w := c.call(t, "/api/auth/mode", nil); w.status != 200 {
		t.Fatal("login intent", w.status)
	}
	if w := c.call(t, "/api/login", map[string]string{"username": "fixture-owner", "password": "synthetic enrolled server fixture"}); w.status != 200 {
		t.Fatal("login", w.status)
	}
	c.refresh(t)

	connect := func(code string) string {
		t.Helper()
		var start cloudstorage.BrowserStart
		if w := c.call(t, base+"begin", struct{}{}); w.status != 200 || json.Unmarshal(w.body, &start) != nil || start.Folder != folder {
			t.Fatal("begin", w.status)
		}
		u, err := url.Parse(start.URL)
		if err != nil || u.Host != "passportapi.115.com" || u.Query().Get("state") == "" {
			t.Fatal("invalid challenge")
		}
		if w := c.call(t, base+"complete", map[string]string{"state": u.Query().Get("state"), "code": code}); w.status != 200 {
			t.Fatal("complete", w.status)
		}
		var status cloudstorage.BrowserStatus
		if w := c.call(t, base+"status", nil); w.status != 200 || json.Unmarshal(w.body, &status) != nil || !status.Connected || status.Folder != folder || len(status.Official115ReadRevision) != 64 {
			t.Fatal("connected status", w.status)
		}
		return status.Official115ReadRevision
	}
	old := connect("owned-first")
	if w := c.call(t, base+"disconnect", map[string]string{"readRevision": old}); w.status != 200 {
		t.Fatal("disconnect", w.status)
	}
	fresh := connect("owned-second")
	defer c.call(t, base+"disconnect", map[string]string{"readRevision": fresh})
	for _, body := range []map[string]string{
		{"readRevision": old}, {"handle": strings.Repeat("x", 43)}, {"readRevision": fresh, "handle": strings.Repeat("x", 43)},
	} {
		if w := c.call(t, base+"disconnect", body); w.status != 412 {
			t.Fatal("unreviewed disconnect", w.status)
		}
	}
	stale := c.call(t, base+"disconnect", struct{}{})
	var after cloudstorage.BrowserStatus
	snapshot := c.call(t, base+"status", nil)
	if snapshot.status != 200 || json.Unmarshal(snapshot.body, &after) != nil || stale.status != 412 || !after.Connected || after.Official115ReadRevision != fresh {
		t.Fatal("stale 115 disconnect", stale.status, "replacement connected", after.Connected, "original fresh revision intact", after.Official115ReadRevision == fresh)
	}
	if old == fresh || exchanges.Load() != 2 || requests.Load() != 6 {
		t.Fatal("independent approvals did not verify their own directory")
	}
	for _, tc := range []struct {
		review string
		status int
		code   string
	}{
		{"", 409, "official115_review_changed"},
		{strings.Repeat("0", 64), 409, "official115_review_changed"},
		{old, 409, "official115_review_changed"},
		{fresh, 503, "files_storage_unavailable"},
	} {
		in := map[string]any{"sourceFolder": folder, "destination": cloudBatchTarget{Parent: "root", Revision: 1, Version: 1, Generation: 1}, "confirm": true}
		if tc.status == 503 {
			in["localObservation"] = strings.Repeat("a", 64)
		}
		if tc.review != "" {
			in["readRevision"] = tc.review
		}
		var result struct {
			Code string `json:"code"`
		}
		if w := c.call(t, base+"schedule/start", in); w.status != tc.status || json.Unmarshal(w.body, &result) != nil || result.Code != tc.code {
			t.Fatalf("want %d %s, got %d %s", tc.status, tc.code, w.status, result.Code)
		}
		var job storageScheduleStatus
		if w := c.call(t, base+"schedule/status", nil); w.status != 200 || json.Unmarshal(w.body, &job) != nil || job.Active || job.State != "idle" || requests.Load() != 6 {
			t.Fatal("refused request dispatched work or contacted provider")
		}
	}
}
