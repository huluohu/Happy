package server

import (
	"context"
	"encoding/json"
	"errors"
	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/identity"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type rejectBaiduSetupHTTP struct{ calls int }

func (f *rejectBaiduSetupHTTP) RoundTrip(*http.Request) (*http.Response, error) {
	f.calls++
	return nil, errors.New("unexpected provider I/O")
}

type regionalRouteFixture struct {
	downloads, disconnects int
	listError              error
}

func (*regionalRouteFixture) Status(string) cloudstorage.BrowserStatus {
	return cloudstorage.BrowserStatus{Available: true, Connected: true, Folder: "/approved"}
}
func (*regionalRouteFixture) Begin(string) (cloudstorage.BrowserStart, error) {
	return cloudstorage.BrowserStart{URL: "https://provider.invalid", Folder: "/approved"}, nil
}
func (*regionalRouteFixture) Complete(context.Context, string, string, string) error { return nil }
func (f *regionalRouteFixture) List(context.Context, string) (cloudstorage.Catalog, error) {
	if f.listError != nil {
		return cloudstorage.Catalog{}, f.listError
	}
	return cloudstorage.Catalog{Coverage: cloudstorage.AuthorizedSubset, Entries: []cloudstorage.Entry{{ID: "42", Kind: cloudstorage.KindBinary, Name: "报告.txt"}}}, nil
}
func (f *regionalRouteFixture) Download(_ context.Context, _, id string) (cloudstorage.Download, error) {
	f.downloads++
	if id != "42" {
		return cloudstorage.Download{}, cloudstorage.ErrScope
	}
	return cloudstorage.Download{Entry: cloudstorage.Entry{Name: "报告.txt"}, Data: []byte("payload"), SHA256: "239f59ed55e737c77147cf55ad0c1b030b6d7ee748a7426952f9b852d5a935e5"}, nil
}
func (f *regionalRouteFixture) Disconnect(string) { f.disconnects++ }

func TestRegionalStorageHTTPRequiresHTTPSOwnerAndExactSession(t *testing.T) {
	s := enrolledFixture(t, identity.Account{Username: "fixture-viewer", DisplayName: "Viewer", Role: "viewer"})
	logged := func(name string) (*http.Cookie, string) {
		intent := request(s, "GET", "/api/auth/mode", "", nil).Result().Cookies()[0]
		q := request(s, "POST", "/api/login", `{"username":"`+name+`","password":"synthetic enrolled server fixture"}`, intent)
		if q.Code != 200 {
			t.Fatal(q.Code)
		}
		c := q.Result().Cookies()[0]
		return c, s.sessionStamp(s.sessions[c.Value].principal)
	}
	owner, stamp := logged("fixture-owner")
	viewer, viewerStamp := logged("fixture-viewer")
	s.requireTLS = true
	s.origin = "https://127.0.0.1:16666"
	f := &regionalRouteFixture{}
	s.regionalStorage = map[string]regionalStorageProvider{"baidu": f}
	call := func(method, path, body string, c *http.Cookie, marker string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, s.origin+path, strings.NewReader(body))
		if c != nil {
			r.AddCookie(c)
		}
		if marker != "" {
			r.Header.Set("X-Happy-Session", marker)
		}
		if method == "POST" {
			r.Header.Set("Origin", s.origin)
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	const reference = "/api/cloud-storage/alipan-reference/"
	if e := s.ConfigureRegionalStorage("alipan-reference", "fixture", "test", "folder"); e == nil {
		t.Fatal("reference unexpectedly exposed as a runtime connector")
	}
	disabled := call("GET", reference+"status", "", owner, stamp)
	var disabledStatus cloudstorage.BrowserStatus
	if disabled.Code != 200 || json.Unmarshal(disabled.Body.Bytes(), &disabledStatus) != nil || disabledStatus.Available || disabledStatus.ReferenceOrigin != "" {
		t.Fatal("reference appears active in the normal runtime")
	}
	if denied := call("POST", reference+"begin", "{}", owner, stamp); denied.Code != 404 {
		t.Fatal("reference activation was exposed", denied.Code)
	}
	for _, action := range []string{"write/preview", "write/commit", "write/check", "pair/preview", "pair/commit", "pair-schedule/start", "upload-schedule/start"} {
		if denied := call("POST", reference+action, "{}", owner, stamp); denied.Code != 404 {
			t.Fatal("reference write unexpectedly exposed", action, denied.Code)
		}
	}
	const endpoint = "/api/cloud-storage/baidu/"
	// A read-only Baidu profile must not reach either direct batch operation.
	for _, action := range []string{"device-batch/preview", "device-batch/commit"} {
		response := call("POST", endpoint+action, "{}", owner, stamp)
		if response.Code != 404 || !strings.Contains(response.Body.String(), "cloud_storage_unavailable") {
			t.Fatalf("batch route did not safely report the unavailable writer: %s %d %s", action, response.Code, response.Body.String())
		}
	}
	page := call("GET", endpoint+"oauth/callback?code=secret&state=secret", "", nil, "")
	if page.Code != 200 || strings.Contains(page.Body.String(), "secret") {
		t.Fatal("callback did not stay inert")
	}
	for _, v := range []struct {
		c     *http.Cookie
		stamp string
		want  int
	}{{nil, "", 401}, {owner, "", 401}, {viewer, viewerStamp, 403}, {owner, "bad", 401}} {
		if got := call("POST", endpoint+"download", `{"id":"42"}`, v.c, v.stamp); got.Code != v.want {
			t.Fatal("unexpected authorization result", got.Code, v.want)
		}
	}
	if f.downloads != 0 {
		t.Fatal("unapproved provider call")
	}
	w := call("GET", endpoint+"status", "", owner, stamp)
	var status cloudstorage.BrowserStatus
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &status) != nil || !status.Connected {
		t.Fatal(w.Code, w.Body.String())
	}
	w = call("POST", endpoint+"download", `{"id":"42"}`, owner, stamp)
	if w.Code != 200 || w.Body.String() != "payload" || !strings.HasPrefix(w.Header().Get("Content-Disposition"), "attachment;") || w.Header().Get("X-Happy-SHA256") == "" {
		t.Fatal(w.Code, w.Header())
	}
	for _, tc := range []struct {
		providerError error
		code          int
		problem       string
	}{
		{cloudstorage.ErrBaiduGrant, http.StatusGone, "cloud_storage_grant_expired"},
		{cloudstorage.ErrProvider, http.StatusConflict, "cloud_storage_operation_refused"},
	} {
		f.listError = tc.providerError
		w = call("GET", endpoint+"list", "", owner, stamp)
		if w.Code != tc.code || !strings.Contains(w.Body.String(), tc.problem) ||
			strings.Contains(w.Body.String(), tc.providerError.Error()) {
			t.Fatalf("list returned wrong bounded error: %d %s", w.Code, w.Body.String())
		}
	}
	// This fixture implements only session cleanup, never a reviewed disconnect.
	// Neither an old client nor a profile lacking revision support may fall back.
	for _, body := range []string{"{}", `{"revision":""}`, `{"revision":"` + strings.Repeat("a", 64) + `"}`} {
		if w = call("POST", endpoint+"disconnect", body, owner, stamp); w.Code != 409 || !strings.Contains(w.Body.String(), "baidu_disconnect_review_required") || f.disconnects != 0 {
			t.Fatal("legacy disconnect reached session cleanup", w.Code)
		}
	}
	delete(s.regionalStorage, "baidu")
	const setup = endpoint + "setup/status"
	for _, v := range []struct {
		c     *http.Cookie
		stamp string
		want  int
	}{{nil, "", 401}, {owner, "", 401}, {viewer, viewerStamp, 403}, {owner, "bad", 401}} {
		if got := call("GET", setup, "", v.c, v.stamp); got.Code != v.want {
			t.Fatalf("setup disclosed management status to another audience: got %d want %d", got.Code, v.want)
		}
	}
	if got := call("POST", setup, `{"clientSecret":"not-authorized"}`, owner, stamp); got.Code != 405 {
		t.Fatalf("setup admitted a mutation: %d", got.Code)
	}
	if got := call("GET", setup+"?clientSecret=no", "", owner, stamp); got.Code != 400 {
		t.Fatalf("setup accepted configuration in a query: %d", got.Code)
	}
	inspect := func(want cloudstorage.BaiduSetup) {
		t.Helper()
		resp := call("GET", setup, "", owner, stamp)
		var got cloudstorage.BaiduSetup
		var wire map[string]any
		if resp.Code != 200 || resp.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(resp.Body.Bytes(), &got) != nil || got != want ||
			json.Unmarshal(resp.Body.Bytes(), &wire) != nil || len(wire) != 5 || wire["settingsEditable"] != false {
			t.Fatalf("unexpected bounded setup response: %d %s", resp.Code, resp.Body.String())
		}
	}
	inspect(cloudstorage.BaiduSetup{Mode: "not-configured", WriteCustody: "not-applicable", Consent: "not-applicable"})
	if got := call("POST", endpoint+"begin", "{}", owner, stamp); got.Code != 404 {
		t.Fatalf("inspection enabled a default provider: %d", got.Code)
	}
	const callback = "http://127.0.0.1:17917/baidu/oauth"
	transport := &rejectBaiduSetupHTTP{}
	if e := s.ConfigureRegionalBaiduDirectory("setupFixture", "owned-synthetic-app-secret", "/private-fixture-directory", callback, transport); e != nil {
		t.Fatal(e)
	}
	inspect(cloudstorage.BaiduSetup{Mode: "managed-read-only", WriteCustody: "not-applicable", Consent: "required", Directory: true})
	if transport.calls != 0 {
		t.Fatal("setup read contacted a provider")
	}
}
