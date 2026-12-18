package server

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
)

func TestBaiduInstalledSelectionOwnsOriginalDirectoryHTTPS(t *testing.T) {
	const path = "/api/cloud-storage/baidu/"
	const app, secret, folder, code = "owned-installed-app", "owned-installed-test-secret", "/approved", "owned-one-shot-code"
	s, owner, other := deviceHTTPSFixture(t, false)
	port, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := port.Addr().String()
	port.Close()
	callback := "http://" + addr + "/registered/baidu"
	var exchanged, listed, unexpected atomic.Int32
	var state atomic.Value
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		deny := func() {
			unexpected.Add(1)
			w.WriteHeader(400)
		}
		if r.TLS == nil || r.Method != "GET" || r.Host != "pan.baidu.com" {
			deny()
			return
		}
		switch r.URL.Path {
		case "/xpan/oauth/get":
			current, _ := state.Load().(string)
			if current == "" || q.Get("state") != current || q.Get("client_id") != app || q.Get("client_secret") != secret ||
				q.Get("redirect_uri") != callback || q.Get("method") != "token" || q.Get("code") != code || exchanged.Add(1) != 1 {
				deny()
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"errno": 0, "data": map[string]any{
				"access_token": "owned-installed-token", "expires_in": 60, "scope": "basic,netdisk", "authorized_paths": []string{folder},
				"redirect_uri": callback + "?state=" + url.QueryEscape(current),
			}})
		case "/rest/2.0/xpan/file":
			if q.Get("method") != "list" || q.Get("dir") != folder || q.Get("access_token") != "owned-installed-token" ||
				exchanged.Load() != 1 || listed.Add(1) != 1 {
				deny()
				return
			}
			_, _ = io.WriteString(w, `{"errno":0,"list":[{"fs_id":73,"path":"/approved/original.txt","server_filename":"original.txt","isdir":0,"size":4}]}`)
		default:
			deny()
		}
	}))
	defer provider.Close()
	local, e := url.Parse(provider.URL)
	if e != nil {
		t.Fatal(e)
	}
	tr := baiduFirstUseRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.URL.Scheme != "https" || r.URL.Host != "pan.baidu.com" || r.URL.User != nil || r.URL.Opaque != "" ||
			r.URL.RawPath != "" || (r.URL.Path != "/xpan/oauth/get" && r.URL.Path != "/rest/2.0/xpan/file") {
			unexpected.Add(1)
			return nil, cloudstorage.ErrInvalid
		}
		request := r.Clone(r.Context())
		request.URL.Scheme, request.URL.Host, request.Host = "https", local.Host, "pan.baidu.com"
		return provider.Client().Transport.RoundTrip(request)
	})
	profile := core.BaiduNativeProfile{ClientID: app, Secret: secret, Folder: folder, Callback: callback}
	if e := s.ConfigureRegionalManagedBaiduReadonly(profile, tr); e != nil {
		t.Fatal(e)
	}
	deviceReviewPasswordLogin(t, owner, "fixture-owner")
	read := func(c *deviceHTTPSClient) (cloudstorage.BrowserStatus, string) {
		t.Helper()
		r := c.call(t, path+"status", nil)
		var report struct {
			cloudstorage.BrowserStatus
			Managed   bool   `json:"baiduManagedReadonly"`
			Selection string `json:"baiduInstalledSelection"`
		}
		if r.status != 200 || json.Unmarshal(r.body, &report) != nil || !report.Managed || report.Folder != folder ||
			report.BaiduDirectoryCallback != callback || report.BaiduUpload || report.BaiduScheduleUpload || strings.Contains(string(r.body), secret) {
			t.Fatalf("expected owner-visible installed read-only binding; status %d, managed %t", r.status, report.Managed)
		}
		return report.BrowserStatus, report.Selection
	}
	initial, selection := read(owner)
	if initial.Awaiting || initial.Connected || !regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`).MatchString(selection) {
		t.Fatal("unclaimed capability is not a pending consent")
	}
	if r := owner.call(t, path+"list", nil); r.status == 200 {
		t.Fatal("directory readable without selection and grant")
	}
	request := func(id, appID, cb, dir string) map[string]string {
		return map[string]string{"installedSelection": id, "appId": appID, "callback": cb, "folder": dir}
	}
	for _, tc := range []struct {
		route string
		data  any
		want  int
	}{
		{"directory/begin-reviewed", map[string]string{"callback": callback, "folder": folder}, 412},
		{"directory/begin-reviewed", request(selection, app+"-wrong", callback, folder), 412},
		{"directory/begin-reviewed", request(selection, app, callback+"-different", folder), 412},
		{"directory/begin-reviewed", request(selection, app, callback, folder+"-different"), 412},
		{"begin", map[string]string{}, 404},
		{"complete", map[string]string{"state": "old", "code": "old"}, 404},
		{"directory/finish", map[string]string{"review": selection}, 409},
		{"upload/preview", map[string]string{}, 404},
		{"schedule/status", nil, 404},
	} {
		r := owner.call(t, path+tc.route, tc.data)
		if r.status != tc.want {
			t.Fatalf("pre-claim %s status %d, want %d", tc.route, r.status, tc.want)
		}
	}
	deviceReviewPasswordLogin(t, other, "fixture-owner")
	if r := other.call(t, path+"directory/begin-reviewed", request(selection, app, callback, folder)); r.status != 412 {
		t.Fatalf("another tracked owner session reused the original selection: %d", r.status)
	}
	if conn, e := net.DialTimeout("tcp4", addr, time.Second); e == nil {
		conn.Close()
		t.Fatal("rejected selection opened callback")
	}
	if exchanged.Load()+listed.Load()+unexpected.Load() != 0 {
		t.Fatal("non-authorized provider I/O")
	}

	r := owner.call(t, path+"directory/begin-reviewed", request(selection, app, callback, folder))
	var begin cloudstorage.BrowserStart
	if r.status != 200 || json.Unmarshal(r.body, &begin) != nil || begin.Folder != folder {
		t.Fatalf("owner could not select installed app: %d", r.status)
	}
	link, e := url.Parse(begin.URL)
	if e != nil || link.Scheme != "https" || link.Host != "pan.baidu.com" || link.Query().Get("client_id") != app ||
		link.Query().Get("redirect_uri") != callback || link.Query().Get("scope") != "basic,netdisk" {
		t.Fatal("selected app/callback differs from the approved installation")
	}
	original := link.Query().Get("state")
	state.Store(original)
	if r := owner.call(t, path+"directory/begin-reviewed", request(selection, app, callback, folder)); r.status != 412 {
		t.Fatalf("old selection reused while callback pending: %d", r.status)
	}
	localClient := &http.Client{Timeout: 3 * time.Second}
	response, e := localClient.Get(callback + "?code=" + url.QueryEscape(code) + "&state=" + url.QueryEscape(original))
	if e != nil {
		t.Fatal(e)
	}
	response.Body.Close()
	if response.StatusCode != 200 || exchanged.Load() != 0 {
		t.Fatal("original callback should only queue the local review")
	}
	var pending cloudstorage.BrowserStatus
	for deadline := time.Now().Add(2 * time.Second); !pending.Ready && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		pending, _ = read(owner)
	}
	if !pending.Ready || pending.Connected || pending.BaiduReviewID == "" {
		t.Fatal("no original ready review")
	}
	r = owner.call(t, path+"directory/finish", map[string]string{"review": pending.BaiduReviewID})
	var connected cloudstorage.BrowserStatus
	if r.status != 200 || json.Unmarshal(r.body, &connected) != nil || !connected.Connected ||
		connected.BaiduGrantID != pending.BaiduReviewID || connected.BaiduUpload || strings.Contains(string(r.body), "owned-installed-token") {
		t.Fatalf("original exact Finish did not connect read-only: %d", r.status)
	}
	if r := other.call(t, path+"list", nil); r.status == 200 {
		t.Fatal("managed provider directory was given to another session")
	}
	r = owner.call(t, path+"list", nil)
	var listing cloudstorage.Catalog
	if r.status != 200 || json.Unmarshal(r.body, &listing) != nil || len(listing.Entries) != 1 ||
		listing.Entries[0].ID != "73" || listing.Entries[0].Name != "original.txt" || listing.Entries[0].Bytes != 4 {
		t.Fatalf("owner did not read original directory: %d", r.status)
	}
	if r := owner.call(t, path+"disconnect", map[string]string{"revision": connected.BaiduDisconnectRevision}); r.status != 200 {
		t.Fatalf("disconnect exact installed grant: %d", r.status)
	}
	_, next := read(owner)
	if next == "" || next == selection {
		t.Fatal("new review did not rotate after previous grant finished")
	}
	if r := owner.call(t, path+"directory/begin-reviewed", request(selection, app, callback, folder)); r.status != 412 {
		t.Fatalf("stale revision re-opened a callback after disconnect: %d", r.status)
	}
	if exchanged.Load() != 1 || listed.Load() != 1 || unexpected.Load() != 0 {
		t.Fatal("wrong provider calls")
	}
}
