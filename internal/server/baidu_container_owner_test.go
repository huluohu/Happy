package server

import (
	"crypto/md5"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/cloudstorage"
)

func TestOwnedBaiduContainerOwnerHTTPS(t *testing.T) {
	s, owner, stranger := deviceHTTPSFixture(t, false)
	s.containerBaidu = new(baiduContainerOwner)
	deviceReviewPasswordLogin(t, owner, "fixture-owner")
	const base = "/api/cloud-storage/baidu/"
	post := func(c *deviceHTTPSClient, action, origin string) (int, string) {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, c.origin+base+action, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Origin", origin)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		if c.stamp != "" {
			r.Header.Set("X-Happy-Session", c.stamp)
		}
		res, err := c.client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(io.LimitReader(res.Body, 2048))
		if err != nil {
			t.Fatal(err)
		}
		return res.StatusCode, string(body)
	}
	const prepare, confirm = "setup/container/prepare", "setup/container/confirm"
	if status, _ := post(stranger, prepare, stranger.origin); status != 401 {
		t.Fatalf("untracked session opened enrollment: %d", status)
	}
	if status, _ := post(owner, prepare, "https://unrelated.invalid"); status != 403 {
		t.Fatalf("cross-origin session opened enrollment: %d", status)
	}
	if status, _ := post(owner, confirm, owner.origin); status != 412 {
		t.Fatalf("confirmation without admitted material: %d", status)
	}
	status, body := post(owner, prepare, owner.origin)
	var ready struct {
		Ticket string `json:"ticket"`
	}
	if status != 200 || json.Unmarshal([]byte(body), &ready) != nil || len(ready.Ticket) != 43 {
		t.Fatalf("missing reviewed local ticket: %d", status)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	callback := "http://" + l.Addr().String() + "/baidu/oauth"
	_ = l.Close()
	const payload = "owned fixture download bytes\n"
	var exchanges, downloads atomic.Int32
	upstream := baiduFirstUseRoundTripper(func(r *http.Request) (*http.Response, error) {
		q := r.URL.Query()
		var body string
		switch r.URL.Path {
		case "/xpan/oauth/get":
			if r.URL.Host != "pan.baidu.com" || q.Get("code") != "owned-callback" || q.Get("redirect_uri") != callback {
				return nil, cloudstorage.ErrProvider
			}
			exchanges.Add(1)
			body = `{"errno":0,"data":{"access_token":"owned-read","scope":"basic,netdisk","authorized_paths":["/owned"],"expires_in":3600}}`
		case "/rest/2.0/xpan/file":
			if r.URL.Host != "pan.baidu.com" || q.Get("dir") != "/owned" || q.Get("access_token") != "owned-read" {
				return nil, cloudstorage.ErrScope
			}
			body = fmt.Sprintf(`{"errno":0,"list":[{"fs_id":42,"path":"/owned/proof.txt","server_filename":"proof.txt","isdir":0,"size":%d}]}`, len(payload))
		case "/rest/2.0/xpan/multimedia":
			if r.URL.Host != "pan.baidu.com" || q.Get("fsids") != "[42]" || q.Get("access_token") != "owned-read" {
				return nil, cloudstorage.ErrScope
			}
			body = fmt.Sprintf(`{"errno":0,"list":[{"fs_id":42,"path":"/owned/proof.txt","filename":"proof.txt","isdir":0,"size":%d,"md5":"%x","dlink":"https://d.pcs.baidu.com/file/owned-proof"}]}`, len(payload), md5.Sum([]byte(payload)))
		case "/file/owned-proof":
			if r.URL.Host != "d.pcs.baidu.com" || q.Get("access_token") != "owned-read" {
				return nil, cloudstorage.ErrScope
			}
			downloads.Add(1)
			body = payload
		default:
			return nil, cloudstorage.ErrProvider
		}
		return &http.Response{StatusCode: 200, ContentLength: int64(len(body)), Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	// This transport is owned. It runs the real same-device callback and
	// management HTTPS, not Docker, live provider credentials or callbacks.
	c, err := cloudstorage.NewBaiduDirectoryBrowser("owned-app", "owned-test-key", callback, "/owned", upstream)
	if err != nil || !s.containerBaidu.bootstrap.stage(ready.Ticket, c, time.Now()) {
		t.Fatal("test setup missing exact private source")
	}
	if before := owner.call(t, base+"status", nil); strings.Contains(string(before.body), "/owned") {
		t.Fatal("unconfirmed staged provider is visible")
	}
	if status, _ := post(owner, confirm, owner.origin); status != 200 {
		t.Fatalf("owner could not select staged material: %d", status)
	}
	got := owner.call(t, base+"status", nil)
	if got.status != 200 || !strings.Contains(string(got.body), "/owned") ||
		!strings.Contains(string(got.body), "\"connected\":false") ||
		strings.Contains(string(got.body), "owned-test-key") || strings.Contains(string(got.body), ready.Ticket) {
		t.Fatal("status did not expose exactly one unconnected, redacted selection")
	}
	if r := owner.call(t, base+"upload-schedule/status", nil); r.status != 404 {
		t.Fatal("directory-only setup enabled a write route")
	}
	var configured struct {
		Selection string `json:"baiduInstalledSelection"`
	}
	if json.Unmarshal(got.body, &configured) != nil || len(configured.Selection) != 43 {
		t.Fatal("missing original owner selection")
	}
	if r := owner.call(t, base+"setup/container/reset", map[string]string{"selection": strings.Repeat("x", 43)}); r.status != 412 {
		t.Fatalf("stale reset could change the selected setup: %d", r.status)
	}
	reviewed := owner.call(t, base+"directory/begin-reviewed", map[string]string{
		"folder": "/owned", "callback": callback, "installedSelection": configured.Selection,
	})
	var start cloudstorage.BrowserStart
	if reviewed.status != 200 || json.Unmarshal(reviewed.body, &start) != nil || start.URL == "" {
		t.Fatalf("owner authorization was not prepared: %d", reviewed.status)
	}
	consent, err := url.Parse(start.URL)
	if err != nil || consent.Host != "pan.baidu.com" || consent.Query().Get("redirect_uri") != callback || exchanges.Load() != 0 {
		t.Fatal("unexpected consent link or early exchange")
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, callback+"?code=owned-callback&state="+url.QueryEscape(consent.Query().Get("state")), nil)
	if err != nil {
		t.Fatal(err)
	}
	out, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 2 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = out.Body.Close()
	if out.StatusCode != 200 || exchanges.Load() != 0 {
		t.Fatal("callback skipped the manual authorization step")
	}
	waiting := owner.call(t, base+"status", nil)
	var pending cloudstorage.BrowserStatus
	if waiting.status != 200 || json.Unmarshal(waiting.body, &pending) != nil || !pending.Ready ||
		pending.Connected || len(pending.BaiduReviewID) != 43 {
		t.Fatal("manual review was not available after callback")
	}
	connected := owner.call(t, base+"directory/finish", map[string]string{"review": pending.BaiduReviewID})
	var grant cloudstorage.BrowserStatus
	if connected.status != 200 || json.Unmarshal(connected.body, &grant) != nil || !grant.Connected || grant.Folder != "/owned" ||
		len(grant.BaiduGrantID) != 43 || exchanges.Load() != 1 {
		t.Fatalf("selected directory authorization failed: %d", connected.status)
	}
	headers := map[string]string{"X-Happy-Baidu-Directory-Grant": grant.BaiduGrantID}
	listed := owner.callWithHeaders(t, base+"list", nil, headers)
	var files cloudstorage.Catalog
	if listed.status != 200 || json.Unmarshal(listed.body, &files) != nil || len(files.Entries) != 1 || files.Entries[0].Name != "proof.txt" ||
		files.Coverage != cloudstorage.AuthorizedSubset {
		t.Fatalf("wrong directory result: %d", listed.status)
	}
	binary := owner.callWithHeaders(t, base+"download", map[string]any{"id": files.Entries[0].ID, "selected": files.Entries[0]}, headers)
	if binary.status != 200 || string(binary.body) != payload || downloads.Load() != 1 {
		t.Fatalf("exact owned file was not delivered: %d", binary.status)
	}
	if r := owner.call(t, base+"setup/container/reset", map[string]string{"selection": configured.Selection}); r.status != 412 {
		t.Fatalf("reset should not replace a live grant: %d", r.status)
	}
	if r := owner.call(t, base+"disconnect", map[string]string{"revision": grant.BaiduDisconnectRevision}); r.status != 200 {
		t.Fatalf("the old grant could not be disconnected: %d", r.status)
	}
	fresh := owner.call(t, base+"status", nil)
	if fresh.status != 200 || json.Unmarshal(fresh.body, &configured) != nil || len(configured.Selection) != 43 {
		t.Fatalf("no new review for the now disconnected profile: %d", fresh.status)
	}
	if r := owner.call(t, base+"setup/container/reset", map[string]string{"selection": configured.Selection}); r.status != 204 {
		t.Fatalf("the same administrator could not reselect without logout: %d", r.status)
	}
	if r := owner.call(t, base+"status", nil); strings.Contains(string(r.body), "/owned") {
		t.Fatal("canceled directory setup still shown")
	}
	status, body = post(owner, prepare, owner.origin)
	if status != 200 || json.Unmarshal([]byte(body), &ready) != nil ||
		!s.containerBaidu.bootstrap.stage(ready.Ticket, c, time.Now()) {
		t.Fatal("failed to prepare second exact profile before logout test")
	}
	if r := owner.call(t, "/api/logout", struct{}{}); r.status != 200 {
		t.Fatalf("logout failed: %d", r.status)
	}
	if status, _ := post(owner, confirm, owner.origin); status != 401 {
		t.Fatalf("logged-out owner finished a prior setup: %d", status)
	}
	deviceReviewPasswordLogin(t, owner, "fixture-owner")
	if status, _ := post(owner, confirm, owner.origin); status != 412 {
		t.Fatalf("new owner session adopted previous staged profile: %d", status)
	}
	if status, _ := post(owner, prepare, owner.origin); status != 200 {
		t.Fatalf("logout froze the new owner session: %d", status)
	}
}
