package server

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/cloudstorage"
)

type baiduFirstUseRoundTripper func(*http.Request) (*http.Response, error)

func (f baiduFirstUseRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestBaiduFirstUseRequiresExactReviewedProfileHTTPS(t *testing.T) {
	s, owner, anon := deviceHTTPSFixture(t, false)
	deviceReviewPasswordLogin(t, owner, "fixture-owner")
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	callback := "http://" + addr + "/registered/baidu"
	folder := "/approved"
	const prefix = "/api/cloud-storage/baidu/"
	const route = prefix + "directory/begin-reviewed"
	req := map[string]string{"folder": folder, "callback": callback}
	if r := owner.call(t, prefix+"status", nil); r.status != 200 || string(r.body) != "{\"available\":false,\"connected\":false}\n" {
		t.Fatalf("absent host profile exposed a directory setup: %d %s", r.status, r.body)
	}
	if r := owner.call(t, route, req); r.status != 404 {
		t.Fatalf("absent provider: %d", r.status)
	}
	var outbound atomic.Int32
	tr := baiduFirstUseRoundTripper(func(*http.Request) (*http.Response, error) {
		outbound.Add(1)
		return nil, errors.New("fixture forbids provider traffic")
	})
	if err := s.ConfigureRegionalBaiduDirectory("owned-app", "hidden-secret", folder, callback, tr); err != nil {
		t.Fatal(err)
	}
	if r := anon.call(t, route, req); r.status != 401 {
		t.Fatalf("anonymous reviewed start: %d", r.status)
	}
	r := owner.call(t, prefix+"status", nil)
	var view struct {
		Folder   string
		Callback string `json:"baiduDirectoryCallback"`
		Awaiting bool
	}
	if r.status != 200 || json.Unmarshal(r.body, &view) != nil || view.Callback != callback || view.Folder != folder || view.Awaiting ||
		strings.Contains(string(r.body), "hidden-secret") || strings.Contains(string(r.body), "owned-app") {
		t.Fatalf("first-use review: %d %s", r.status, r.body)
	}
	for _, wrong := range []map[string]string{
		{"folder": folder, "callback": callback + "-other"}, {"folder": "/other", "callback": callback},
		{"folder": folder, "callback": callback, "secret": "wrong"},
	} {
		r := owner.call(t, route, wrong)
		if r.status != 400 && r.status != 412 {
			t.Fatalf("changed profile: %d %s", r.status, r.body)
		}
	}
	for _, trial := range []struct {
		app  any
		want int
	}{{"wrong-owned-app", 412}, {"", 412}, {nil, 400}, {7, 400}} {
		r = owner.call(t, route, map[string]any{"folder": folder, "callback": callback, "appId": trial.app})
		if r.status != trial.want || strings.Contains(string(r.body), "wrong-owned-app") {
			t.Fatalf("mismatched or malformed App ID returned %d, want %d", r.status, trial.want)
		}
	}
	r = owner.call(t, prefix+"status", nil)
	if json.Unmarshal(r.body, &view) != nil || view.Awaiting || outbound.Load() != 0 {
		t.Fatal("wrong review opened callback or called provider")
	}
	if conn, err := net.DialTimeout("tcp4", addr, time.Second); err == nil {
		conn.Close()
		t.Fatal("App ID mismatch opened the callback listener")
	}
	r = owner.call(t, route, map[string]string{"folder": folder, "callback": callback, "appId": "owned-app"})
	var start cloudstorage.BrowserStart
	if r.status != 200 || json.Unmarshal(r.body, &start) != nil {
		t.Fatalf("reviewed begin: %d %s", r.status, r.body)
	}
	u, e := url.Parse(start.URL)
	if e != nil || u.Host != "pan.baidu.com" || u.Query().Get("redirect_uri") != callback ||
		u.Query().Get("authorization_type") != "directory" || u.Query().Get("client_id") != "owned-app" ||
		start.Folder != folder || outbound.Load() != 0 {
		t.Fatal("review entry changed the registered callback or caused provider traffic")
	}
	if r := owner.call(t, route, req); r.status == 200 {
		t.Fatal("review replaced a current grant")
	}
	client := &http.Client{Timeout: 2 * time.Second}
	returned, err := client.Get(callback + "?code=owned-fixture-code&state=" + url.QueryEscape(u.Query().Get("state")))
	if err != nil {
		t.Fatal(err)
	}
	returned.Body.Close()
	if returned.StatusCode != http.StatusOK {
		t.Fatalf("owned registered callback: %d", returned.StatusCode)
	}
	r = owner.call(t, prefix+"status", nil)
	var pending cloudstorage.BrowserStatus
	if json.Unmarshal(r.body, &pending) != nil || !pending.Ready || pending.Connected || pending.BaiduReviewID == "" || outbound.Load() != 0 {
		t.Fatal("callback must wait for explicit owner completion")
	}
	for _, body := range []map[string]string{{}, {"review": ""}, {"review": strings.Repeat("x", 43)}} {
		response := owner.call(t, prefix+"directory/finish", body)
		if response.status != http.StatusConflict || outbound.Load() != 0 {
			t.Fatalf("unbound confirmation reached Baidu: status=%d exchanges=%d", response.status, outbound.Load())
		}
		r = owner.call(t, prefix+"status", nil)
		var stillPending cloudstorage.BrowserStatus
		if r.status != http.StatusOK || json.Unmarshal(r.body, &stillPending) != nil || stillPending.BaiduReviewID != pending.BaiduReviewID || !stillPending.Ready || stillPending.Connected {
			t.Fatalf("unbound confirmation consumed the current approval: %d %s", r.status, r.body)
		}
	}
	if r = owner.call(t, prefix+"directory/cancel", map[string]string{"review": pending.BaiduReviewID}); r.status != 200 || outbound.Load() != 0 {
		t.Fatalf("cancel original review: %d %s", r.status, r.body)
	}
}
