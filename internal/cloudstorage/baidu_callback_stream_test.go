package cloudstorage

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestBaiduCallbackStreamOwnedReview(t *testing.T) {
	const owner = "owned-fixture"
	const callback = "http://127.0.0.1:8902/baidu/oauth"
	target, _, err := fixedBaiduLoopback(callback)
	if err != nil {
		t.Fatal(err)
	}
	state, _, consent, err := newRegionalConsent("baidu", owner, time.Now(), false)
	if err != nil {
		t.Fatal(err)
	}
	var exchanges atomic.Int32
	peer := baiduDirectoryFixtureTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "pan.baidu.com" || r.URL.Path != "/xpan/oauth/get" ||
			r.URL.Query().Get("redirect_uri") != callback || r.URL.Query().Get("code") != "owned-code" {
			t.Fatal("unexpected provider operation")
		}
		exchanges.Add(1)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(
			`{"errno":0,"data":{"access_token":"owned-token","scope":"basic,netdisk","authorized_paths":["/owned"],"expires_in":240}}`))}, nil
	})
	session := newBaiduDirectoryState(t.Context(), baiduDirectoryConfig{
		clientID: "owned-fixture", secret: "owned-key", callback: callback, folder: "/owned",
	}, state, consent, peer)
	session.server = &http.Server{}
	defer session.close()
	handler := session.callbackHandler(owner, target, func(*http.Request) bool { return true }, func() {}, true)
	roundTrip := baiduDirectoryFixtureTransport(func(r *http.Request) (*http.Response, error) {
		for _, name := range []string{"Authorization", "Cookie", "Referer", "Accept-Language"} {
			if r.Header.Get(name) != "" {
				t.Fatalf("unexpected transport header %q", name)
			}
		}
		input := httptest.NewRequest(r.Method, r.URL.RequestURI(), nil)
		input.Host = r.URL.Host
		output := httptest.NewRecorder()
		handler.ServeHTTP(output, input)
		return output.Result(), nil
	})
	query := func(s string) string {
		return url.Values{"state": {s}, "code": {"owned-code"}}.Encode()
	}
	assert := func(raw string, want baiduCallbackOutcome) {
		t.Helper()
		got := baiduCallbackStreamResult(t.Context(), callback, strings.NewReader(raw), roundTrip)
		if got != want {
			t.Errorf("status %d, want %d", got, want)
		}
	}
	assert("", baiduCallbackInvalid)
	assert(query(state)+"#invalid", baiduCallbackInvalid)
	assert(query(state)+"\r\ninvalid", baiduCallbackInvalid)
	assert(strings.Repeat("x", 12001), baiduCallbackInvalid)
	assert(query("wrong-state"), baiduCallbackInvalid)
	assert(query(state), baiduCallbackReceived)
	assert(query(state), baiduCallbackInvalid)
	if exchanges.Load() != 0 {
		t.Fatal("callback submitted a provider exchange without owner approval")
	}
	grant, err := session.wait()
	if err != nil || grant.token != "owned-token" || exchanges.Load() != 1 {
		t.Fatal("confirmed owner review did not make one directory exchange")
	}
}
