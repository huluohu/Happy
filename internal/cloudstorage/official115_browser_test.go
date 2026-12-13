package cloudstorage

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

func TestOfficial115PrivateOneTimeConsentAndExpiry(t *testing.T) {
	const callback = "https://happy.example/api/cloud-storage/115-open/oauth/callback"
	calls, scans := 0, 0
	tr := official115TestTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method == "GET" && r.URL.Scheme+"://"+r.URL.Host+r.URL.Path == official115ListURL && r.URL.Query().Get("cid") == "21" && r.Header.Get("Authorization") == "Bearer owned-token" {
			scans++
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"state":true,"code":0,"data":[],"cid":21,"offset":0,"limit":1,"count":0,"cur":1}`))}, nil
		}
		calls++
		if r.Method != http.MethodPost || r.URL.String() != official115CodeToToken || r.Header.Get("Authorization") != "" {
			t.Fatal("unsafe OAuth request")
		}
		if r.ParseForm() != nil || r.Form.Get("redirect_uri") != callback || r.Form.Get("client_id") != "original" ||
			r.Form.Get("client_secret") != "owned-private" || r.Form.Get("code") != "owned-code" || r.Form.Get("grant_type") != "authorization_code" {
			t.Fatal("wrong OAuth flow", r.Method, r.URL)
		}
		b, _ := json.Marshal(map[string]any{"state": 1, "code": 0, "data": map[string]any{"access_token": "owned-token", "refresh_token": "discarded", "expires_in": 55}})
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(b)))}, nil
	})
	c, e := NewOfficial115Browser("original", "owned-private", "21", callback, "https://contents.example", tr)
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	start, e := c.Begin("owner")
	if e != nil {
		t.Fatal(e)
	}
	u, e := url.Parse(start.URL)
	if e != nil || u.Scheme+"://"+u.Host+u.Path != official115Authorize || u.Query().Has("client_secret") || u.Query().Has("scope") {
		t.Fatal("unsupported authorization disclosure")
	}
	state := u.Query().Get("state")
	if e := c.Complete(ctx, "other", state, "owned-code"); e == nil || calls != 0 {
		t.Fatal("mismatched owner exchanged a code")
	}
	if e := c.Complete(ctx, "owner", strings.Repeat("x", 43), "owned-code"); !errors.Is(e, ErrScope) || calls != 0 {
		t.Fatal("wrong state was exchanged")
	}
	if e := c.Complete(ctx, "owner", state, "owned-code"); e != nil || calls != 1 || scans != 2 || !c.Status("owner").Connected {
		t.Fatal("one valid grant not established", e, calls)
	}
	if e := c.Complete(ctx, "owner", state, "owned-code"); e == nil || calls != 1 {
		t.Fatal("authorization code replay")
	}
	c.Disconnect("owner")
	if _, e := c.Download(ctx, "owner", "51"); !errors.Is(e, ErrScope) || calls != 1 {
		t.Fatal("disconnected reader still ran")
	}
}

func TestOfficial115PinnedBytesOrigin(t *testing.T) {
	for _, u := range []string{"http://contents.example", "https://contents.example/signed", "https://foo@contents.example", "https://contents.example:443",
		"https://contents.example?x=1", "https://192.168.3.10", "https://PROAPI.115.COM", "https://proapi.115.com", "https://passportapi.115.com"} {
		if _, e := validOfficial115DownloadOrigin(u); e == nil {
			t.Fatal("accepted ambiguous or metadata origin", u)
		}
	}
	if _, e := validOfficial115DownloadOrigin("https://contents.example"); e != nil {
		t.Fatal(e)
	}
	for _, ip := range []string{"127.0.0.1", "10.0.0.1", "100.64.0.1", "169.254.169.254", "192.0.2.1", "203.0.113.1", "224.0.0.1", "240.0.0.1", "::1", "::ffff:127.0.0.1"} {
		if isPinnedPublicIPv4(netip.MustParseAddr(ip)) {
			t.Fatal("accepted private or dedicated address", ip)
		}
	}
}
