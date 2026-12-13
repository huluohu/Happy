package cloudstorage

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

type alipanBeginPeer struct {
	exchanges int
	during    func()
}

func (p *alipanBeginPeer) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme+"://"+r.URL.Host != officialAlipanOrigin {
		return nil, ErrScope
	}
	var body string
	switch r.URL.Path {
	case "/oauth/access_token":
		p.exchanges++
		if p.during != nil {
			p.during()
		}
		body = `{"token_type":"Bearer","access_token":"owned-local","expires_in":600}`
	case "/oauth/users/scopes":
		body = `{"id":"account","scopes":[{"scope":"user:base"},{"scope":"file:all:read"}]}`
	case "/adrive/v1.0/user/getDriveInfo":
		body = `{"user_id":"account","default_drive_id":"drive"}`
	case "/adrive/v1.0/openFile/get":
		body = `{"drive_id":"drive","file_id":"folder","parent_file_id":"root","type":"folder"}`
	default:
		return nil, ErrScope
	}
	return &http.Response{StatusCode: 200, ContentLength: int64(len(body)), Body: io.NopCloser(strings.NewReader(body))}, nil
}

func TestOfficialAlipanBeginOnce(t *testing.T) {
	const owner = "operator"
	for _, mode := range []string{"simultaneous", "status", "pending", "exchange", "active", "active-read", "expired-pending", "expired-active", "aborted", "other-owner"} {
		t.Run(mode, func(t *testing.T) {
			peer := &alipanBeginPeer{}
			c, err := NewOfficialAlipanBrowser("app", "owned-private", "account", "drive", "folder",
				"https://happy.example/api/cloud-storage/alipan-open/oauth/callback", "https://approved.example", peer)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			c.clock = func() time.Time { return now }
			defer c.Disconnect(owner)
			defer c.Disconnect("other")
			var start BrowserStart
			if mode == "simultaneous" {
				type outcome struct {
					start BrowserStart
					err   error
				}
				gate := make(chan struct{})
				done := make(chan outcome, 8)
				for i := 0; i < cap(done); i++ {
					go func() {
						<-gate
						s, e := c.Begin(owner)
						done <- outcome{s, e}
					}()
				}
				close(gate)
				winners := 0
				for i := 0; i < cap(done); i++ {
					result := <-done
					if result.err == nil {
						start = result.start
						winners++
					} else if result.err != ErrScope || result.start != (BrowserStart{}) {
						t.Fatal("unexpected losing result")
					}
				}
				if winners != 1 {
					t.Fatalf("got %d authorization starts", winners)
				}
			} else if start, err = c.Begin(owner); err != nil {
				t.Fatal(err)
			}
			u, err := url.Parse(start.URL)
			if err != nil || start.Folder != "folder" || u.Query().Get("state") == "" {
				t.Fatal("missing challenge")
			}
			original := c.lease
			refuse := func(who string) {
				t.Helper()
				got, e := c.Begin(who)
				if e != ErrScope || got != (BrowserStart{}) || c.lease != original || original.ctx.Err() != nil {
					t.Fatal("Begin replaced or retired the previous lease")
				}
			}
			reopen := func(who string) {
				t.Helper()
				next, e := c.Begin(who)
				if e != nil || next.URL == "" || next.URL == start.URL || original.ctx.Err() == nil || !c.lease.owned(who) {
					t.Fatal("fresh explicit start refused or old challenge reused")
				}
			}
			switch mode {
			case "status":
				for _, who := range []string{owner, "other", owner} {
					want := BrowserStatus{Available: true, Folder: "folder", Awaiting: who == owner}
					if !reflect.DeepEqual(c.Status(who), want) || c.lease != original || original.ctx.Err() != nil {
						t.Fatal("unexpected pending fields, scope or mutation")
					}
				}
			case "pending":
				refuse(owner)
			case "exchange":
				// The proof has been consumed but the authorized reader is not installed yet.
				peer.during = func() { refuse(owner) }
			case "expired-pending":
				now = original.expires
				reopen(owner)
				return
			case "aborted":
				c.Disconnect(owner)
				reopen(owner)
				return
			case "other-owner":
				c.Disconnect("other")
				refuse("other")
			}
			ctx := context.Background()
			if err := c.Complete(ctx, owner, u.Query().Get("state"), "owned-code"); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "active":
				refuse(owner)
			case "active-read":
				if err := c.run(ctx, owner, func(call context.Context, reader BinaryReader) error {
					refuse(owner)
					return call.Err()
				}); err != nil {
					t.Fatal(err)
				}
			case "expired-active":
				now = original.expires
				reopen("other")
				return
			case "other-owner":
				refuse("other")
			}
			if s := c.Status(owner); !s.Connected || !s.Authorized || s.Awaiting || peer.exchanges != 1 {
				t.Fatal("the original authorization did not survive exactly once")
			}
		})
	}
}
