package cloudstorage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestOfficial115CallbackChecksFixedDirectory(t *testing.T) {
	const callback = "https://happy.example/api/cloud-storage/115-open/oauth/callback"
	const folder = "9007199254740993"
	const empty = `{"state":true,"code":0,"data":[],"cid":9007199254740993,"offset":0,"limit":1,"count":0,"cur":1}`
	for _, tc := range []struct {
		mode  string
		want  error
		scans int
	}{
		{"readable", nil, 2}, {"foreign", ErrIncomplete, 1}, {"refused", ErrProvider, 1}, {"unstable", ErrIncomplete, 2}, {"expired", ErrScope, 1}, {"disconnect", ErrScope, 1}, {"replaced", ErrScope, 1},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			now := time.Now()
			var c *BrowserConnection
			var reads, renewed, exchanges atomic.Int32
			blocked, release := make(chan struct{}), make(chan struct{})
			reply := func(body string) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
			}
			tr := official115TestTransport(func(r *http.Request) (*http.Response, error) {
				if r.Method == "POST" && r.URL.String() == official115CodeToToken {
					n := exchanges.Add(1)
					return reply(fmt.Sprintf(`{"state":1,"code":0,"data":{"access_token":"owned-%d","expires_in":55}}`, n))
				}
				if r.Method != "GET" || r.URL.Scheme+"://"+r.URL.Host+r.URL.Path != official115ListURL || r.URL.Query().Get("cid") != folder || r.URL.Query().Get("offset") != "0" || r.URL.Query().Get("cur") != "1" {
					t.Error("unexpected non-directory call")
					return nil, ErrScope
				}
				if _, ok := r.Context().Deadline(); !ok {
					t.Error("unbounded directory call")
				}
				if c.Status("owner").Connected || c.Status("owner").Authorized {
					t.Error("connected before stable directory")
				}
				switch r.Header.Get("Authorization") {
				case "Bearer owned-2":
					renewed.Add(1)
					return reply(empty)
				case "Bearer owned-1":
				default:
					t.Error("unexpected grant")
					return nil, ErrScope
				}
				n := reads.Add(1)
				switch tc.mode {
				case "foreign":
					return reply(strings.Replace(empty, folder, "9007199254740992", 1))
				case "refused":
					return reply(`{"state":false,"code":403}`)
				case "unstable":
					if n == 2 {
						return reply(`{"state":true,"code":0,"data":[{"fid":"31","pid":"9007199254740993","aid":"1","fc":"0","fn":"changed"}],"cid":9007199254740993,"offset":0,"limit":1,"count":1,"cur":1}`)
					}
				case "expired":
					now = now.Add(55 * time.Second)
				case "disconnect", "replaced":
					if n == 1 {
						close(blocked)
						select {
						case <-release:
						case <-time.After(3 * time.Second):
							return nil, ErrProvider
						}
					}
				}
				return reply(empty)
			})
			var err error
			c, err = NewOfficial115Browser("owned", "owned-private", folder, callback, "https://contents.example", tr)
			if err != nil {
				t.Fatal(err)
			}
			c.clock = func() time.Time { return now }
			begin := func() string {
				s, e := c.Begin("owner")
				if e != nil {
					t.Fatal(e)
				}
				u, e := url.Parse(s.URL)
				if e != nil {
					t.Fatal(e)
				}
				return u.Query().Get("state")
			}
			ctx := context.Background()
			state := begin()
			complete := func(s string) error { return c.Complete(ctx, "owner", s, "owned-code") }
			defer c.Disconnect("owner")
			if tc.mode == "replaced" || tc.mode == "disconnect" {
				done := make(chan error, 1)
				go func() { done <- complete(state) }()
				select {
				case <-blocked:
				case err := <-done:
					t.Fatalf("grant returned before directory check: %v", err)
				case <-time.After(time.Second):
					t.Fatal("directory check never started")
				}
				if tc.mode == "replaced" {
					if e := complete(begin()); e != nil || !c.Status("owner").Connected || renewed.Load() != 2 {
						close(release)
						t.Fatal("new owner grant unavailable", e)
					}
				} else {
					c.Disconnect("owner")
				}
				close(release)
				select {
				case err = <-done:
				case <-time.After(time.Second):
					t.Fatal("old response did not finish")
				}
			} else {
				err = complete(state)
			}
			connected := tc.mode == "readable" || tc.mode == "replaced"
			st := c.Status("owner")
			if !errors.Is(err, tc.want) || int(reads.Load()) != tc.scans || st.Connected != connected || st.Authorized != connected {
				t.Fatalf("err=%v scans=%d connected=%t authorized=%t", err, reads.Load(), st.Connected, st.Authorized)
			}
			if !connected {
				if _, err := c.Begin("another-owner"); err != nil {
					t.Fatal("failed attempt still holds slot", err)
				}
				c.Disconnect("another-owner")
			}
			before := exchanges.Load()
			if e := complete(state); e == nil || exchanges.Load() != before {
				t.Fatal("callback replay after preflight")
			}
		})
	}
}
