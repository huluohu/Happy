package cloudstorage

import (
	"context"
	"crypto/sha1"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A controlled clock advances within one accepted request, before the real
// retirement timer has run. The transport forwards only to the owned TLS peer.
func TestOfficialAlipanLeaseFencesContinuation(t *testing.T) {
	for _, mode := range []string{"normal-list", "list-at-expiry", "download-at-expiry", "import-at-expiry", "replacement", "network-timeout", "caller-cancel"} {
		t.Run(mode, func(t *testing.T) {
			bodyExpiry := mode == "download-at-expiry" || mode == "import-at-expiry"
			const owner, data = "operator", "synthetic Alipan bytes"
			const scopes = "/oauth/users/scopes"
			const detail = "/adrive/v1.0/openFile/get"
			const signed = "/adrive/v1.0/openFile/getDownloadUrl"
			start := time.Now().UTC()
			var clock atomic.Pointer[time.Time]
			clock.Store(&start)
			var exchanges, links, linkedDetails, byteRequests, afterBoundary, oldRequests atomic.Int32
			var armed, boundary atomic.Bool
			file := map[string]any{"drive_id": "drive", "parent_file_id": "folder", "file_id": "sample", "name": "sample.txt", "size": len(data), "type": "file",
				"updated_at": "2026-12-06T00:00:00Z", "content_hash": fmt.Sprintf("%x", sha1.Sum([]byte(data)))}
			p := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				auth := req.Header.Get("Authorization")
				if auth == "Bearer owned-token-1" {
					oldRequests.Add(1)
					if boundary.Load() {
						afterBoundary.Add(1)
					}
				}
				switch req.URL.Path {
				case "/oauth/access_token":
					_ = json.NewEncoder(w).Encode(map[string]any{"token_type": "Bearer", "access_token": fmt.Sprintf("owned-token-%d", exchanges.Add(1)), "expires_in": 600})
				case scopes:
					if auth != "Bearer owned-token-1" && auth != "Bearer owned-token-2" {
						t.Error("unexpected credential")
					}
					_, _ = io.WriteString(w, `{"id":"account","scopes":[{"scope":"user:base"},{"scope":"file:all:read"}]}`)
				case "/adrive/v1.0/user/getDriveInfo":
					_, _ = io.WriteString(w, `{"user_id":"account","default_drive_id":"drive"}`)
				case detail:
					var in map[string]string
					if json.NewDecoder(req.Body).Decode(&in) != nil {
						t.Error("invalid metadata")
						w.WriteHeader(400)
						return
					}
					if in["file_id"] == "folder" {
						_, _ = io.WriteString(w, `{"drive_id":"drive","file_id":"folder","parent_file_id":"root","type":"folder"}`)
					} else {
						_ = json.NewEncoder(w).Encode(file)
					}
				case "/adrive/v1.0/openFile/list":
					_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{file}})
				case signed:
					links.Add(1)
					_ = json.NewEncoder(w).Encode(map[string]string{"url": "https://download.example/owned?sig=reference", "method": "GET", "expiration": time.Now().Add(2 * time.Minute).UTC().Format(time.RFC3339Nano)})
				case "/owned":
					byteRequests.Add(1)
					if boundary.Load() {
						afterBoundary.Add(1)
					}
					if auth != "" {
						t.Error("OAuth credential on the independent body origin")
					}
					_, _ = io.WriteString(w, data)
				default:
					t.Error("unexpected synthetic path", req.URL.Path)
					w.WriteHeader(400)
				}
			}))
			defer p.Close()
			host := strings.TrimPrefix(p.URL, "https://")
			var connect func() string
			var expiry time.Time
			call, cancel := context.WithCancel(t.Context())
			defer cancel()
			tr := alipanReviewedTransport(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "openapi.alipan.com" && req.URL.Host != "download.example" {
					t.Fatal("unknown origin", req.URL.Host)
				}
				local := req.Clone(req.Context())
				local.URL.Host = host
				res, err := p.Client().Transport.RoundTrip(local)
				switch {
				case bodyExpiry && req.URL.Path == detail && links.Load() == 1 && linkedDetails.Add(1) == 2 && armed.Swap(false):
					boundary.Store(true)
					clock.Store(&expiry)
				case !bodyExpiry && req.URL.Path == scopes && armed.Swap(false):
					switch mode {
					case "list-at-expiry":
						boundary.Store(true)
						clock.Store(&expiry)
					case "replacement":
						boundary.Store(true)
						reapprovedAt := start.Add(time.Minute)
						clock.Store(&reapprovedAt)
						connect()
						// The old reply now arrives after its own deadline,
						// but the same owner's replacement remains live.
						clock.Store(&expiry)
					case "caller-cancel":
						boundary.Store(true)
						cancel()
					case "network-timeout":
						boundary.Store(true)
						if res != nil {
							res.Body.Close()
						}
						return nil, context.DeadlineExceeded
					}
				}
				return res, err
			})
			conn, err := NewOfficialAlipanBrowser("app", "local-secret", "account", "drive", "folder",
				"https://happy.example/api/cloud-storage/alipan-open/oauth/callback", "https://download.example", tr)
			if err != nil {
				t.Fatal(err)
			}
			conn.clock = func() time.Time { return *clock.Load() }
			connect = func() string {
				conn.Disconnect(owner)
				grant, e := conn.Begin(owner)
				if e != nil {
					t.Fatal(e)
				}
				u, e := url.Parse(grant.URL)
				if e != nil {
					t.Fatal(e)
				}
				if e = conn.Complete(t.Context(), owner, u.Query().Get("state"), "owned-code"); e != nil {
					t.Fatal(e)
				}
				return conn.Status(owner).OfficialAlipanReadRevision
			}
			revision := connect()
			defer conn.Disconnect(owner)
			expiry = conn.lease.expires
			armed.Store(true)
			if bodyExpiry {
				cat, e := conn.List(t.Context(), owner)
				if e != nil || len(cat.Entries) != 1 {
					t.Fatal("fixture listing", e)
				}
				pin, e := conn.BindAlipanImport(owner, AlipanImportReview{"folder", revision})
				if e != nil {
					t.Fatal(e)
				}
				var d Download
				if mode == "import-at-expiry" {
					e = pin.Read(call, cat.Entries[0], func(context.Context, Download, BaiduImportPublish) error {
						t.Fatal("expired authority entered the local import callback")
						return ErrScope
					})
				} else {
					d, e = pin.Download(call, cat.Entries[0])
				}
				if e == nil || len(d.Data) != 0 || byteRequests.Load() != 0 || links.Load() != 1 || linkedDetails.Load() != 2 {
					t.Fatalf("wrong signed-body boundary: checked=%d reads=%d e=%v", linkedDetails.Load(), byteRequests.Load(), e)
				}
			} else {
				before := oldRequests.Load()
				cat, e := conn.List(call, owner)
				if mode == "normal-list" {
					if e != nil || len(cat.Entries) != 1 || oldRequests.Load()-before < 8 {
						t.Fatal("stable multiple-step listing did not complete", e)
					}
				} else if e == nil || len(cat.Entries) != 0 || (mode == "caller-cancel" && !errors.Is(e, context.Canceled)) {
					t.Fatalf("interrupted listing escaped or lost caller cancellation: %v", e)
				}
			}
			if afterBoundary.Load() != 0 {
				t.Fatalf("old operation made %d requests after its boundary", afterBoundary.Load())
			}
			conn.mu.Lock()
			live := conn.lease
			conn.mu.Unlock()
			state := conn.Status(owner)
			switch mode {
			case "list-at-expiry", "download-at-expiry", "import-at-expiry":
				if live != nil || state.Connected || state.OfficialAlipanReadRevision != "" {
					t.Fatal("expired local authority was presented as connected")
				}
			case "replacement":
				if !state.Connected || state.OfficialAlipanReadRevision == revision || state.OfficialAlipanReadRevision == "" {
					t.Fatal("old request retired the new grant")
				}
			default:
				if !state.Connected || state.OfficialAlipanReadRevision != revision {
					t.Fatal("ordinary interruption invalidated the grant")
				}
			}
		})
	}
}

type alipanFinalLockCaller struct {
	context.Context
	errReads atomic.Int32
	sampled  chan struct{}
	resume   chan struct{}
	sampleAt int32
}

func (c *alipanFinalLockCaller) Err() error {
	err := c.Context.Err()
	if c.errReads.Add(1) == c.sampleAt {
		close(c.sampled)
		<-c.resume
	}
	return err
}

func TestOfficialAlipanCallerCanceledAtFinalLock(t *testing.T) {
	for _, tc := range []struct {
		name     string
		sampleAt int32
	}{{"before_scope_check", 2}, {"before_final_lock", 3}} {
		t.Run(tc.name, func(t *testing.T) {
			base, cancel := context.WithCancel(t.Context())
			defer cancel()
			caller := &alipanFinalLockCaller{Context: base, sampled: make(chan struct{}), resume: make(chan struct{}), sampleAt: tc.sampleAt}
			lease := &browserLease{ctx: t.Context(), expires: time.Now().Add(time.Minute)}
			conn := &BrowserConnection{lease: lease, clock: time.Now}
			conn.mu.Lock()
			finished := make(chan error, 1)
			go func() {
				finished <- conn.runOfficialAlipanReader(caller, base, lease, nil, func(context.Context, BinaryReader) error { return nil })
			}()
			select {
			case <-caller.sampled:
				cancel()
			case <-time.After(5 * time.Second):
				close(caller.resume)
				conn.mu.Unlock()
				t.Fatal("caller boundary not reached")
			}
			close(caller.resume)
			conn.mu.Unlock()
			select {
			case err := <-finished:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("got %v, want caller cancellation", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("review did not return")
			}
			if conn.lease != lease {
				t.Fatal("caller cancellation retired the grant")
			}
		})
	}
}
