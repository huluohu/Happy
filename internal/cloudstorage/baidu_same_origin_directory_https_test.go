package cloudstorage

import (
	"context"
	"encoding/json"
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

// Test-only transport/controller for one private management HTTPS listener.
// No stock initializer knows about this route or allows an HTTPS directory
// redirect. The provider RoundTripper has no network fallback.
func TestBaiduOwnedSameOriginDirectoryHTTPSFixture(t *testing.T) {
	const owner = "owned-first-use"
	const app = "owned-directory"
	const dir = "/approved"
	const code = "owned-one-shot-code"
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	type runtime struct {
		b       *BrowserConnection
		active  atomic.Pointer[baiduDirectorySession]
		handler atomic.Pointer[http.Handler]
	}
	var current atomic.Pointer[runtime]
	var authorizeRequests, listings atomic.Int32
	type begin struct {
		App      string
		Callback string
		Folder   string
	}
	const root = "/owned-management/"
	const cb = "/api/cloud-storage/baidu/oauth/callback"
	management := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state := current.Load()
		if state == nil || r.TLS == nil {
			http.Error(w, "invalid", 400)
			return
		}
		if r.URL.Path == cb {
			h := state.handler.Load()
			if state.active.Load() == nil || h == nil {
				http.NotFound(w, r)
				return
			}
			(*h).ServeHTTP(w, r)
			return
		}
		if r.Header.Get("X-Fixture-Owner") != owner {
			http.Error(w, "wrong owner", 403)
			return
		}
		switch r.URL.Path {
		case root + "begin":
			var v begin
			if r.Method != "POST" || json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&v) != nil ||
				v.App != app || v.Folder != dir || v.Callback != state.b.baiduDirectoryCallback {
				http.Error(w, "review changed", 412)
				return
			}
			x, e := state.b.Begin(owner)
			if e != nil {
				http.Error(w, "begin refused", 409)
				return
			}
			_ = json.NewEncoder(w).Encode(x)
		case root + "finish":
			var v struct{ Review string }
			if r.Method != "POST" || json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&v) != nil ||
				state.b.FinishDirectoryReview(ctx, owner, v.Review) != nil {
				http.Error(w, "finish refused", 409)
				return
			}
			_ = json.NewEncoder(w).Encode(state.b.Status(owner))
		case root + "status":
			_ = json.NewEncoder(w).Encode(state.b.Status(owner))
		case root + "list":
			c, e := state.b.List(ctx, owner)
			if e != nil {
				http.Error(w, "no grant", 409)
				return
			}
			_ = json.NewEncoder(w).Encode(c)
		default:
			http.NotFound(w, r)
		}
	}))
	defer management.Close()
	canonical := management.URL + cb
	u, err := url.Parse(canonical)
	if err != nil || !isFixedHTTPSPath(u, cb) || u.Host == "" || u.String() != canonical {
		t.Fatal("fixture TLS origin not pinned")
	}
	cfg := baiduDirectoryConfig{app, "fixture-app-secret", canonical, dir, ""}
	tr := baiduDirectoryFixtureTransport(func(r *http.Request) (*http.Response, error) {
		q := r.URL.Query()
		var body string
		if r.URL.Host != "pan.baidu.com" || r.Method != "GET" {
			return nil, ErrProvider
		}
		switch r.URL.Path {
		case "/xpan/oauth/get":
			if q.Get("client_id") != app || q.Get("client_secret") != "fixture-app-secret" ||
				q.Get("redirect_uri") != canonical || q.Get("code") != code || len(q.Get("state")) != 43 ||
				q.Get("method") != "token" {
				return nil, ErrProvider
			}
			authorizeRequests.Add(1)
			body = fmt.Sprintf(`{"errno":0,"data":{"access_token":"owned-short-token","expires_in":60,"scope":"basic,netdisk","authorized_paths":[%q],"redirect_uri":%q}}`, dir, canonical+"?state="+url.QueryEscape(q.Get("state")))
		case "/rest/2.0/xpan/file":
			if q.Get("access_token") != "owned-short-token" || q.Get("dir") != dir || q.Get("method") != "list" {
				return nil, ErrProvider
			}
			listings.Add(1)
			body = `{"errno":0,"list":[{"fs_id":73,"path":"/approved/original.txt","server_filename":"original.txt","isdir":0,"size":4}]}`
		default:
			return nil, ErrProvider
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	openRuntime := func() *runtime {
		r := &runtime{}
		r.b = &BrowserConnection{provider: "baidu", folder: dir, baiduDirectoryCallback: canonical, clock: time.Now,
			reader: func(token string) (BinaryReader, error) {
				return newBaiduApprovedCatalog(baiduAPIOrigin, dir, token, tr)
			},
			openDirectory: func(p context.Context, requested string) (*baiduDirectorySession, error) {
				if requested != owner {
					return nil, ErrScope
				}
				state, _, consent, e := newRegionalConsent("baidu", requested, time.Now(), false)
				if e != nil {
					return nil, e
				}
				s := newBaiduDirectoryState(p, cfg, state, consent, tr)
				h := s.callbackHandler(requested, u, func(req *http.Request) bool {
					return req.TLS != nil && req.Host == u.Host && baiduCallbackLoopback(req.RemoteAddr)
				},
					func() { r.active.Store(nil) }, true)
				s.server = &http.Server{Handler: h} // lifetime only: never starts a second listener
				context.AfterFunc(s.ctx, consent.cancel)
				r.handler.Store(&h)
				r.active.Store(s)
				return s, nil
			}}
		return r
	}
	old := openRuntime()
	current.Store(old)
	defer old.b.Disconnect(owner)
	call := func(method, p, body, host, session string, want int) []byte {
		t.Helper()
		r, e := http.NewRequestWithContext(ctx, method, management.URL+p, strings.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("X-Fixture-Owner", session)
		if host != "" {
			r.Host = host
		}
		response, e := management.Client().Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer response.Body.Close()
		raw, e := io.ReadAll(io.LimitReader(response.Body, 16384))
		if e != nil || response.StatusCode != want {
			t.Fatalf("fixture status=%d want=%d", response.StatusCode, want)
		}
		return raw
	}
	intent, _ := json.Marshal(begin{app, canonical, dir})
	call("POST", root+"begin", strings.Replace(string(intent), app, "unapproved-app", 1), "", owner, 412)
	call("POST", root+"begin", strings.Replace(string(intent), canonical, "https://foreign.invalid"+cb, 1), "", owner, 412)
	raw := call("POST", root+"begin", string(intent), "", owner, 200)
	var started BrowserStart
	if json.Unmarshal(raw, &started) != nil {
		t.Fatal("invalid start reply")
	}
	link, e := url.Parse(started.URL)
	if e != nil || link.Host != "pan.baidu.com" || link.Query().Get("authorization_type") != "directory" ||
		link.Query().Get("redirect_uri") != canonical || link.Query().Get("client_id") != app {
		t.Fatal("original authorization missing")
	}
	q := url.Values{"state": {link.Query().Get("state")}, "code": {code}}
	call("GET", cb+"?"+q.Encode(), "", "localhost:"+u.Port(), "", 400)
	call("GET", cb+"?"+q.Encode(), "", "", "", 200)
	call("GET", cb+"?"+q.Encode(), "", "", "", 404)
	raw = call("GET", root+"status", "", "", owner, 200)
	var pending BrowserStatus
	if json.Unmarshal(raw, &pending) != nil || !pending.Ready || pending.Authorized || pending.Connected || len(pending.BaiduReviewID) != 43 ||
		authorizeRequests.Load() != 0 || strings.Contains(string(raw), code) {
		t.Fatal("status woke exchange or leaked callback")
	}
	review, _ := json.Marshal(struct{ Review string }{pending.BaiduReviewID})
	call("POST", root+"finish", string(review), "", "different-session", 403)
	call("POST", root+"finish", string(review), "", owner, 200)
	raw = call("GET", root+"list", "", "", owner, 200)
	if !strings.Contains(string(raw), "original.txt") || authorizeRequests.Load() != 1 || listings.Load() != 1 ||
		old.b.Status(owner).BaiduUpload || old.b.Status(owner).BaiduScheduleUpload {
		t.Fatal("synthetic directory read was not isolated")
	}
	call("POST", root+"finish", string(review), "", owner, 409)
	old.b.Disconnect(owner)
	current.Store(openRuntime()) // cold replacement: fixture has no persistent grants/app key store
	call("POST", root+"finish", string(review), "", owner, 409)
	call("GET", root+"list", "", "", owner, 409)
	if authorizeRequests.Load() != 1 || listings.Load() != 1 {
		t.Fatal("old review replayed")
	}
}
