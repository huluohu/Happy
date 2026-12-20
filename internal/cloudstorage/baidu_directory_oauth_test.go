package cloudstorage

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type baiduDirectoryFixtureTransport func(*http.Request) (*http.Response, error)

func (f baiduDirectoryFixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type baiduCallbackAckRecorder struct {
	*httptest.ResponseRecorder
	onWrite func()
}

func (w baiduCallbackAckRecorder) Write(body []byte) (int, error) {
	w.onWrite()
	return w.ResponseRecorder.Write(body)
}

func TestBaiduDirectoryReviewReadyBeforeAcknowledgingCallback(t *testing.T) {
	const owner = "fixture-owner"
	now := time.Now()
	state, _, consent, err := newRegionalConsent("baidu", owner, now, false)
	if err != nil {
		t.Fatal(err)
	}
	callback := "http://127.0.0.1:8902/registered/baidu"
	target, err := url.Parse(callback)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	transport := baiduDirectoryFixtureTransport(func(*http.Request) (*http.Response, error) {
		calls++
		return nil, ErrProvider
	})
	session := newBaiduDirectoryState(t.Context(), baiduDirectoryConfig{callback: callback}, state, consent, transport)
	defer session.cancel()
	connection := &BrowserConnection{clock: time.Now, lease: &browserLease{owner: owner, directoryPending: session, expires: now.Add(time.Minute)}}
	retired := false
	writer := baiduCallbackAckRecorder{ResponseRecorder: httptest.NewRecorder(), onWrite: func() {
		status := connection.Status(owner)
		if !retired || !status.Ready || status.BaiduReviewID != session.reviewID || status.Connected || calls != 0 {
			t.Error("browser acknowledgement preceded the local review, listener retirement, or required manual exchange")
		}
	}}
	query := url.Values{"code": {"owned-once"}, "state": {state}}
	handler := session.callbackHandler(owner, target, func(*http.Request) bool { return true }, func() { retired = true }, true)
	request := httptest.NewRequest(http.MethodGet, target.Path+"?"+query.Encode(), nil)
	request.Host = target.Host
	handler.ServeHTTP(writer, request)
	if writer.Code != http.StatusOK || len(session.codes) != 1 || calls != 0 {
		t.Fatal("owned callback did not acknowledge exactly one pending review")
	}
}

func TestBaiduDirectoryDenialIsFinalBeforeAcknowledgingCallback(t *testing.T) {
	const owner = "fixture-owner"
	const callback = "http://127.0.0.1:8902/registered/baidu"
	target, err := url.Parse(callback)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	transport := baiduDirectoryFixtureTransport(func(*http.Request) (*http.Response, error) {
		calls++
		return nil, ErrProvider
	})
	connection := &BrowserConnection{provider: "baidu", clock: time.Now, folder: "/owned"}
	connection.openDirectory = func(ctx context.Context, owner string) (*baiduDirectorySession, error) {
		state, _, consent, err := newRegionalConsent("baidu", owner, time.Now(), false)
		if err != nil {
			return nil, err
		}
		s := newBaiduDirectoryState(ctx, baiduDirectoryConfig{callback: callback}, state, consent, transport)
		s.server = &http.Server{}
		return s, nil
	}
	start, err := connection.Begin(owner)
	if err != nil {
		t.Fatal(err)
	}
	session := connection.lease.directoryPending
	defer session.close()
	defer func() {
		connection.mu.Lock()
		defer connection.mu.Unlock()
		connection.clear()
	}()
	retired := false
	writer := baiduCallbackAckRecorder{ResponseRecorder: httptest.NewRecorder(), onWrite: func() {
		if !retired || calls != 0 {
			t.Fatal("denial did not retire the callback without a token exchange")
		}
		if setup := connection.BaiduSetupStatus(owner); setup.Consent != "required" {
			t.Errorf("denial response still presents consent as %s", setup.Consent)
		}
		if status := connection.Status(owner); status.Awaiting || status.Connected || status.BaiduReviewID != "" {
			t.Error("denial response still presents its old review")
		}
		retry, err := connection.Begin(owner)
		if err != nil || retry.BaiduDirectoryReview == "" || retry.BaiduDirectoryReview == start.BaiduDirectoryReview {
			t.Fatalf("cannot prepare a fresh review when the denial is acknowledged: %v", err)
		}
		if session.ctx.Err() != nil {
			t.Fatal("reading the next review canceled the original denial response before flush")
		}
	}}
	query := url.Values{"error": {"access_denied"}, "state": {session.state}}
	request := httptest.NewRequest(http.MethodGet, target.Path+"?"+query.Encode(), nil)
	request.Host = target.Host
	session.callbackHandler(owner, target, func(*http.Request) bool { return true }, func() { retired = true }, true).ServeHTTP(writer, request)
	if writer.Code != http.StatusForbidden || len(session.codes) != 0 || calls != 0 {
		t.Fatal("denied consent did not return a no-exchange acknowledgment")
	}
	if status := connection.Status(owner); !status.Awaiting || status.BaiduReviewID == start.BaiduDirectoryReview {
		t.Fatal("closing the denied callback disturbed the new review")
	}
}

func TestBaiduDirectoryOwnedLoopbackGrantAndCatalog(t *testing.T) {
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := l.Addr().String()
	l.Close()
	cfg := baiduDirectoryConfig{clientID: "fixture-baidu", secret: "fixture-secret", callback: "http://" + addr + "/baidu/callback", folder: "/工作文档"}
	var exchange, reads, bodies atomic.Int32
	const payload = "真实中文文件\n"
	tr := baiduDirectoryFixtureTransport(func(r *http.Request) (*http.Response, error) {
		v := r.URL.Query()
		var body string
		if (r.URL.Host != "pan.baidu.com" && r.URL.Host != "d.pcs.baidu.com") || r.Method != "GET" || r.Header.Get("Authorization") != "" {
			t.Error("unexpected external request")
			return nil, ErrProvider
		}
		switch r.URL.Path {
		case "/xpan/oauth/get":
			exchange.Add(1)
			if len(v) != 6 || v.Get("method") != "token" || v.Get("client_id") != cfg.clientID || v.Get("client_secret") != cfg.secret ||
				v.Get("redirect_uri") != cfg.callback || len(v.Get("state")) != 43 || v.Get("code") != "owned-once" {
				t.Error("directory exchange did not use pinned request")
				return nil, ErrProvider
			}
			body = fmt.Sprintf(`{"errno":0,"data":{"access_token":"fixture-read","refresh_token":"never-retained","scope":"basic,netdisk","authorized_paths":[%q],"expires_in":3600,"redirect_uri":%q}}`, cfg.folder, cfg.callback+"?state="+url.QueryEscape(v.Get("state")))
		case "/rest/2.0/xpan/file":
			reads.Add(1)
			if v.Get("dir") != cfg.folder || v.Get("access_token") != "fixture-read" {
				t.Error("catalog widened approved grant")
				return nil, ErrProvider
			}
			body = fmt.Sprintf(`{"errno":0,"list":[{"fs_id":42,"path":"/工作文档/明细.txt","server_filename":"明细.txt","isdir":0,"size":%d}]}`, len(payload))
		case "/rest/2.0/xpan/multimedia":
			if r.URL.Host != "pan.baidu.com" || v.Get("fsids") != "[42]" || v.Get("access_token") != "fixture-read" {
				return nil, ErrProvider
			}
			body = fmt.Sprintf(`{"errno":0,"list":[{"fs_id":42,"path":"/工作文档/明细.txt","filename":"明细.txt","isdir":0,"size":%d,"md5":"%x","dlink":"https://d.pcs.baidu.com/file/owned"}]}`, len(payload), md5.Sum([]byte(payload)))
		case "/file/owned":
			if r.URL.Host != "d.pcs.baidu.com" || v.Get("access_token") != "fixture-read" {
				return nil, ErrProvider
			}
			bodies.Add(1)
			body = payload
		default:
			return nil, ErrProvider
		}
		return &http.Response{StatusCode: 200, ContentLength: int64(len(body)), Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	session, e := newBaiduDirectorySession(ctx, cfg, "owned-browser", tr)
	if e != nil {
		t.Fatal(e)
	}
	defer session.cancel()
	connection := &BrowserConnection{clock: time.Now, lease: &browserLease{owner: "owned-browser", directoryPending: session, expires: time.Now().Add(time.Minute), ctx: ctx, cancel: cancel}}
	if got := connection.Status("owned-browser").BaiduPendingURL; got != session.authorizeURL {
		t.Fatal("original session lost its unused authorization link")
	}
	if got := connection.Status("other-admin-session").BaiduPendingURL; got != "" {
		t.Fatal("unrelated administrator session received an authorization link")
	}
	authorization, _ := url.Parse(session.authorizeURL)
	q := authorization.Query()
	if authorization.Scheme+"://"+authorization.Host+authorization.Path != baiduDirectoryAuthorize ||
		q.Get("authorization_type") != "directory" || q.Get("scope") != "basic,netdisk" || q.Get("redirect_uri") != cfg.callback ||
		q.Get("client_id") != cfg.clientID || strings.Contains(session.authorizeURL, cfg.secret) {
		t.Fatal("wrong exact directory authorization request")
	}
	cb := func(rawQuery, host string, want int) {
		r, _ := http.NewRequestWithContext(ctx, "GET", cfg.callback+"?"+rawQuery, nil)
		if host != "" {
			r.Host = host
		}
		client := &http.Client{Transport: &http.Transport{}, Timeout: time.Second}
		defer client.CloseIdleConnections()
		response, e := client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer response.Body.Close()
		body, _ := io.ReadAll(response.Body)
		if response.StatusCode != want || strings.Contains(string(body), "owned-once") || strings.Contains(string(body), q.Get("state")) {
			t.Fatal("callback mismatch or reflected credential", response.StatusCode)
		}
	}
	correct := url.Values{"state": {q.Get("state")}, "code": {"owned-once"}}.Encode()
	cb(correct, "localhost:"+authorization.Port(), 400)
	cb(correct+"&state=other", "", 400)
	cb("code=owned-once&state=unrelated", "", 400)
	if exchange.Load() != 0 {
		t.Fatal("invalid callback caused token request")
	}
	cb(correct, "", 200)
	if got := connection.Status("owned-browser").BaiduPendingURL; got != "" {
		t.Fatal("consumed link was recoverable")
	}
	closed, err := net.DialTimeout("tcp4", addr, time.Second)
	if err == nil {
		closed.Close()
		t.Fatal("callback listener stayed available after consuming the state")
	}
	if exchange.Load() != 0 {
		t.Fatal("callback silently exchanged token")
	}
	grant, e := session.wait()
	if e != nil || grant.token != "fixture-read" || exchange.Load() != 1 {
		t.Fatalf("directory grant failed: %v", e)
	}
	if _, e = session.wait(); e == nil || exchange.Load() != 1 {
		t.Fatal("replay")
	}
	reader, e := newBaiduApprovedCatalog(baiduAPIOrigin, cfg.folder, grant.token, tr)
	if e != nil {
		t.Fatal(e)
	}
	catalog, e := reader.List(ctx)
	if e != nil || len(catalog.Entries) != 1 || catalog.Entries[0].Name != "明细.txt" || reads.Load() != 1 {
		t.Fatalf("list failed: %+v %v", catalog, e)
	}
	file, e := reader.Download(ctx, catalog.Entries[0].ID)
	if e != nil || bodies.Load() != 1 || string(file.Data) != payload || file.SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(payload))) {
		t.Fatalf("byte-exact download failed: %v", e)
	}
}

func TestBaiduDirectoryRejectsMissingWrongOrBroadGrants(t *testing.T) {
	const chosen = "/批准的目录"
	const cb = "http://localhost:8902/baidu/oauth"
	const state = "test-state"
	check := func(body string) error {
		_, e := readBaiduDirectoryGrant(&http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, chosen, cb, state, time.Now())
		return e
	}
	envelope := func(scope, pathJSON, redirectJSON string) string {
		return fmt.Sprintf(`{"errno":0,"data":{"access_token":"fixture","scope":%q,"authorized_paths":%s,"redirect_uri":%s,"expires_in":240}}`, scope, pathJSON, redirectJSON)
	}
	for _, v := range []string{
		envelope("basic", `["/批准的目录"]`, `""`),
		envelope("netdisk", `[]`, `""`),
		envelope("netdisk", `["/"]`, `""`),
		envelope("netdisk", `["/批准的目录备份"]`, `""`),
		envelope("netdisk", `["/批准的目录/更窄"]`, `""`),
		envelope("netdisk", `["/批准的目录","/另一个"]`, `""`),
		envelope("netdisk", `["/批准的目录"]`, `"http://localhost:8902/baidu/oauth?state=wrong"`),
		envelope("netdisk", `["/批准的目录"]`, `"https://elsewhere.test/baidu/oauth?state=test-state"`),
		envelope("netdisk unknown", `["/批准的目录"]`, `""`),
		`{"errno":0,"access_token":"fixture","scope":"netdisk","authorized_paths":["/批准的目录"],"expires_in":240}`,
		`{"errno":0,"data":{"access_token":"fixture","scope":"netdisk","Scope":"basic","authorized_paths":["/批准的目录"],"expires_in":240}}`,
	} {
		if check(v) == nil {
			t.Error("accepted invalid provider response:", v)
		}
	}
	valid := envelope("basic,netdisk", `["/批准的目录"]`, `""`)
	for _, body := range []string{
		strings.Replace(valid, `"authorized_paths":`, `"authorized_pathſ":["/"],"authorized_paths":`, 1),
		strings.Replace(valid, `"scope":`, `"ſcope":"basic","scope":`, 1),
		strings.Replace(valid, `"access_token":`, `"acceſs_token":"different","access_token":`, 1),
	} {
		if err := check(body); err == nil {
			t.Error("accepted an ambiguous directory grant")
		}
	}
	// Forward-compatible provider metadata is still accepted when unambiguous.
	if err := check(strings.Replace(valid, `"errno":0`, `"errno":0,"request_id":123`, 1)); err != nil {
		t.Fatal(err)
	}
	for _, flat := range []string{`null`, `""`, `"fixture"`} {
		// A directory grant must be one nested authority, not a mixed envelope.
		body := strings.Replace(envelope("netdisk", `["/批准的目录"]`, `""`),
			`"errno":0,`, `"errno":0,"access_token":`+flat+`,`, 1)
		if err := check(body); err == nil {
			t.Errorf("accepted mixed token envelope with flat member %s", flat)
		}
	}
	if e := check(envelope("basic,netdisk", `["/批准的目录"]`, `"http://localhost:8902/baidu/oauth?state=test-state"`)); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []string{"https://127.0.0.1:8902/local", "http://0.0.0.0:8902/x", "http://localhost:0/x", "http://localhost:08902/x", "http://localhost:8902/", "http://localhost:8902/%78", "http://localhost:8902/x?q=1", "http://localhost:8902/x#anchor", "http://localhost.example:8902/x"} {
		if _, _, e := fixedBaiduLoopback(bad); e == nil {
			t.Error("accepted noncanonical loopback", bad)
		}
	}
}

func TestBaiduDirectoryReviewRejectsAnotherOwnerAndBusyExchange(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	current := strings.Repeat("A", 43)
	stale := strings.Repeat("B", 43)
	c := &BrowserConnection{
		provider: "baidu",
		clock:    time.Now,
		openDirectory: func(context.Context, string) (*baiduDirectorySession, error) {
			t.Fatal("review operations do not start authorization")
			return nil, ErrScope
		},
		lease: &browserLease{
			owner: "owner-session", expires: time.Now().Add(time.Minute), ctx: ctx, cancel: cancel,
			directoryPending: &baiduDirectorySession{reviewID: current, ctx: ctx, cancel: cancel, server: &http.Server{}},
		},
	}
	if c.Status("other-session").BaiduReviewID != "" {
		t.Fatal("another owner can inspect this review")
	}
	for _, in := range []struct{ owner, review string }{{"other-session", current}, {"owner-session", stale}} {
		if e := c.CancelDirectoryReview(in.owner, in.review); e != ErrScope || ctx.Err() != nil {
			t.Fatal("another owner or stale review touched this exact authorization")
		}
	}
	c.lease.directoryBusy = true
	if e := c.CancelDirectoryReview("owner-session", current); e != ErrScope || ctx.Err() != nil {
		t.Fatal("cancellation interfered with an exchange already in progress")
	}
	c.lease.directoryBusy = false
	if e := c.CancelDirectoryReview("owner-session", current); e != nil || ctx.Err() == nil || c.Status("owner-session").BaiduReviewID != "" {
		t.Fatal("the current owner did not retire the exact pending review")
	}
}

func TestBaiduReadDisconnectOnlyCurrentConnection(t *testing.T) {
	const owner = "fixture-owner"
	var exchanges int
	tr := baiduDirectoryFixtureTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "openapi.baidu.com" || r.URL.Path != "/oauth/2.0/token" {
			return nil, ErrProvider
		}
		exchanges++
		body := `{"access_token":"fixture-read","scope":"basic,netdisk","expires_in":3600}`
		return &http.Response{StatusCode: 200, ContentLength: int64(len(body)), Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	c, err := NewBaiduBrowser("fixture-baidu", "fixture-secret", "https://localhost:16666"+baiduCallback, "/approved", tr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Disconnect(owner)
	connect := func(previous string) string {
		t.Helper()
		start, err := c.Begin(owner)
		if err != nil {
			t.Fatal(err)
		}
		if c.Status(owner).BaiduDisconnectRevision != "" || c.DisconnectBaiduReviewed(owner, previous) {
			t.Fatal("a pending connection is not a disconnect target")
		}
		u, err := url.Parse(start.URL)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Complete(t.Context(), owner, u.Query().Get("state"), "fixture-owned"); err != nil {
			t.Fatal(err)
		}
		s := c.Status(owner)
		if !s.Connected || s.Directory || s.BaiduGrantID != "" || len(s.BaiduDisconnectRevision) != 64 ||
			s.BaiduDisconnectRevision == previous || c.Status("other-session").BaiduDisconnectRevision != "" {
			t.Fatal("read-only connection revision was not owner-local")
		}
		return s.BaiduDisconnectRevision
	}
	first := connect("")
	second := connect(first)
	live := c.lease.ctx
	if c.DisconnectBaiduReviewed(owner, first) || c.DisconnectBaiduReviewed("other-session", second) ||
		c.DisconnectBaiduReviewed(owner, "") || c.Status(owner).BaiduDisconnectRevision != second || live.Err() != nil {
		t.Fatal("old connection approval reached a new lease")
	}
	if !c.DisconnectBaiduReviewed(owner, second) || live.Err() == nil || c.Status(owner).Connected ||
		c.DisconnectBaiduReviewed(owner, second) || exchanges != 2 {
		t.Fatal("disconnect did not retire exactly one owned connection")
	}
}

func baiduOwnedIPv6Listener(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skip("owned IPv6 loopback unavailable")
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func TestBaiduLocalhostDirectoryCallbackAcceptsBothLoopbacks(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "::1"} {
		t.Run(host, func(t *testing.T) {
			l := baiduOwnedIPv6Listener(t)
			_, port, err := net.SplitHostPort(l.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			if err := l.Close(); err != nil {
				t.Fatal(err)
			}
			cfg := baiduDirectoryConfig{clientID: "fixture-baidu", secret: "fixture-secret",
				callback: "http://localhost:" + port + "/registered/baidu", folder: "/approved"}
			var outbound atomic.Int32
			tr := baiduDirectoryFixtureTransport(func(*http.Request) (*http.Response, error) {
				outbound.Add(1)
				return nil, ErrProvider
			})
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			session, err := newBaiduDirectorySession(ctx, cfg, "fixture-owner", tr)
			if err != nil {
				t.Fatal(err)
			}
			defer session.cancel()
			cb := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if network != "tcp" || addr != "localhost:"+port {
					return nil, fmt.Errorf("unexpected fixture destination %q", addr)
				}
				return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(host, port))
			}}, Timeout: time.Second}
			defer cb.CloseIdleConnections()
			params := url.Values{"code": {"owned-once"}, "state": {session.state}}
			res, err := cb.Get(cfg.callback + "?" + params.Encode())
			if err != nil {
				t.Fatalf("could not reach the registered callback on %s loopback", host)
			}
			_, _ = io.Copy(io.Discard, res.Body)
			res.Body.Close()
			if res.StatusCode != http.StatusOK || outbound.Load() != 0 {
				t.Fatalf("loopback callback: status=%d premature exchanges=%d", res.StatusCode, outbound.Load())
			}
			select {
			case code := <-session.codes:
				if code != "owned-once" {
					t.Fatal("callback did not queue the exact owned code")
				}
			case <-ctx.Done():
				t.Fatal("callback did not queue the review")
			}
			for _, loopback := range []string{"127.0.0.1", "::1"} {
				conn, err := net.DialTimeout("tcp", net.JoinHostPort(loopback, port), 250*time.Millisecond)
				if err == nil {
					conn.Close()
					t.Fatalf("callback retained a listener on %s", loopback)
				}
			}
		})
	}
}

func TestBaiduLocalhostDirectoryCallbackRefusesPartialPortOwnership(t *testing.T) {
	l := baiduOwnedIPv6Listener(t)
	_, port, err := net.SplitHostPort(l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cfg := baiduDirectoryConfig{clientID: "fixture-baidu", secret: "fixture-secret",
		callback: "http://localhost:" + port + "/registered/baidu", folder: "/approved"}
	s, err := newBaiduDirectorySession(t.Context(), cfg, "fixture-owner", nil)
	if err == nil {
		s.cancel()
		t.Fatal("authorization opened while a different listener owned the IPv6 callback port")
	}
	if err != ErrProvider {
		t.Fatal("unexpected callback admission error", err)
	}
	v4, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		t.Fatal("failed setup retained the IPv4 callback port", err)
	}
	v4.Close()
}
