package core

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type poolTestPeer struct {
	server   *httptest.Server
	health   atomic.Bool
	requests atomic.Int32
	probes   atomic.Int32
	leak     atomic.Bool
	label    string
}

func newPoolTestPeer(t *testing.T, label string) *poolTestPeer {
	t.Helper()
	p := &poolTestPeer{label: label}
	p.health.Store(true)
	p.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "HEAD" && r.URL.Path == "/health" {
			p.probes.Add(1)
			if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("X-Happy-Session") != "" {
				p.leak.Store(true)
			}
			if !p.health.Load() {
				w.WriteHeader(503)
			}
			return
		}
		p.requests.Add(1)
		if r.URL.Path == "/disconnect" {
			c, _, e := w.(http.Hijacker).Hijack()
			if e == nil {
				c.Close()
			}
			return
		}
		fmt.Fprint(w, p.label)
	}))
	t.Cleanup(p.server.Close)
	return p
}
func poolFixtureSpec(t *testing.T, a, b *poolTestPeer, mode string) Spec {
	s := Spec{Kind: "http", Name: "real-pool", Listen: freeAddress(t), Target: strings.TrimPrefix(a.server.URL, "http://"), Enabled: true, BackendPool: &BackendPoolPolicy{Mode: mode, HealthPath: "/health", IntervalSeconds: 2, TimeoutMillis: 100, Targets: []BackendTarget{{Target: strings.TrimPrefix(b.server.URL, "http://")}}}}
	return s
}
func poolMemberCode(f *forward, index int) string {
	raw, _ := json.Marshal(f.httpDiagnostics())
	var d struct {
		Pool *struct {
			Members []struct {
				Code string `json:"code"`
			} `json:"members"`
		} `json:"backendPool"`
	}
	json.Unmarshal(raw, &d)
	if d.Pool == nil || len(d.Pool.Members) <= index {
		return "missing"
	}
	return d.Pool.Members[index].Code
}
func waitPoolCode(t *testing.T, f *forward, index int, want string) {
	t.Helper()
	end := time.Now().Add(5 * time.Second)
	for time.Now().Before(end) {
		if poolMemberCode(f, index) == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("member%d=%s, want%s", index, poolMemberCode(f, index), want)
}
func poolFetch(t *testing.T, s Spec, method, path string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, "http://"+s.Listen+path, strings.NewReader("synthetic-body"))
	req.Header.Set("Idempotency-Key", "not-permission-to-replay")
	req.Header.Set("Cookie", "happy_session=synthetic-management-cookie")
	req.Header.Set("Authorization", "Bearer synthetic-business-header")
	c := &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, Timeout: 2 * time.Second}
	defer c.CloseIdleConnections()
	r, e := c.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return r.StatusCode, string(b)
}
func TestBackendPoolActualRoundRobinAndNoReplay(t *testing.T) {
	a, b := newPoolTestPeer(t, "primary"), newPoolTestPeer(t, "secondary")
	s := poolFixtureSpec(t, a, b, "round-robin")
	f, e := newForward(s, make(chan struct{}, 128))
	if e != nil {
		t.Fatal(e)
	}
	defer f.close()
	f.start()
	waitPoolCode(t, f, 0, "healthy")
	waitPoolCode(t, f, 1, "healthy")
	for i, want := range []string{"primary", "secondary", "primary", "secondary"} {
		code, body := poolFetch(t, s, "GET", "/")
		if code != 200 || body != want {
			t.Fatalf("request%d: %d %q", i, code, body)
		}
	}
	for _, method := range []string{"POST", "GET"} {
		before := a.requests.Load() + b.requests.Load()
		code, _ := poolFetch(t, s, method, "/disconnect")
		if code != 502 || a.requests.Load()+b.requests.Load() != before+1 {
			t.Fatal("request replay", method, code, a.requests.Load(), b.requests.Load(), before)
		}
	}
	if a.leak.Load() || b.leak.Load() {
		t.Fatal("health probe inherited business secrets")
	}
}
func TestBackendPoolActualPriorityAllFailedRecovery(t *testing.T) {
	a, b := newPoolTestPeer(t, "primary"), newPoolTestPeer(t, "secondary")
	s := poolFixtureSpec(t, a, b, "priority")
	f, e := newForward(s, make(chan struct{}, 128))
	if e != nil {
		t.Fatal(e)
	}
	defer f.close()
	f.start()
	waitPoolCode(t, f, 0, "healthy")
	waitPoolCode(t, f, 1, "healthy")
	if code, body := poolFetch(t, s, "POST", "/"); code != 200 || body != "primary" {
		t.Fatal(code, body)
	}
	a.health.Store(false)
	waitPoolCode(t, f, 0, "unhealthy")
	if pool := f.httpDiagnostics().BackendPool; pool.Code != "available" || pool.Selected != 0 || pool.Members[1].Code != "healthy" {
		t.Fatalf("unhealthy upstream is still displayed as selected: %+v", pool)
	}
	if code, body := poolFetch(t, s, "POST", "/"); code != 200 || body != "secondary" {
		t.Fatal(code, body)
	}
	if pool := f.httpDiagnostics().BackendPool; pool.Selected != 2 {
		t.Fatalf("successful failover did not show its selected member: %+v", pool)
	}
	b.health.Store(false)
	waitPoolCode(t, f, 1, "unhealthy")
	before := a.requests.Load() + b.requests.Load()
	if code, _ := poolFetch(t, s, "POST", "/"); code != 503 || a.requests.Load()+b.requests.Load() != before {
		t.Fatal("all failed forwarded", code)
	}
	a.health.Store(true)
	waitPoolCode(t, f, 0, "healthy")
	if code, body := poolFetch(t, s, "POST", "/"); code != 200 || body != "primary" {
		t.Fatal(code, body)
	}
	f.close()
	probes := a.probes.Load() + b.probes.Load()
	time.Sleep(150 * time.Millisecond)
	if a.probes.Load()+b.probes.Load() != probes {
		t.Fatal("probe outlived stop")
	}
}

func TestBackendPoolUnusedDNSRevokesHeldWebSocket(t *testing.T) {
	echo := websocketFixture(t)
	defer echo.Close()
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "HEAD" {
			return
		}
		echo.Config.Handler.ServeHTTP(w, r)
	}))
	defer backend.Close()
	b := newPoolTestPeer(t, "secondary")
	a := &poolTestPeer{server: backend}
	s := poolFixtureSpec(t, a, b, "primary")
	s.WebSocket = true
	dns := newBackendDNSPeer(t)
	_, port, _ := net.SplitHostPort(s.BackendPool.Targets[0].Target)
	s.BackendPool.Targets[0] = BackendTarget{Target: "upstream.test:" + port, BackendDNS: &BackendDNSPolicy{Resolver: dns.conn.LocalAddr().String(), Addresses: []string{"127.0.0.1"}}}
	g, owner, _ := accessGateway(t)
	applyShared(t, g, owner, s, "pool-start-ws")
	f := g.forwards[s.Name]
	waitPoolCode(t, f, 0, "healthy")
	waitPoolCode(t, f, 1, "healthy")
	c, reader, response := dialWebSocket(t, s, "http://"+s.Listen, wsKey)
	defer c.Close()
	if response.StatusCode != 101 {
		t.Fatal(response.StatusCode)
	}
	wildcardEcho(t, c, reader)
	dns.change([]string{"127.0.0.2"}, 1, "")
	c.SetReadDeadline(time.Now().Add(4 * time.Second))
	if _, e := reader.ReadByte(); e == nil {
		t.Fatal("stream survived unused secondary DNS revocation")
	}
	before := b.requests.Load()
	if status, _ := poolFetch(t, s, "POST", "/"); status < 500 || b.requests.Load() != before {
		t.Fatal("security failure migrated request", status)
	}
	dns.change([]string{"127.0.0.1"}, 2, "")
	if _, e := g.Preview(owner, s); e == nil {
		t.Fatal("healed DNS erased whole-rule revocation")
	}
	s.Enabled = false
	applyShared(t, g, owner, s, "pool-stop-ws")
	s.Enabled = true
	applyShared(t, g, owner, s, "pool-restart-ws")
	waitPoolCode(t, g.forwards[s.Name], 0, "healthy")
}
func TestBackendPoolHealthExpirySelection(t *testing.T) {
	a, b := newPoolTestPeer(t, "primary"), newPoolTestPeer(t, "secondary")
	s := poolFixtureSpec(t, a, b, "priority")
	f, e := newForward(s, make(chan struct{}, 128))
	if e != nil {
		t.Fatal(e)
	}
	defer f.close()
	f.start()
	waitPoolCode(t, f, 0, "healthy")
	waitPoolCode(t, f, 1, "healthy")
	if _, e := f.backendPool.choose(time.Now().Add(time.Minute)); e == nil {
		t.Fatal("expired probe authorized dispatch")
	}
}

func TestBackendPoolHealthExpiryUsesFourTimeoutBudget(t *testing.T) {
	a, b := newPoolTestPeer(t, "primary"), newPoolTestPeer(t, "secondary")
	s := poolFixtureSpec(t, a, b, "priority")
	f, err := newForward(s, make(chan struct{}, 128))
	if err != nil {
		t.Fatal(err)
	}
	defer f.close()
	f.backendPool.probeMember(f.backendPool.members[0])
	v := f.backendPool.members[0].view.Load()
	want := 2*time.Duration(s.BackendPool.IntervalSeconds)*time.Second + 4*time.Duration(s.BackendPool.TimeoutMillis)*time.Millisecond
	if got := v.ExpiresAt.Sub(v.CheckedAt); got != want {
		t.Fatalf("health expiry = %v, want %v", got, want)
	}
}

func TestBackendPoolProbeRejectsRedirectAndNon200(t *testing.T) {
	for _, status := range []int{201, 204, 301, 302, 401, 500} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var redirected atomic.Int32
			destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirected.Add(1) }))
			defer destination.Close()
			source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodHead || r.ContentLength > 0 || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
					t.Error("unsafe health request")
				}
				w.Header().Set("Location", destination.URL)
				w.WriteHeader(status)
			}))
			defer source.Close()
			a := &poolTestPeer{server: source}
			b := newPoolTestPeer(t, "secondary")
			s := poolFixtureSpec(t, a, b, "primary")
			f, e := newForward(s, make(chan struct{}, 128))
			if e != nil {
				t.Fatal(e)
			}
			defer f.close()
			f.backendPool.probeMember(f.backendPool.members[0])
			f.backendPool.probeMember(f.backendPool.members[1])
			if v := f.backendPool.members[0].view.Load(); v.Code != "unhealthy" || v.Status != status {
				t.Fatal(v)
			}
			if redirected.Load() != 0 {
				t.Fatal("probe followed redirect")
			}
			if _, e := f.backendPool.choose(time.Now()); e == nil {
				t.Fatal("primary mode selected healthy secondary")
			}
		})
	}
}

func TestBackendPoolCloseCancelsAndJoinsActiveProbe(t *testing.T) {
	entered := make(chan struct{})
	finished := make(chan struct{})
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { close(entered); <-r.Context().Done(); close(finished) }))
	defer peer.Close()
	b := newPoolTestPeer(t, "secondary")
	s := poolFixtureSpec(t, &poolTestPeer{server: peer}, b, "priority")
	s.BackendPool.TimeoutMillis = 1000
	f, e := newForward(s, make(chan struct{}, 128))
	if e != nil {
		t.Fatal(e)
	}
	f.start()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("probe did not start")
	}
	start := time.Now()
	f.close()
	if time.Since(start) > 500*time.Millisecond {
		t.Fatal("stop waited for timeout rather than cancelling probe")
	}
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("probe remained active after close")
	}
}

func TestBackendPoolOrdinaryHealthFailureKeepsExistingStream(t *testing.T) {
	echo := websocketFixture(t)
	defer echo.Close()
	var unhealthy atomic.Bool
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			if unhealthy.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
			}
			return
		}
		echo.Config.Handler.ServeHTTP(w, r)
	}))
	defer backend.Close()
	b := newPoolTestPeer(t, "secondary")
	s := poolFixtureSpec(t, &poolTestPeer{server: backend}, b, "priority")
	s.WebSocket = true
	f, e := newForward(s, make(chan struct{}, 128))
	if e != nil {
		t.Fatal(e)
	}
	defer f.close()
	f.start()
	waitPoolCode(t, f, 0, "healthy")
	waitPoolCode(t, f, 1, "healthy")
	c, reader, response := dialWebSocket(t, s, "http://"+s.Listen, wsKey)
	defer c.Close()
	if response.StatusCode != 101 {
		t.Fatal(response.StatusCode)
	}
	wildcardEcho(t, c, reader)
	unhealthy.Store(true)
	waitPoolCode(t, f, 0, "unhealthy")
	wildcardEcho(t, c, reader)
	if b.requests.Load() != 0 {
		t.Fatal("existing stream migrated to secondary")
	}
	if code, body := poolFetch(t, s, "GET", "/"); code != 200 || body != "secondary" {
		t.Fatal(code, body)
	}
}

func TestBackendPoolUsesHealthyBackupWhilePrimaryCheckIsInFlight(t *testing.T) {
	primaryStarted := make(chan struct{}, 1)
	primaryFinished := make(chan struct{}, 1)
	allowPrimary := make(chan struct{})
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "HEAD" && r.URL.Path == "/health" {
			select {
			case primaryStarted <- struct{}{}:
			default:
			}
			defer func() {
				select {
				case primaryFinished <- struct{}{}:
				default:
				}
			}()
			select {
			case <-allowPrimary:
				w.WriteHeader(http.StatusOK)
			case <-r.Context().Done():
			}
			return
		}
		fmt.Fprint(w, "primary")
	}))
	defer primary.Close()
	backup := newPoolTestPeer(t, "backup")
	s := poolFixtureSpec(t, &poolTestPeer{server: primary}, backup, "priority")
	s.BackendPool.TimeoutMillis = 1000
	f, err := newForward(s, make(chan struct{}, 128))
	if err != nil {
		t.Fatal(err)
	}
	defer f.close()
	f.start()
	select {
	case <-primaryStarted:
	case <-time.After(time.Second):
		t.Fatal("primary health request did not reach owned peer")
	}
	waitPoolCode(t, f, 1, "healthy")
	select {
	case <-primaryFinished:
		t.Fatal("healthy backup was not admitted until the stalled primary probe ended")
	default:
	}
	if status, body := poolFetch(t, s, http.MethodGet, "/"); status != 200 || body != "backup" {
		t.Fatalf("healthy backup could not serve during primary health check: %d %q", status, body)
	}
	close(allowPrimary)
	waitPoolCode(t, f, 0, "healthy")
	if status, body := poolFetch(t, s, http.MethodGet, "/"); status != 200 || body != "primary" {
		t.Fatalf("priority did not recover once primary declared healthy: %d %q", status, body)
	}
}
