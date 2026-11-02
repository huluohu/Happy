package core

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func sharedSpec(t *testing.T, name, listen, host, target, prefix string) Spec {
	t.Helper()
	_, port, _ := net.SplitHostPort(listen)
	return Spec{Name: name, Kind: "http", Listen: listen, Target: target, Enabled: true, HTTPHost: host + ":" + port, HTTPPathPrefix: prefix, HTTPStripPrefix: prefix != ""}
}
func applyShared(t *testing.T, g *Gateway, p Principal, s Spec, key string) {
	t.Helper()
	plan, e := g.Preview(p, s)
	if e != nil {
		t.Fatal("preview", s.Name, e)
	}
	job, e := g.Execute(p, plan.ID, key)
	if e != nil || job.Status != "succeeded" {
		t.Fatal("execute", s.Name, job, e)
	}
}
func sharedGet(t *testing.T, s Spec, path string) (int, string) {
	t.Helper()
	r, _ := http.NewRequest("GET", "http://"+s.Listen+path, nil)
	r.Host = s.HTTPHost
	response, e := (&http.Client{Timeout: time.Second}).Do(r)
	if e != nil {
		t.Fatal(e)
	}
	defer response.Body.Close()
	b, _ := io.ReadAll(response.Body)
	return response.StatusCode, string(b)
}
func TestSharedHTTPIndependentHostsAndDisable(t *testing.T) {
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "A"+r.URL.Path) }))
	defer a.Close()
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "B"+r.URL.Path) }))
	defer b.Close()
	g := openTest(t)
	listen := freeAddress(t)
	sa := sharedSpec(t, "alpha", listen, "a.example.test", strings.TrimPrefix(a.URL, "http://"), "/app")
	sb := sharedSpec(t, "beta", listen, "b.example.test", strings.TrimPrefix(b.URL, "http://"), "/app")
	applyShared(t, g, owner, sa, "shared-a")
	applyShared(t, g, owner, sb, "shared-b")
	for _, tc := range []struct {
		s    Spec
		want string
	}{{sa, "A/x"}, {sb, "B/x"}} {
		code, body := sharedGet(t, tc.s, "/app/x")
		if code != 200 || body != tc.want {
			t.Fatal(code, body)
		}
	}
	sa.Enabled = false
	applyShared(t, g, owner, sa, "shared-a-stop")
	if code, _ := sharedGet(t, sa, "/app/x"); code != 503 {
		t.Fatal("stopped match not reserved", code)
	}
	if code, body := sharedGet(t, sb, "/app/x"); code != 200 || body != "B/x" {
		t.Fatal("sibling stopped", code, body)
	}
	sb.Enabled = false
	applyShared(t, g, owner, sb, "shared-b-stop")
	c, e := net.DialTimeout("tcp4", listen, 100*time.Millisecond)
	if e == nil {
		c.Close()
		t.Fatal("last stopped rule retained socket")
	}
}
func TestSharedHTTPLongestPrefixStoppedReservationAndConflict(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, r.URL.Path) }))
	defer up.Close()
	g := openTest(t)
	listen := freeAddress(t)
	target := strings.TrimPrefix(up.URL, "http://")
	root := sharedSpec(t, "root", listen, "same.example.test", target, "")
	leaf := sharedSpec(t, "leaf", listen, "same.example.test", target, "/app")
	applyShared(t, g, owner, root, "root")
	applyShared(t, g, owner, leaf, "leaf")
	for _, tc := range []struct{ path, want string }{{"/app/x", "/x"}, {"/application", "/application"}} {
		code, body := sharedGet(t, root, tc.path)
		if code != 200 || body != tc.want {
			t.Fatal(tc, code, body)
		}
	}
	if code, _ := sharedGet(t, root, "/app/%2fprivate"); code != 400 {
		t.Fatal("ambiguous fallback", code)
	}
	leaf.Enabled = false
	applyShared(t, g, owner, leaf, "leaf-stop")
	if code, _ := sharedGet(t, root, "/app/x"); code != 503 {
		t.Fatal("stopped leaf fell back to root", code)
	}
	duplicate := root
	duplicate.Name = "duplicate"
	duplicate.HTTPPathPrefix = "/"
	duplicate.Enabled = false
	if _, e := g.Preview(owner, duplicate); e == nil || e.Error() != "http_rule_conflict" {
		t.Fatal("equivalent root binding accepted", e)
	}
	scoped := Principal{Actor: "limited", Session: "limited", Role: "owner", Scoped: true, ServiceNames: map[string]bool{"leaf": true}}
	leaf.HTTPPathPrefix = "/changed"
	if _, e := g.Preview(scoped, leaf); e == nil || e.Error() != "shared_http_scope_required" {
		t.Fatal("hidden sibling binding modified", e)
	}
	leaf.HTTPPathPrefix = "/app"
	applyShared(t, g, scoped, leaf, "scoped-own-stopped")
}

func TestSharedHTTPLegacyManagementGuard(t *testing.T) {
	s := Spec{Name: "legacy", Kind: "http", Listen: "127.0.0.1:19191", Target: "127.0.0.1:16666", Enabled: true}
	if e := validateManagementPort(s, 16666); e == nil {
		t.Fatal("legacy root can target management")
	}
	s.Target = "127.0.0.1:19192"
	hop := Spec{Name: "hop", Kind: "tcp", Listen: s.Target, Target: "127.0.0.1:16666", Enabled: true}
	if e := validatePrivateManagementChains([]Spec{s, hop}, 16666); e == nil {
		t.Fatal("legacy root can chain to management")
	}
}
func TestSharedHTTPStopCancelsStreamWithoutStoppingSibling(t *testing.T) {
	canceled := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		close(canceled)
	}))
	defer up.Close()
	g := openTest(t)
	listen := freeAddress(t)
	a := sharedSpec(t, "stream", listen, "stream.example.test", strings.TrimPrefix(up.URL, "http://"), "")
	ws := websocketFixture(t)
	b := sharedSpec(t, "socket", listen, "socket.example.test", strings.TrimPrefix(ws.URL, "http://"), "")
	b.WebSocket = true
	b.WebSocketMaxSeconds = 10
	applyShared(t, g, owner, a, "stream-start")
	applyShared(t, g, owner, b, "socket-start")
	req, _ := http.NewRequest("GET", "http://"+listen+"/stream", nil)
	req.Host = a.HTTPHost
	client := &http.Client{Timeout: 3 * time.Second}
	res, e := client.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	c, reader, handshake := dialWebSocket(t, b, "http://"+b.HTTPHost, wsKey, b.HTTPHost)
	defer c.Close()
	if handshake.StatusCode != 101 {
		t.Fatal(handshake.Status)
	}
	a.Enabled = false
	applyShared(t, g, owner, a, "stream-stop")
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Error("stopped rule retained upstream stream")
	}
	c.Write([]byte{0x81, 0x82, 1, 2, 3, 4, 'h' ^ 1, 'i' ^ 2})
	header := make([]byte, 2)
	if _, e := io.ReadFull(reader, header); e != nil {
		t.Fatal("sibling socket closed", e)
	}
	data := make([]byte, int(header[1]&127))
	io.ReadFull(reader, data)
	if string(data) != "echo:hi" {
		t.Fatal(string(data))
	}
}

func TestSharedHTTPListenerFailureClosesActiveRequests(t *testing.T) {
	canceled := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		close(canceled)
	}))
	defer up.Close()
	g := openTest(t)
	s := sharedSpec(t, "stream", freeAddress(t), "stream.example.test", strings.TrimPrefix(up.URL, "http://"), "")
	applyShared(t, g, owner, s, "start")
	req, _ := http.NewRequest("GET", "http://"+s.Listen+"/", nil)
	req.Host = s.HTTPHost
	res, e := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	g.httpListeners[s.Listen].listener.Close()
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Error("failed listener retained active upstream")
	}
}

// Runtime-only source harness, using owned loopback sockets. Public private-v1
// deployment validation remains unchanged; this deliberately tests the matcher
// after admission, including a forged forwarded source on a valid Host/path.
func TestSharedHTTPSelectedSourceACL(t *testing.T) {
	g := openTest(t)
	var contacts atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { contacts.Add(1); io.WriteString(w, "ok") }))
	defer up.Close()
	listen := freeAddress(t)
	target := strings.TrimPrefix(up.URL, "http://")
	a := sharedSpec(t, "allowed", listen, "same.example.test", target, "")
	b := sharedSpec(t, "denied", listen, "same.example.test", target, "/restricted")
	for _, s := range []Spec{a, b} {
		s.Network = &NetworkPolicy{SourceCIDRs: []string{"127.0.0.1/32"}}
		if s.Name == b.Name {
			s.Network.SourceCIDRs = []string{"10.77.0.0/16"}
		}
		f, e := g.prepareForward(s)
		if e != nil {
			t.Fatal(e)
		}
		g.forwards[s.Name] = f
		g.state.Services = append(g.state.Services, s)
	}
	g.syncHTTPListenersLocked()
	req, _ := http.NewRequest("GET", "http://"+listen+"/restricted/x", nil)
	req.Host = b.HTTPHost
	req.Header.Set("X-Forwarded-For", "10.77.0.1")
	res, e := (&http.Client{Timeout: time.Second}).Do(req)
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if res.StatusCode != 403 || contacts.Load() != 0 {
		t.Fatal("selected source bypass or fallback", res.StatusCode, contacts.Load())
	}
	if code, body := sharedGet(t, a, "/public"); code != 200 || body != "ok" {
		t.Fatal(code, body)
	}
}
func TestSharedHTTPPersistenceAndUnknownPublication(t *testing.T) {
	for _, unknown := range []bool{false, true} {
		t.Run(map[bool]string{false: "restart", true: "unknown"}[unknown], func(t *testing.T) {
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
			defer up.Close()
			g := openTest(t)
			listen := freeAddress(t)
			target := strings.TrimPrefix(up.URL, "http://")
			a := sharedSpec(t, "alpha", listen, "a.example.test", target, "")
			b := sharedSpec(t, "beta", listen, "b.example.test", target, "")
			applyShared(t, g, owner, a, "alpha-create")
			if unknown {
				plan, e := g.Preview(owner, b)
				if e != nil {
					t.Fatal(e)
				}
				g.writer = &failingWriter{path: g.path, at: 2, after: true}
				if _, e = g.Execute(owner, plan.ID, "beta-create"); e == nil || e.Error() != "outcome_unknown" {
					t.Fatal(e)
				}
				if code, _ := sharedGet(t, b, "/"); code != 421 {
					t.Fatal("uncertain route published", code)
				}
				if code, _ := sharedGet(t, a, "/"); code != 200 {
					t.Fatal("previous routing lost", code)
				}
				return
			}
			applyShared(t, g, owner, b, "beta-create")
			a.Enabled = false
			applyShared(t, g, owner, a, "a-stop")
			path := g.path
			g.Close()
			fresh, e := Open(path)
			if e != nil {
				t.Fatal(e)
			}
			defer fresh.Close()
			if code, _ := sharedGet(t, a, "/"); code != 503 {
				t.Fatal("stopped reservation lost on restart", code)
			}
			if code, body := sharedGet(t, b, "/"); code != 200 || body != "ok" {
				t.Fatal("sibling not restored", code, body)
			}
		})
	}
}

func TestSharedHTTPConcurrentFailureAndStaging(t *testing.T) {
	for i := 0; i < 100; i++ {
		g := openTest(t)
		s := sharedSpec(t, "base", freeAddress(t), "a.example.test", "127.0.0.1:19090", "")
		f, e := g.prepareForward(s)
		if e != nil {
			t.Fatal(e)
		}
		g.forwards[s.Name] = f
		g.state.Services = []Spec{s}
		g.syncHTTPListenersLocked()
		closed := make(chan struct{})
		go func() { f.shared.listener.Close(); close(closed) }()
		s.Name = "staged"
		s.HTTPHost = "b.example.test:" + strings.Split(s.Listen, ":")[1]
		staged, e := g.prepareForward(s)
		<-closed
		if e == nil {
			staged.close()
		}
		g.Close()
	}
}

func TestSharedHTTPSingleRuleRejectDiagnosticsRemainCompatible(t *testing.T) {
	for _, business := range []bool{false, true} {
		t.Run(map[bool]string{false: "literal", true: "business"}[business], func(t *testing.T) {
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
			defer up.Close()
			g := openTest(t)
			s := sharedSpec(t, "one", freeAddress(t), "a.example.test", strings.TrimPrefix(up.URL, "http://"), "/app")
			want := 421
			if !business {
				s.HTTPHost = ""
				want = 400
			}
			applyShared(t, g, owner, s, "one-create")
			req, _ := http.NewRequest("GET", "http://"+s.Listen+"/app/x", nil)
			req.Host = "unknown.example.test:18080"
			res, e := (&http.Client{Timeout: time.Second}).Do(req)
			if e != nil {
				t.Fatal(e)
			}
			res.Body.Close()
			if res.StatusCode != want {
				t.Fatal("Host rejection changed", res.StatusCode, want)
			}
			if d := g.forwards[s.Name].httpDiagnostics(); d.Requests != 1 || d.Rejected != 1 {
				t.Fatal("single rule rejection not observed", d)
			}
		})
	}
}

func TestSharedHTTPFailedUpstreamNeverFallsBack(t *testing.T) {
	rootCalls := atomic.Int32{}
	rootUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { rootCalls.Add(1); io.WriteString(w, "root") }))
	defer rootUp.Close()
	leafUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "leaf") }))
	defer leafUp.Close()
	g := openTest(t)
	listen := freeAddress(t)
	root := sharedSpec(t, "root", listen, "same.example.test", strings.TrimPrefix(rootUp.URL, "http://"), "")
	leaf := sharedSpec(t, "leaf", listen, "same.example.test", strings.TrimPrefix(leafUp.URL, "http://"), "/app")
	applyShared(t, g, owner, root, "root-start")
	applyShared(t, g, owner, leaf, "leaf-start")
	leafUp.Close()
	if code, _ := sharedGet(t, root, "/app/x"); code != 502 || rootCalls.Load() != 0 {
		t.Fatal("failed selected target fell back", code, rootCalls.Load())
	}
	if code, _ := sharedGet(t, root, "/public"); code != 200 {
		t.Fatal("sibling failure", code)
	}
}
func TestSharedHTTPCycleChecksEverySharedEdge(t *testing.T) {
	a := sharedSpec(t, "a", "127.0.0.1:18080", "a.example.test", "127.0.0.1:18081", "")
	b := sharedSpec(t, "b", a.Listen, "b.example.test", "127.0.0.1:18082", "")
	c := Spec{Name: "cycle", Kind: "tcp", Listen: "127.0.0.1:18081", Target: a.Listen, Enabled: true}
	if e := validateServices([]Spec{a, b, c}); e == nil || e.Error() != "forward_cycle" {
		t.Fatal("shared adjacency cycle hidden", e)
	}
	c.Target = "127.0.0.1:19090"
	if e := validateServices([]Spec{a, b, c}); e != nil {
		t.Fatal("valid shared graph", e)
	}
	c.Listen = a.Listen
	if e := validateServices([]Spec{a, b, c}); e == nil || e.Error() != "listen_conflict" {
		t.Fatal("mixed transport listener accepted", e)
	}
}

func TestSharedHTTPStoppingWebSocketPreservesSiblingHTTPStream(t *testing.T) {
	next := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "before\n")
		w.(http.Flusher).Flush()
		select {
		case <-next:
			io.WriteString(w, "after\n")
			w.(http.Flusher).Flush()
		case <-r.Context().Done():
			return
		}
		<-r.Context().Done()
	}))
	defer up.Close()
	g := openTest(t)
	listen := freeAddress(t)
	a := sharedSpec(t, "stream", listen, "stream.example.test", strings.TrimPrefix(up.URL, "http://"), "")
	ws := websocketFixture(t)
	b := sharedSpec(t, "socket", listen, "socket.example.test", strings.TrimPrefix(ws.URL, "http://"), "")
	b.WebSocket = true
	b.WebSocketMaxSeconds = 10
	applyShared(t, g, owner, a, "stream-start")
	applyShared(t, g, owner, b, "socket-start")
	req, _ := http.NewRequest("GET", "http://"+listen+"/", nil)
	req.Host = a.HTTPHost
	res, e := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	first := make([]byte, 7)
	if _, e = io.ReadFull(res.Body, first); e != nil || string(first) != "before\n" {
		t.Fatal(string(first), e)
	}
	c, reader, handshake := dialWebSocket(t, b, "http://"+b.HTTPHost, wsKey, b.HTTPHost)
	defer c.Close()
	if handshake.StatusCode != 101 {
		t.Fatal(handshake.Status)
	}
	b.Enabled = false
	applyShared(t, g, owner, b, "socket-stop")
	c.SetReadDeadline(time.Now().Add(time.Second))
	if _, e = reader.ReadByte(); e == nil {
		t.Fatal("stopped websocket remained open")
	} else if timeout, ok := e.(net.Error); ok && timeout.Timeout() {
		t.Fatal("websocket close timed out")
	}
	close(next)
	after := make([]byte, 6)
	if _, e = io.ReadFull(res.Body, after); e != nil || string(after) != "after\n" {
		t.Fatal("sibling HTTP stream canceled", string(after), e)
	}
}
