package core

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestHTTPPathRuleValidationAndMapping(t *testing.T) {
	for _, prefix := range []string{"/app", "/", "/应用", "/two/parts"} {
		s := Spec{Name: "web", Kind: "http", Listen: "127.0.0.1:18080", Target: "127.0.0.1:19090", HTTPPathPrefix: prefix}
		if e := validate(s); e != nil {
			t.Fatal(prefix, e)
		}
		s.Kind = "tcp"
		if e := validate(s); e == nil {
			t.Fatal("TCP rule accepted")
		}
	}
	for _, prefix := range []string{"app", "//app", "/app/", "/a/../b", "/a/./b", "/app?x", "/app#x", "/a%2fb", "/a\\b", "/a b", "/a\x00b", strings.Repeat("a", 257)} {
		if e := validateHTTPPath(Spec{Kind: "http", HTTPPathPrefix: prefix}); e == nil {
			t.Errorf("invalid prefix %q", prefix)
		}
	}
	if e := validateHTTPPath(Spec{Kind: "http", HTTPStripPrefix: true}); e == nil {
		t.Fatal("strip with no rule")
	}
	for _, tc := range []struct {
		raw, prefix string
		strip       bool
		want        string
		status      int
	}{
		{"/app", "/app", true, "/", 0}, {"/app/leaf?q=a%2Bb&x=2", "/app", true, "/leaf?q=a%2Bb&x=2", 0},
		{"/app/leaf", "/app", false, "/app/leaf", 0}, {"/application", "/app", true, "", 404},
		{"/应用/文档", "/应用", true, "/文档", 0}, {"/app/%E6%96%87%E6%A1%A3", "/app", true, "/文档", 0},
		{"/app/%2Fadmin", "/app", true, "", 400}, {"/app/%252e%252e/admin", "/app", true, "", 400},
		{"/app/../admin", "/app", true, "", 400}, {"/app/%2e%2e/admin", "/app", true, "", 400},
		{"/app//admin", "/app", true, "", 400}, {"/app/%5cadmin", "/app", true, "", 400},
		{"/app/%00bad", "/app", true, "", 400}, {"/any", "/", true, "/any", 0},
		{"/app/%252e%252e", "", false, "/app/%2e%2e", 0},
	} {
		u, e := url.ParseRequestURI(tc.raw)
		if e != nil {
			t.Fatal(e)
		}
		got, status := proxyPath(u, tc.prefix, tc.strip)
		if status != tc.status {
			t.Errorf("%s: status %d want %d", tc.raw, status, tc.status)
			continue
		}
		if status == 0 {
			wantPath, wantQuery, _ := strings.Cut(tc.want, "?")
			if got != wantPath || u.RawQuery != wantQuery {
				t.Errorf("%s got %q?%s", tc.raw, got, u.RawQuery)
			}
		}
	}
}

func TestHTTPPathApprovalPersistenceAndScopedObservations(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, r.URL.Path) }))
	defer upstream.Close()
	path := filepath.Join(t.TempDir(), "state.json")
	g, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { g.Close() }()
	s := Spec{Name: "web", Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(upstream.URL, "http://"), Enabled: true, HTTPPathPrefix: "/app", HTTPStripPrefix: true}
	plan, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if plan.After.HTTPPathPrefix != "/app" || plan.Digest != digest(s) {
		t.Fatal("rule not bound", plan)
	}
	if e = g.Cancel(owner, plan.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, plan.ID, "cancelled-rule"); e == nil {
		t.Fatal("cancelled rule executed")
	}
	plan, e = g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	job, e := g.Execute(owner, plan.ID, "path-create")
	if e != nil {
		t.Fatal(e)
	}
	repeat, e := g.Execute(owner, plan.ID, "path-create")
	if e != nil || repeat.ID != job.ID {
		t.Fatal("duplicate job", e)
	}
	r, e := http.Get("http://" + s.Listen + "/app/one?secret=not-observed")
	if e != nil {
		t.Fatal(e)
	}
	io.Copy(io.Discard, r.Body)
	r.Body.Close()
	snapshot, e := g.Snapshot(owner)
	if e != nil {
		t.Fatal(e)
	}
	if snapshot.HTTPDiagnostics[s.Name].Responses != 1 {
		t.Fatal(snapshot.HTTPDiagnostics)
	}
	b, _ := json.Marshal(snapshot.HTTPDiagnostics)
	if strings.Contains(string(b), "secret") || strings.Contains(string(b), "one") {
		t.Fatal("request leaked", string(b))
	}
	denied, e := g.Snapshot(Principal{Actor: "viewer", Session: "scope", Role: "viewer", ServiceNames: map[string]bool{"other": true}})
	if e != nil {
		t.Fatal(e)
	}
	if len(denied.HTTPDiagnostics) != 0 {
		t.Fatal("diagnostic scope leaked", denied.HTTPDiagnostics)
	}
	copy := s
	copy.HTTPPathPrefix = "/other"
	_, e = g.Preview(owner, copy)
	code(t, e, "http_path_change_requires_restart")
	copy.Listen = freeAddress(t)
	_, e = g.Preview(owner, copy)
	code(t, e, "http_path_change_requires_restart")
	s.Enabled = false
	stop, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, stop.ID, "path-stop"); e != nil {
		t.Fatal(e)
	}
	snapshot, e = g.Snapshot(owner)
	if e != nil || len(snapshot.HTTPDiagnostics) != 0 {
		t.Fatal("stopped stats survived", e, snapshot.HTTPDiagnostics)
	}
	g.Close()
	g, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	snapshot, e = g.Snapshot(owner)
	if e != nil || snapshot.Services[0].HTTPPathPrefix != "/app" || !snapshot.Services[0].HTTPStripPrefix || len(snapshot.HTTPDiagnostics) != 0 {
		t.Fatal("persistence", e, snapshot.Services, snapshot.HTTPDiagnostics)
	}
	s.Enabled = true
	plan, e = g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, plan.ID, "path-resume"); e != nil {
		t.Fatal(e)
	}
	snapshot, e = g.Snapshot(owner)
	if e != nil || snapshot.HTTPDiagnostics[s.Name].Code != "no_traffic" {
		t.Fatal("runtime should reset", e, snapshot.HTTPDiagnostics)
	}
}

func TestHTTPPathRuleRealTrafficAndPassiveDiagnostics(t *testing.T) {
	var contacts atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { contacts.Add(1); io.WriteString(w, r.URL.RequestURI()) }))
	defer upstream.Close()
	f, e := newForward(Spec{Name: "web", Kind: "http", Listen: "127.0.0.1:0", Target: strings.TrimPrefix(upstream.URL, "http://"), HTTPPathPrefix: "/app", HTTPStripPrefix: true}, make(chan struct{}, 8))
	if e != nil {
		t.Fatal(e)
	}
	defer f.close()
	f.start()
	if d := f.httpDiagnostics(); d.Requests != 0 || d.Code != "no_traffic" {
		t.Fatal(d)
	}
	initial, _ := json.Marshal(f.httpDiagnostics())
	if strings.Contains(string(initial), `"at"`) {
		t.Fatal("no-traffic exposed an invented observation time", string(initial))
	}
	client := &http.Client{Timeout: time.Second}
	for _, tc := range []struct {
		path   string
		status int
		body   string
	}{{"/app/leaf?q=a%2Bb", 200, "/leaf?q=a%2Bb"}, {"/application", 404, "path_not_matched\n"}, {"/app/%2fadmin", 400, "invalid_proxy_path\n"}} {
		r, e := client.Get("http://" + f.address() + tc.path)
		if e != nil {
			t.Fatal(e)
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if r.StatusCode != tc.status || string(b) != tc.body {
			t.Fatalf("%s: %d %q", tc.path, r.StatusCode, b)
		}
	}
	if contacts.Load() != 1 {
		t.Fatal("denied path reached upstream", contacts.Load())
	}
	d := f.httpDiagnostics()
	if d.Requests != 3 || d.Responses != 1 || d.Rejected != 2 || d.Failures != 0 || d.Code != "invalid_proxy_path" || d.At.IsZero() {
		t.Fatal(d)
	}
	upstream.Close()
	r, e := client.Get("http://" + f.address() + "/app/retry?secret=must-not-be-recorded")
	if e != nil {
		t.Fatal(e)
	}
	io.Copy(io.Discard, r.Body)
	r.Body.Close()
	d = f.httpDiagnostics()
	if r.StatusCode != 502 || d.Failures != 1 || d.Code != "upstream_unavailable" {
		t.Fatal(r.StatusCode, d)
	}
}

func TestHTTPPathRuleAppliesBeforeWebSocketUpgrade(t *testing.T) {
	ws := websocketFixture(t)
	paths := make(chan string, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { paths <- r.URL.Path; ws.Config.Handler.ServeHTTP(w, r) }))
	defer up.Close()
	s := Spec{Name: "ws-path", Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://"), HTTPPathPrefix: "/socket", HTTPStripPrefix: true, WebSocket: true, WebSocketMaxSeconds: 10}
	f, e := newForward(s, make(chan struct{}, 8))
	if e != nil {
		t.Fatal(e)
	}
	defer f.close()
	f.start()
	c, b, res := dialWebSocket(t, s, "http://"+s.Listen, wsKey)
	defer c.Close()
	if res.StatusCode != 101 {
		t.Fatal(res.Status)
	}
	if path := <-paths; path != "/" {
		t.Fatal("upgrade bypassed stripping", path)
	}
	c.Write([]byte{0x81, 0x82, 1, 2, 3, 4, 'h' ^ 1, 'i' ^ 2})
	header := make([]byte, 2)
	if _, e = io.ReadFull(b, header); e != nil {
		t.Fatal(e)
	}
	body := make([]byte, int(header[1]&127))
	if _, e = io.ReadFull(b, body); e != nil || string(body) != "echo:hi" {
		t.Fatal(e, string(body))
	}
}
