package core

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// JSON keeps the first RED test on the public Spec boundary: older code silently
// drops these fields, which must fail validation/approval identity assertions.
func redirectSpec(t *testing.T, target string, status int, query string) Spec {
	t.Helper()
	u, e := url.Parse(target)
	if e != nil {
		t.Fatal(e)
	}
	// The loop guard compares port numbers alone, and a probe listener that has
	// just released the target's port can hand the same port to the next probe
	// (the callers draw the target with freeAddress right before this call):
	// draw a Listen whose port differs from the target's.
	s := Spec{Name: "redirect", Kind: "http", Enabled: false, Target: u.Host}
	for listen := freeAddress(t); ; listen = freeAddress(t) {
		if _, port, _ := net.SplitHostPort(listen); port != u.Port() {
			s.Listen = listen
			break
		}
	}
	return redirectFields(t, s, map[string]any{"httpAction": "redirect", "httpRedirectURL": target, "httpRedirectStatus": status, "httpRedirectQuery": query})
}
func redirectFields(t *testing.T, s Spec, fields map[string]any) Spec {
	t.Helper()
	raw, e := json.Marshal(s)
	if e != nil {
		t.Fatal(e)
	}
	var object map[string]any
	json.Unmarshal(raw, &object)
	for key, value := range fields {
		object[key] = value
	}
	raw, e = json.Marshal(object)
	if e != nil {
		t.Fatal(e)
	}
	if e = json.Unmarshal(raw, &s); e != nil {
		t.Fatal(e)
	}
	return s
}
func TestHTTPRedirectValidationAndSealedIdentity(t *testing.T) {
	good := redirectSpec(t, "http://127.0.0.1:19090/done?view=grid", 302, "drop")
	for _, status := range []int{301, 302, 303, 307, 308} {
		s := redirectFields(t, good, map[string]any{"httpRedirectStatus": status})
		if e := validate(s); e != nil {
			t.Fatal(status, e)
		}
	}
	raw, _ := json.Marshal(good)
	if !strings.Contains(string(raw), `"httpAction":"redirect"`) {
		t.Error("redirect action absent from sealed Spec")
	}
	for _, fields := range []map[string]any{
		{"httpAction": "other"}, {"httpRedirectStatus": 300}, {"httpRedirectStatus": 0}, {"httpRedirectQuery": "append"},
		{"httpRedirectQuery": "preserve"}, // no ambiguous merge with configured query
		{"httpRedirectURL": "//evil.example.test/path"},
		{"httpRedirectURL": "http://127.0.0.1:19091/done"},
		{"httpRedirectURL": "http://user:secret@127.0.0.1:19090/done"},
		{"httpRedirectURL": "http://127.0.0.1:19090/done#fragment"},
		{"httpRedirectURL": "http://127.0.0.1:19090/%2fsecret"},
		{"httpRedirectURL": "http://127.0.0.1:19090/%252fsecret"},
		{"httpRedirectURL": "http://127.0.0.1:19090/a/../secret"},
		{"httpRedirectURL": "http://127.0.0.1:19090/{host}"},
		{"httpRedirectURL": "http://127.0.0.1:19090/done\r\nX: yes"},
		{"httpRedirectURL": "javascript:alert(1)"},
		{"httpRedirectURL": "http://localhost:19090/done"},
		{"httpRedirectURL": "http://127.0.0.1:19090"},
		{"kind": "tcp"}, {"httpAction": "proxy"}, {"httpPreserveHost": true}, {"httpForwardHeaders": "socket-v1"},
		{"webSocket": true}, {"upstreamScheme": "https"}, {"tlsRootPEM": "public roots"},
	} {
		s := redirectFields(t, good, fields)
		if e := validate(s); e == nil {
			t.Errorf("invalid redirect accepted: %v", fields)
		}
	}
	other := redirectFields(t, good, map[string]any{"httpRedirectStatus": 307})
	if digest(other) == digest(good) {
		t.Error("redirect status absent from approval digest")
	}
}
func TestHTTPRedirectDoesNotDialUnavailableTarget(t *testing.T) {
	target := freeAddress(t)
	g := openRedirectTest(t)
	s := redirectSpec(t, "https://"+target+"/done", 302, "drop")
	s.Enabled = true
	applyShared(t, g, owner, s, "redirect-create")
	if g.forwards[s.Name].transport != nil {
		t.Fatal("redirect created outbound transport")
	}
	req, _ := http.NewRequest("GET", "http://"+s.Listen+"/start?token=private", nil)
	client := &http.Client{Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := client.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	if res.StatusCode != 302 || res.Header.Get("Location") != "https://"+target+"/done" {
		t.Fatal(res.Status, res.Header)
	}
	if body, _ := io.ReadAll(res.Body); len(body) != 0 || res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("unsafe redirect response", res.Header, string(body))
	}
}
func TestHTTPRedirectDropPreserveAndExplicitClientFollow(t *testing.T) {
	var contacts atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { contacts.Add(1); io.WriteString(w, r.URL.RequestURI()) }))
	defer up.Close()
	for _, query := range []string{"drop", "preserve"} {
		t.Run(query, func(t *testing.T) {
			g := openRedirectTest(t)
			s := redirectSpec(t, up.URL+"/fixed/%E4%B8%AD", 307, query)
			s.Enabled = true
			applyShared(t, g, owner, s, "redirect-create")
			if contacts.Load() != 0 {
				t.Fatal("approval contacted destination")
			}
			req, _ := http.NewRequest("GET", "http://"+s.Listen+"/original?next=https%3A%2F%2Fevil.invalid%2F&v=a%2Bb", nil)
			req.Header.Set("X-Forwarded-Host", "evil.invalid")
			client := &http.Client{Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			res, e := client.Do(req)
			if e != nil {
				t.Fatal(e)
			}
			res.Body.Close()
			want := up.URL + "/fixed/%E4%B8%AD"
			if query == "preserve" {
				want += "?" + req.URL.RawQuery
			}
			if res.StatusCode != 307 || res.Header.Get("Location") != want || contacts.Load() != 0 {
				t.Fatal(res.Status, res.Header, contacts.Load())
			}
			followed, e := http.Get(res.Header.Get("Location"))
			if e != nil {
				t.Fatal(e)
			}
			body, _ := io.ReadAll(followed.Body)
			followed.Body.Close()
			if !strings.HasPrefix(string(body), "/fixed/%E4%B8%AD") || contacts.Load() != 1 {
				t.Fatal(string(body), contacts.Load())
			}
			contacts.Store(0)
		})
	}
}

func TestHTTPRedirectRequestBoundaries(t *testing.T) {
	g := openRedirectTest(t)
	s := redirectSpec(t, "http://"+freeAddress(t)+"/fixed", 302, "preserve")
	s.Enabled = true
	applyShared(t, g, owner, s, "redirect-start")
	client := &http.Client{Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, tc := range []struct {
		method, path string
		upgrade      bool
		status       int
	}{
		{"POST", "/", false, 405}, {"PUT", "/", false, 405}, {"CONNECT", "/", false, 405},
		{"GET", "/", true, 501}, {"GET", "/%2fadmin", false, 400}, {"GET", "/a/../admin", false, 400},
		{"GET", "/?token=%0d%0aX-Injected%3Ayes", false, 400}, {"GET", "/?q=%ZZ", false, 400},
		{"GET", "/?q=" + strings.Repeat("x", 4097), false, 400},
	} {
		req, e := http.NewRequest(tc.method, "http://"+s.Listen+tc.path, strings.NewReader("synthetic-body"))
		if e != nil {
			t.Fatal(e)
		}
		if tc.upgrade {
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Upgrade", "websocket")
		}
		res, e := client.Do(req)
		if e != nil {
			t.Fatal(tc, e)
		}
		res.Body.Close()
		if res.StatusCode != tc.status || res.Header.Get("Location") != "" {
			t.Errorf("unsafe request accepted: %s %s status=%d", tc.method, tc.path, res.StatusCode)
		}
		if tc.status == 405 && res.Header.Get("Allow") != "GET, HEAD" {
			t.Error("missing allowed-method guidance")
		}
	}
	req, _ := http.NewRequest("HEAD", "http://"+s.Listen+"/ok?next=https%3A%2F%2Fevil.invalid", nil)
	res, e := client.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 302 || len(body) != 0 || !strings.HasPrefix(res.Header.Get("Location"), "http://"+s.Target+"/fixed?") {
		t.Fatal("HEAD fixed origin", res.Status, res.Header)
	}
	state, _ := g.Snapshot(owner)
	raw, _ := json.Marshal(state)
	if strings.Contains(string(raw), "evil.invalid") || strings.Contains(string(raw), "synthetic-body") {
		t.Fatal("request data leaked to state/diagnostics")
	}
}
func TestHTTPRedirectSafeReadSummary(t *testing.T) {
	s := redirectSpec(t, "http://127.0.0.1:19090/fixed?view=grid", 302, "drop")
	raw, _ := json.Marshal(SummarizeServices([]Spec{s}))
	if !strings.Contains(string(raw), `"httpAction":"redirect"`) || !strings.Contains(string(raw), `"httpRedirectStatus":302`) {
		t.Error("action absent from model/tool summary", string(raw))
	}
	if strings.Contains(string(raw), "view=grid") {
		t.Error("query values leaked to model/tool summary")
	}
}

func redirectRequest(t *testing.T, s Spec, path string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", "http://"+s.Listen+path, nil)
	if s.HTTPHost != "" {
		req.Host = s.HTTPHost
	}
	res, e := (&http.Client{Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	return res.StatusCode, res.Header.Get("Location")
}
func TestHTTPRedirectSharedStopRestartAndApproval(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "proxy") }))
	defer up.Close()
	g := openRedirectTest(t)
	listen := freeAddress(t)
	proxy := sharedSpec(t, "root", listen, "same.example.test", strings.TrimPrefix(up.URL, "http://"), "")
	redirect := redirectSpec(t, "http://"+freeAddress(t)+"/fixed", 302, "drop")
	redirect.Listen = listen
	redirect.HTTPHost = proxy.HTTPHost
	redirect.HTTPPathPrefix = "/app"
	redirect.Enabled = true
	applyShared(t, g, owner, proxy, "proxy-start")
	plan, e := g.Preview(owner, redirect)
	if e != nil {
		t.Fatal(e)
	}
	plan.After.HTTPRedirectURL = "http://evil.invalid/"
	plan.After.HTTPRedirectStatus = 308
	job, e := g.Execute(owner, plan.ID, "redirect-start")
	if e != nil || job.Status != "succeeded" {
		t.Fatal(job, e)
	}
	if status, location := redirectRequest(t, redirect, "/app/x?secret=synthetic"); status != 302 || location != redirect.HTTPRedirectURL {
		t.Fatal("caller mutated sealed plan", status, location)
	}
	changed := redirect
	changed.HTTPRedirectStatus = 307
	if _, e = g.Preview(owner, changed); e == nil || e.Error() != "http_request_policy_change_requires_restart" {
		t.Fatal("live redirect policy changed", e)
	}
	limited := Principal{Actor: "limited", Session: "limited", Role: "owner", Scoped: true, ServiceNames: map[string]bool{redirect.Name: true}}
	redirect.Enabled = false
	applyShared(t, g, limited, redirect, "redirect-stop")
	if status, _ := redirectRequest(t, redirect, "/app/x"); status != 503 {
		t.Fatal("stopped redirect fell back", status)
	}
	if status, body := sharedGet(t, proxy, "/public"); status != 200 || body != "proxy" {
		t.Fatal("sibling stopped", status, body)
	}
	path := g.path
	g.Close()
	fresh, e := OpenWithOptions(path, OpenOptions{ManagementHost: "console.example.test"})
	if e != nil {
		t.Fatal(e)
	}
	defer fresh.Close()
	if status, _ := redirectRequest(t, redirect, "/app/x"); status != 503 {
		t.Fatal("reservation lost on restart", status)
	}
	redirect.Enabled = true
	applyShared(t, fresh, owner, redirect, "redirect-again")
	if status, location := redirectRequest(t, redirect, "/app/x"); status != 302 || location != redirect.HTTPRedirectURL {
		t.Fatal("redirect not restored", status, location)
	}
}
func TestHTTPRedirectManagementCyclesAndUnknownSave(t *testing.T) {
	t.Run("guards", func(t *testing.T) {
		g := openRedirectTest(t)
		s := redirectSpec(t, "http://127.0.0.1:16666/private", 302, "drop")
		if _, e := g.Preview(owner, s); e == nil || e.Error() != "network_management_port_reserved" {
			t.Fatal("redirect exposes manager", e)
		}
		a := redirectSpec(t, "http://"+freeAddress(t)+"/fixed", 302, "drop")
		a.Name = "first"
		a.Enabled = true
		b := redirectSpec(t, "http://"+a.Listen+"/fixed", 302, "drop")
		b.Name = "second"
		b.Listen = a.Target
		b.Enabled = true
		applyShared(t, g, owner, a, "first-start")
		if _, e := g.Preview(owner, b); e == nil || e.Error() != "forward_cycle" {
			t.Fatal("known redirect loop accepted", e)
		}
	})
	t.Run("unknown", func(t *testing.T) {
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "old") }))
		defer up.Close()
		g := openRedirectTest(t)
		root := sharedSpec(t, "root", freeAddress(t), "proxy.example.test", strings.TrimPrefix(up.URL, "http://"), "")
		applyShared(t, g, owner, root, "old-start")
		s := redirectSpec(t, "http://"+freeAddress(t)+"/fixed", 302, "drop")
		s.Listen = root.Listen
		_, port, _ := net.SplitHostPort(s.Listen)
		s.HTTPHost = "redirect.example.test:" + port
		s.Enabled = true
		plan, e := g.Preview(owner, s)
		if e != nil {
			t.Fatal(e)
		}
		g.writer = &failingWriter{path: g.path, at: 2, after: true}
		if _, e = g.Execute(owner, plan.ID, "unknown-redirect"); e == nil || e.Error() != "outcome_unknown" {
			t.Fatal(e)
		}
		if status, _ := redirectRequest(t, s, "/"); status != 421 {
			t.Fatal("uncertain redirect published", status)
		}
		if status, body := sharedGet(t, root, "/"); status != 200 || body != "old" {
			t.Fatal("old routing changed", status, body)
		}
	})
}
func TestHTTPRedirectRejectsMeaninglessStripPolicy(t *testing.T) {
	s := redirectSpec(t, "http://127.0.0.1:19090/fixed", 302, "drop")
	s.HTTPPathPrefix = "/app"
	s.HTTPStripPrefix = true
	if e := validate(s); e == nil {
		t.Fatal("redirect silently ignored strip-prefix policy")
	}
}

func TestHTTPRedirectCannotUseManagementCookieHostAcrossPorts(t *testing.T) {
	g := openTest(t)
	s := redirectSpec(t, "http://127.0.0.1:19090/fixed", 302, "drop")
	if _, e := g.Preview(owner, s); e == nil || e.Error() != "redirect_management_host_reserved" {
		t.Fatal("cross-port management-cookie host accepted", e)
	}
}
func TestHTTPRedirectCredentialBearingRequestsDoNotReceiveLocation(t *testing.T) {
	g := openRedirectTest(t)
	s := redirectSpec(t, "http://"+freeAddress(t)+"/fixed", 302, "drop")
	s.Enabled = true
	applyShared(t, g, owner, s, "redirect-start")
	client := &http.Client{Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for name, value := range map[string]string{"Cookie": "happy_session=synthetic", "Authorization": "Bearer synthetic", "Proxy-Authorization": "Basic synthetic", "X-Happy-Session": "synthetic"} {
		req, _ := http.NewRequest("GET", "http://"+s.Listen+"/", nil)
		req.Header.Set(name, value)
		res, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		res.Body.Close()
		if res.StatusCode != 403 || res.Header.Get("Location") != "" {
			t.Error("credential-bearing client may follow redirect", name, res.StatusCode, res.Header.Get("Location"))
		}
	}
}
func TestHTTPRedirectSharedConnectProvidesAllowedMethods(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer up.Close()
	g := openRedirectTest(t)
	s := redirectSpec(t, "http://"+freeAddress(t)+"/fixed", 302, "drop")
	s.Enabled = true
	_, port, _ := net.SplitHostPort(s.Listen)
	s.HTTPHost = "redirect.example.test:" + port
	other := sharedSpec(t, "other", s.Listen, "other.example.test", strings.TrimPrefix(up.URL, "http://"), "")
	applyShared(t, g, owner, other, "other-start")
	applyShared(t, g, owner, s, "redirect-start")
	req, _ := http.NewRequest("CONNECT", "http://"+s.Listen, nil)
	req.Host = s.HTTPHost
	res, e := (&http.Client{Timeout: time.Second}).Do(req)
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if res.StatusCode != 405 || res.Header.Get("Allow") != "GET, HEAD" {
		t.Fatal("shared redirect method guidance missing", res.StatusCode, res.Header)
	}
}

// These credentialless core-only gateways have an explicit synthetic management
// cookie realm distinct from owned127.0.0.1 target fixtures. Real CLI derives the
// realm from its canonical management address and retains default127 denial.
func openRedirectTest(t *testing.T) *Gateway {
	t.Helper()
	g, e := OpenWithOptions(filepath.Join(t.TempDir(), "state.json"), OpenOptions{ManagementHost: "console.example.test"})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(g.Close)
	return g
}

func TestHTTPRedirectBodyCannotBeReplayedByAutomaticClient(t *testing.T) {
	g := openRedirectTest(t)
	s := redirectSpec(t, "http://"+freeAddress(t)+"/fixed", 307, "drop")
	s.Enabled = true
	applyShared(t, g, owner, s, "redirect-start")
	for _, method := range []string{"GET", "HEAD"} {
		req, _ := http.NewRequest(method, "http://"+s.Listen+"/", strings.NewReader("synthetic-body"))
		res, e := (&http.Client{Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
		if e != nil {
			t.Fatal(e)
		}
		res.Body.Close()
		if res.StatusCode != 400 || res.Header.Get("Location") != "" {
			t.Error("client may replay body", method, res.StatusCode)
		}
	}
}
func TestHTTPRedirectActiveRestoreAndRealmChangeFailsClosed(t *testing.T) {
	g := openRedirectTest(t)
	s := redirectSpec(t, "http://"+freeAddress(t)+"/fixed", 302, "drop")
	s.Enabled = true
	applyShared(t, g, owner, s, "redirect-start")
	path := g.path
	g.Close()
	fresh, e := OpenWithOptions(path, OpenOptions{ManagementHost: "console.example.test"})
	if e != nil {
		t.Fatal(e)
	}
	if status, location := redirectRequest(t, s, "/"); status != 302 || location != s.HTTPRedirectURL {
		t.Fatal("active redirect not restored", status, location)
	}
	fresh.Close()
	denied, e := Open(path)
	if e == nil {
		denied.Close()
		t.Fatal("realm change restored unsafe redirect")
	}
	if e.Error() != "redirect_management_host_reserved" {
		t.Fatal(e)
	}
}

func TestHTTPRedirectAutomaticCookieClientCannotLeak(t *testing.T) {
	var contacts atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		contacts.Add(1)
		if r.Header.Get("Cookie") != "" {
			t.Error("client cookie leaked")
		}
		io.WriteString(w, "target")
	}))
	defer up.Close()
	g := openRedirectTest(t)
	s := redirectSpec(t, up.URL+"/fixed", 307, "drop")
	s.Enabled = true
	applyShared(t, g, owner, s, "redirect-start")
	jar, _ := cookiejar.New(nil)
	origin, _ := url.Parse("http://" + s.Listen)
	jar.SetCookies(origin, []*http.Cookie{{Name: ManagementCookieName, Value: "synthetic", Path: "/"}})
	client := &http.Client{Timeout: time.Second, Jar: jar}
	res, e := client.Get(origin.String() + "/")
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if res.StatusCode != 403 || contacts.Load() != 0 {
		t.Fatal("automatic client followed credential-bearing request", res.StatusCode, contacts.Load())
	}
	for _, values := range [][]string{{""}, {"", "synthetic"}} {
		req, _ := http.NewRequest("GET", origin.String()+"/", nil)
		req.Header["Authorization"] = values
		reply, e := (&http.Client{Timeout: time.Second}).Do(req)
		if e != nil {
			t.Fatal(e)
		}
		reply.Body.Close()
		if reply.StatusCode != 403 || contacts.Load() != 0 {
			t.Fatal("empty/duplicate credential bypass", values, reply.StatusCode)
		}
	}
}
func TestHTTPRedirectSelectedPrivateSourceAndManagementChain(t *testing.T) {
	// Runtime-only owned loopback harness, never a public private-v1 deployment.
	g := openRedirectTest(t)
	var rootCalls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { rootCalls.Add(1); io.WriteString(w, "root") }))
	defer up.Close()
	root := sharedSpec(t, "root", freeAddress(t), "same.example.test", strings.TrimPrefix(up.URL, "http://"), "")
	redirect := redirectSpec(t, "http://"+freeAddress(t)+"/fixed", 302, "drop")
	redirect.Listen = root.Listen
	redirect.HTTPHost = root.HTTPHost
	redirect.HTTPPathPrefix = "/private"
	redirect.Enabled = true
	root.Network = &NetworkPolicy{SourceCIDRs: []string{"127.0.0.1/32"}}
	redirect.Network = &NetworkPolicy{SourceCIDRs: []string{"10.77.0.0/16"}}
	for _, s := range []Spec{root, redirect} {
		f, e := g.prepareForward(s)
		if e != nil {
			t.Fatal(e)
		}
		g.forwards[s.Name] = f
		g.state.Services = append(g.state.Services, s)
	}
	g.syncHTTPListenersLocked()
	if status, location := redirectRequest(t, redirect, "/private"); status != 403 || location != "" || rootCalls.Load() != 0 {
		t.Fatal("source denied redirect fell back", status, location, rootCalls.Load())
	}
	if status, body := sharedGet(t, root, "/public"); status != 200 || body != "root" {
		t.Fatal(status, body)
	}
	hop := Spec{Name: "hop", Kind: "tcp", Listen: redirect.Target, Target: "127.0.0.1:16666", Enabled: true}
	if e := validatePrivateManagementChains([]Spec{redirect, hop}, 16666); e == nil {
		t.Fatal("redirect manager intermediary accepted")
	}
}

func TestHTTPRedirectActualStatusResponses(t *testing.T) {
	for _, status := range []int{301, 302, 303, 307, 308} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			g := openRedirectTest(t)
			s := redirectSpec(t, "http://"+freeAddress(t)+"/fixed?q=?", status, "drop")
			s.Enabled = true
			applyShared(t, g, owner, s, "redirect-start")
			got, location := redirectRequest(t, s, "/")
			if got != status || location != s.HTTPRedirectURL {
				t.Fatal(got, location)
			}
		})
	}
}
