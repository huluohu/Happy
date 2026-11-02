package core

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func businessHostSpec() Spec {
	return Spec{Name: "host-web", Kind: "http", Listen: "127.0.0.1:18080", Target: "127.0.0.1:19090", HTTPHost: "photos.example.test:18080"}
}
func TestHTTPBusinessHostPolicy(t *testing.T) {
	s := businessHostSpec()
	for _, host := range []string{"photos.example.test:18080", "xn--fiqs8s.example:18080", "photos.local:18080", "*.example.test:18080"} {
		s.HTTPHost = host
		if e := validate(s); e != nil {
			t.Fatal(host, e)
		}
	}
	for _, host := range []string{"photos.example.test", "photos.example.test:80", "photos.example.test:018080", "Photos.example.test:18080", "127.0.0.1:18080", "localhost:18080", "photos.localhost:18080", "photos.example.test.:18080", "*.*.example.test:18080", "http://photos.test:18080", "user@photos.test:18080", "a..test:18080", "-a.test:18080", "a-.test:18080", "a_%41.test:18080", "照片.test:18080", "photos.test:18080/", "photos.test:18080\r\nX-Real-IP: x"} {
		s.HTTPHost = host
		if e := validate(s); e == nil {
			t.Errorf("invalid business Host accepted: %q", host)
		}
	}
	s = businessHostSpec()
	s.Network = &NetworkPolicy{Mode: "private-v1", SourceCIDRs: []string{"10.77.0.3/32"}, TargetCIDR: "127.0.0.1/32", HTTPAuthority: "127.0.0.1:18080"}
	s.Listen = "10.77.0.2:18080"
	if e := validate(s); e == nil {
		t.Fatal("conflicting domain/literal authorities accepted")
	}
	for _, kind := range []string{"tcp", "udp", "static", "ddns"} {
		s = businessHostSpec()
		s.Kind = kind
		if e := validate(s); e == nil {
			t.Fatal("nonHTTP Host", kind)
		}
	}
	s = businessHostSpec()
	s.HTTPHost = ""
	s.HTTPForwardHeaders = "trusted-chain"
	if e := validate(s); e == nil {
		t.Fatal("unbounded trusted headers accepted")
	}
	s.HTTPForwardHeaders = "socket-v1"
	if e := validate(s); e != nil {
		t.Fatal(e)
	}
}

func TestHTTPBusinessHostRealTrafficAndHeaders(t *testing.T) {
	for _, mode := range []string{"", "strip", "socket-v1"} {
		t.Run("mode="+mode, func(t *testing.T) {
			type observed struct {
				Host, Path string
				Headers    http.Header
			}
			capture := make(chan observed, 4)
			var contacts atomic.Int32
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				contacts.Add(1)
				capture <- observed{r.Host, r.URL.RequestURI(), r.Header.Clone()}
				io.WriteString(w, "fixture")
			}))
			defer up.Close()
			s := businessHostSpec()
			s.Listen = freeAddress(t)
			_, port, _ := net.SplitHostPort(s.Listen)
			s.HTTPHost = "photos.example.test:" + port
			s.Target = strings.TrimPrefix(up.URL, "http://")
			s.HTTPPathPrefix = "/app"
			s.HTTPStripPrefix = true
			s.HTTPForwardHeaders = mode
			s.HTTPPreserveHost = true
			f, e := newForward(s, make(chan struct{}, 8))
			if e != nil {
				t.Fatal(e)
			}
			defer f.close()
			f.start()
			client := &http.Client{Timeout: time.Second}
			r, _ := http.NewRequest("GET", "http://"+s.Listen+"/app/photo?size=1", nil)
			r.Host = strings.ToUpper(s.HTTPHost)
			spoof := []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Port", "X-Forwarded-Server", "X-Real-IP", "X-Original-URL", "X-Rewrite-URL", "X-Original-Host", "X-Original-Proto", "Client-IP", "X-Client-IP", "True-Client-IP", "CF-Connecting-IP", "Fastly-Client-IP", "X-Envoy-External-Address"}
			for _, key := range spoof {
				r.Header.Set(key, "untrusted-injected")
			}
			r.Header.Set("Cookie", "happy_session=secret; album=allowed")
			r.Header.Set("X-Happy-Session", "secret")
			res, e := client.Do(r)
			if e != nil {
				t.Fatal(e)
			}
			io.Copy(io.Discard, res.Body)
			res.Body.Close()
			if res.StatusCode != 200 {
				t.Fatal(res.Status)
			}
			got := <-capture
			if got.Host != s.HTTPHost || got.Path != "/photo?size=1" || got.Headers.Get("Cookie") != "album=allowed" || got.Headers.Get("X-Happy-Session") != "" {
				t.Fatal(got)
			}
			for _, key := range spoof {
				want := ""
				if mode == "socket-v1" {
					switch key {
					case "X-Forwarded-For":
						want = "127.0.0.1"
					case "X-Forwarded-Host":
						want = s.HTTPHost
					case "X-Forwarded-Proto":
						want = "http"
					}
				}
				if value := got.Headers.Get(key); value != want {
					t.Errorf("%s got %q want %q", key, value, want)
				}
			}
			for _, host := range []string{"unknown.example.test:" + port, "photos.example.test:18001", s.Listen} {
				r, _ = http.NewRequest("GET", "http://"+s.Listen+"/app/photo", nil)
				r.Host = host
				r.Header.Set("X-Forwarded-Host", s.HTTPHost)
				res, e = client.Do(r)
				if e != nil {
					t.Fatal(e)
				}
				io.Copy(io.Discard, res.Body)
				res.Body.Close()
				if res.StatusCode != 421 {
					t.Fatal("wrong Host", host, res.Status)
				}
			}
			if contacts.Load() != 1 {
				t.Fatal("denied Host contacted target", contacts.Load())
			}
			c, e := net.DialTimeout("tcp4", s.Listen, time.Second)
			if e != nil {
				t.Fatal(e)
			}
			c.SetDeadline(time.Now().Add(time.Second))
			fmt.Fprintf(c, "GET /app/photo HTTP/1.1\r\nHost: %s\r\nHost: %s\r\nConnection: close\r\n\r\n", s.HTTPHost, s.Listen)
			raw, _ := io.ReadAll(c)
			c.Close()
			if !strings.Contains(string(raw), "400") || contacts.Load() != 1 {
				t.Fatal("duplicate Host forwarded", string(raw))
			}
		})
	}
}

func TestHTTPBusinessHostManagementAndLifecycle(t *testing.T) {
	g := openTest(t)
	s := businessHostSpec()
	s.Target = "127.0.0.1:16666"
	if _, e := g.Preview(owner, s); e == nil {
		t.Fatal("domain reached management target")
	}
	s.Target = "127.0.0.1:19090"
	s.Enabled = true
	bridge := Spec{Name: "bridge", Listen: "127.0.0.1:19090", Target: "127.0.0.1:16666", Enabled: true}
	if e := validatePrivateManagementChains([]Spec{s, bridge}, 16666); e == nil {
		t.Fatal("domain management chain allowed")
	}
	s.Enabled = false
	plan, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if plan.After.HTTPHost != s.HTTPHost || plan.Digest != digest(s) {
		t.Fatal("Host not sealed")
	}
	if _, e = g.Execute(owner, plan.ID, "host-save"); e != nil {
		t.Fatal(e)
	}
	summary := SummarizeServices([]Spec{s})[0]
	if summary.HTTPHost != s.HTTPHost {
		t.Fatal("summary lost Host")
	}
	g.state.Services[0].Enabled = true
	changed := s
	changed.Enabled = true
	changed.Listen = freeAddress(t)
	_, port, _ := net.SplitHostPort(changed.Listen)
	changed.HTTPHost = "other.example.test:" + port
	if _, e = g.Preview(owner, changed); e == nil || e.Error() != "http_request_policy_change_requires_restart" {
		t.Fatal("live rebind changed policy", e)
	}
	g.state.Services[0].Enabled = false
	path := g.path
	g.Close()
	reopened, e := OpenWithOptions(path, OpenOptions{ManagementPort: 19090})
	if e == nil {
		reopened.Close()
		t.Fatal("startup accepted domain management target")
	}
	path = filepath.Join(t.TempDir(), "state.json")
	g, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	s.HTTPForwardHeaders = "socket-v1"
	s.HTTPPreserveHost = true
	plan, e = g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, plan.ID, "host-persist"); e != nil {
		t.Fatal(e)
	}
	g.Close()
	g, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	state, e := g.Snapshot(owner)
	if e != nil || state.Services[0].HTTPHost != s.HTTPHost || !state.Services[0].HTTPPreserveHost || state.Services[0].HTTPForwardHeaders != "socket-v1" {
		t.Fatal("policy persistence", e, state.Services)
	}
	b, _ := json.Marshal(SummarizeServices(state.Services))
	if !strings.Contains(string(b), `"httpForwardHeaders":"socket-v1"`) {
		t.Fatal("summary policy lost", string(b))
	}
}

func TestHTTPBusinessHostDefaultUpstreamHostAndWebSocket(t *testing.T) {
	var contacts atomic.Int32
	ws := websocketFixture(t)
	seen := make(chan string, 4)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		contacts.Add(1)
		seen <- r.Host
		if r.Header.Get("Upgrade") != "" {
			ws.Config.Handler.ServeHTTP(w, r)
			return
		}
		io.WriteString(w, "fixture")
	}))
	defer up.Close()
	s := businessHostSpec()
	s.Listen = freeAddress(t)
	_, port, _ := net.SplitHostPort(s.Listen)
	s.HTTPHost = "photos.example.test:" + port
	s.Target = strings.TrimPrefix(up.URL, "http://")
	s.WebSocket = true
	s.WebSocketMaxSeconds = 10
	f, e := newForward(s, make(chan struct{}, 8))
	if e != nil {
		t.Fatal(e)
	}
	defer f.close()
	f.start()
	r, _ := http.NewRequest("GET", "http://"+s.Listen+"/", nil)
	r.Host = s.HTTPHost
	res, e := (&http.Client{Timeout: time.Second}).Do(r)
	if e != nil {
		t.Fatal(e)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
	if host := <-seen; host != s.Target {
		t.Fatal("default Host became domain", host)
	}
	for _, origin := range []string{"http://wrong.test:" + port, "https://" + s.HTTPHost, "http://" + strings.ToUpper(s.HTTPHost)} {
		c, _, response := dialWebSocket(t, s, origin, wsKey, s.HTTPHost)
		c.Close()
		if response.StatusCode != 403 {
			t.Fatal("bad Origin allowed", origin, response.Status)
		}
	}
	if contacts.Load() != 1 {
		t.Fatal("rejected origin contacted target")
	}
	c, b, response := dialWebSocket(t, s, "http://"+s.HTTPHost, wsKey, strings.ToUpper(s.HTTPHost))
	defer c.Close()
	if response.StatusCode != 101 {
		t.Fatal(response.Status)
	}
	if host := <-seen; host != s.Target {
		t.Fatal("default upgrade Host", host)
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

func TestHTTPBusinessHostSourceAdmissionUsesValidHostAndPath(t *testing.T) {
	for _, allowed := range []bool{false, true} {
		t.Run(fmt.Sprint(allowed), func(t *testing.T) {
			var contacts atomic.Int32
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { contacts.Add(1); io.WriteString(w, r.URL.Path) }))
			defer up.Close()
			s := businessHostSpec()
			s.Listen = freeAddress(t)
			_, port, _ := net.SplitHostPort(s.Listen)
			s.HTTPHost = "photos.example.test:" + port
			s.Target = strings.TrimPrefix(up.URL, "http://")
			s.HTTPPathPrefix = "/app"
			s.HTTPStripPrefix = true
			source := "10.77.0.3/32"
			if allowed {
				source = "127.0.0.1/32"
			}
			// Test-owned loopback runtime harness, never an accepted private deployment.
			s.Network = &NetworkPolicy{Mode: "private-v1", SourceCIDRs: []string{source}, TargetCIDR: "127.0.0.1/32"}
			f, e := newForward(s, make(chan struct{}, 8))
			if e != nil {
				t.Fatal(e)
			}
			defer f.close()
			f.start()
			r, _ := http.NewRequest("GET", "http://"+s.Listen+"/app/fixture", nil)
			r.Host = s.HTTPHost
			r.Header.Set("X-Forwarded-For", "10.77.0.3")
			r.Header.Set("X-Real-IP", "10.77.0.3")
			response, e := (&http.Client{Timeout: time.Second}).Do(r)
			if !allowed {
				if e == nil {
					response.Body.Close()
					t.Fatal("valid Host/path bypassed denied socket source")
				}
				if contacts.Load() != 0 {
					t.Fatal("denied source contacted target")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			body, _ := io.ReadAll(response.Body)
			response.Body.Close()
			if response.StatusCode != 200 || string(body) != "/fixture" || contacts.Load() != 1 {
				t.Fatal("positive control Host/path invalid", response.Status, string(body), contacts.Load())
			}
		})
	}
}
