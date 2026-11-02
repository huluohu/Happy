package core

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestHTTPProxyFixedTargetAndManagementCookieIsolation(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Cookie"), "happy_session") || strings.Contains(r.Header.Get("Cookie"), "happy-login-intent") || r.Header.Get("X-Happy-Session") != "" {
			t.Error("management credential reached upstream")
		}
		if !strings.Contains(r.Header.Get("Cookie"), "album=ok") {
			t.Error("application cookie lost")
		}
		http.SetCookie(w, &http.Cookie{Name: "happy_session", Value: "evil", Path: "/"})
		http.SetCookie(w, &http.Cookie{Name: "happy-login-intent", Value: "evil", Path: "/"})
		http.SetCookie(w, &http.Cookie{Name: "album", Value: "yes", Path: "/"})
		w.Header().Set("X-Upstream", "real")
		io.WriteString(w, r.Method+" "+r.URL.RequestURI())
	}))
	defer up.Close()
	g := openTest(t)
	s := Spec{Kind: "http", Name: "photos", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true}
	p, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, p.ID, "http-key"); e != nil {
		t.Fatal(e)
	}
	client := &http.Client{Timeout: time.Second}
	req, _ := http.NewRequest("GET", "http://"+s.Listen+"/album?x=1", nil)
	req.Header.Set("Cookie", "happy_session=secret; happy-login-intent=private; album=ok")
	req.Header.Set("X-Happy-Session", "private-context")
	res, e := client.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || string(b) != "GET /album?x=1" || res.Header.Get("X-Upstream") != "real" {
		t.Fatal(res, string(b))
	}
	for _, c := range res.Cookies() {
		if c.Name == "happy_session" || c.Name == "happy-login-intent" {
			t.Fatal("reserved response cookie accepted")
		}
	}
	for _, line := range []string{"GET http://169.254.169.254/latest HTTP/1.1\r\nHost: " + s.Listen + "\r\n\r\n", "CONNECT 127.0.0.1:80 HTTP/1.1\r\nHost: " + s.Listen + "\r\n\r\n"} {
		c, e := net.DialTimeout("tcp", s.Listen, time.Second)
		if e != nil {
			t.Fatal(e)
		}
		c.SetDeadline(time.Now().Add(time.Second))
		io.WriteString(c, line)
		b := make([]byte, 64)
		n, _ := c.Read(b)
		c.Close()
		if !strings.Contains(string(b[:n]), "400") && !strings.Contains(string(b[:n]), "405") {
			t.Fatal(string(b[:n]))
		}
	}
}
func TestHTTPProxyRestartsAndProtocolChangeRequiresNewPort(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "persistent-http") }))
	defer up.Close()
	path := filepath.Join(t.TempDir(), "state.json")
	g, _ := Open(path)
	s := Spec{Kind: "http", Name: "web", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true}
	p, _ := g.Preview(owner, s)
	g.Execute(owner, p.ID, "persist-http")
	g.Close()
	g, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	res, e := http.Get("http://" + s.Listen)
	if e != nil {
		t.Fatal(e)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if string(b) != "persistent-http" {
		t.Fatal(string(b))
	}
	s.Kind = "tcp"
	_, e = g.Preview(owner, s)
	code(t, e, "protocol_change_requires_new_port")
}
func TestConcurrentPlansHaveExactlyOneWinner(t *testing.T) {
	g := openTest(t)
	s := spec(t)
	a, _ := g.Preview(owner, s)
	s.Name = "other"
	s.Listen = freeAddress(t)
	b, _ := g.Preview(owner, s)
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for i, p := range []Plan{a, b} {
		wg.Add(1)
		go func(i int, p Plan) {
			defer wg.Done()
			_, e := g.Execute(owner, p.ID, []string{"first", "second"}[i])
			results <- e
		}(i, p)
	}
	wg.Wait()
	close(results)
	wins := 0
	for e := range results {
		if e == nil {
			wins++
		} else {
			code(t, e, "config_conflict")
		}
	}
	state, _ := g.Snapshot(owner)
	if wins != 1 || state.Version != 1 || len(state.Services) != 1 {
		encoded, _ := json.Marshal(state)
		t.Fatal(wins, string(encoded))
	}
}

func TestForwardCyclesAreRejectedBeforeApproval(t *testing.T) {
	g := openTest(t)
	a := spec(t)
	p, _ := g.Preview(owner, a)
	g.Execute(owner, p.ID, "cycle-a")
	b := Spec{Name: "second", Listen: freeAddress(t), Target: a.Listen, Enabled: true}
	p, _ = g.Preview(owner, b)
	g.Execute(owner, p.ID, "cycle-b")
	a.Target = b.Listen
	_, e := g.Preview(owner, a)
	code(t, e, "forward_cycle")
}
