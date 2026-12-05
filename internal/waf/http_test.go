package waf

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestOwnedHTTPThroughActualCoraza(t *testing.T) {
	for _, mode := range []string{"enforce", "detect"} {
		t.Run(mode, func(t *testing.T) {
			p := policy()
			p.Mode = mode
			e, err := Compile(context.Background(), p)
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			var calls atomic.Int32
			var mu sync.Mutex
			var audits []Result
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Content-Type", "text/plain")
				if r.URL.Path == "/response" {
					w.Header().Set("Set-Cookie", "synthetic-cookie-secret")
					io.WriteString(w, "private-report-marker")
				} else {
					io.WriteString(w, "accepted")
				}
			})
			s := httptest.NewServer(e.Wrap(next, func(r Result) { mu.Lock(); defer mu.Unlock(); audits = append(audits, r) }))
			defer s.Close()
			for _, target := range []string{"/?q=1%20OR%201%3D1--", "/response"} {
				resp, err := http.Get(s.URL + target)
				if err != nil {
					t.Fatal(err)
				}
				raw, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				want := http.StatusForbidden
				if mode == "detect" {
					want = 200
				}
				if resp.StatusCode != want {
					t.Fatal("request bypassed actual engine", mode, target, resp.StatusCode)
				}
				if mode == "enforce" && (strings.Contains(string(raw), "private-report-marker") || resp.Header.Get("Set-Cookie") != "") {
					t.Fatal("blocked response leaked upstream content/cookie")
				}
			}
			wantCalls := int32(1)
			if mode == "detect" {
				wantCalls = 2
			}
			if calls.Load() != wantCalls {
				t.Fatal("WAF enforcement occurred after forwarding", calls.Load(), wantCalls)
			}
			mu.Lock()
			raw, _ := json.Marshal(audits)
			mu.Unlock()
			for _, secret := range []string{"private-report-marker", "synthetic-cookie-secret", "OR%201"} {
				if strings.Contains(string(raw), secret) {
					t.Fatal("audit leaked request/response material")
				}
			}
		})
	}
}
func TestHTTPBodyBudgetAndUpgradeDoNotReachUpstream(t *testing.T) {
	p := policy()
	p.Mode = "detect"
	p.MaxRequestBytes = 16
	e, err := Compile(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	var calls atomic.Int32
	s := httptest.NewServer(e.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); io.WriteString(w, "accepted") }), nil))
	defer s.Close()
	req, _ := http.NewRequest("POST", s.URL, strings.NewReader(strings.Repeat("a", 17)))
	req.Header.Set("Content-Type", "text/plain")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 413 {
		t.Fatal("detect request budget", resp.StatusCode)
	}
	req, _ = http.NewRequest("GET", s.URL, nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 415 || calls.Load() != 0 {
		t.Fatal("unsupported path reached upstream", resp.StatusCode, calls.Load())
	}
}
func TestHTTPEngineCloseCancelsOwnedUpstreamAndJoins(t *testing.T) {
	p := policy()
	e, err := Compile(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	entered, gone := make(chan struct{}), make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { close(entered); <-r.Context().Done(); close(gone) }))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)
	s := httptest.NewServer(e.Wrap(httputil.NewSingleHostReverseProxy(u), nil))
	defer s.Close()
	client := &http.Client{Timeout: 3 * time.Second}
	done := make(chan struct{})
	go func() {
		defer close(done)
		resp, _ := client.Get(s.URL)
		if resp != nil {
			resp.Body.Close()
		}
	}()
	<-entered
	closed := make(chan struct{})
	go func() { e.Close(); close(closed) }()
	for _, ch := range []<-chan struct{}{gone, closed, done} {
		select {
		case <-ch:
		case <-time.After(time.Second):
			t.Fatal("owned HTTP cancellation was not joined")
		}
	}
}
