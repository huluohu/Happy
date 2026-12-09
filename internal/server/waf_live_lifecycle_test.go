package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/waf"
)

// Exercise a harmless owner-defined canary through two independent loopback
// listeners. This test makes no request to external services.
func TestWAFHTTPSOwnerReloadAndRollbackLeavesSiblingLive(t *testing.T) {
	base := enrolledFixture(t)
	control := httptest.NewUnstartedServer(nil)
	management, err := NewWithOrigin(base.gateway, "unused-test-token", "https://"+control.Listener.Addr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	control.Config.Handler = management
	control.StartTLS()
	defer control.Close()
	cli := control.Client()
	cli.Timeout = 3 * time.Second
	var owner *http.Cookie
	call := func(method, path string, payload, result any, want int) []*http.Cookie {
		t.Helper()
		var raw []byte
		if payload != nil {
			var e error
			raw, e = json.Marshal(payload)
			if e != nil {
				t.Fatal(e)
			}
		}
		req, e := http.NewRequest(method, control.URL+path, bytes.NewReader(raw))
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Origin", control.URL)
		if raw != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if owner != nil {
			req.AddCookie(owner)
		}
		resp, e := cli.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			t.Fatalf("%s %s: got %d, want %d: %s", method, path, resp.StatusCode, want, b)
		}
		if result != nil {
			if e = json.NewDecoder(resp.Body).Decode(result); e != nil {
				t.Fatal(e)
			}
		}
		return resp.Cookies()
	}
	intent := call("GET", "/api/auth/mode", nil, nil, 200)
	if len(intent) != 1 {
		t.Fatalf("missing login intent: %d", len(intent))
	}
	owner = intent[0]
	cookies := call("POST", "/api/login", map[string]string{"username": "fixture-owner", "password": "synthetic enrolled server fixture"}, nil, 200)
	if len(cookies) != 1 || !cookies[0].Secure {
		t.Fatal("missing secure owner cookie")
	}
	owner = cookies[0]
	setup := func(name string) (string, *atomic.Int32) {
		t.Helper()
		calls := new(atomic.Int32)
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, name)
		}))
		t.Cleanup(upstream.Close)
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		addr := l.Addr().String()
		l.Close()
		var p core.Plan
		call("POST", "/api/preview", core.Spec{Name: name, Kind: "http", Listen: addr, Target: strings.TrimPrefix(upstream.URL, "http://"), Enabled: true}, &p, 200)
		call("POST", "/api/execute", map[string]any{"planId": p.ID, "key": "seed-" + name, "confirm": true}, nil, 200)
		return addr, calls
	}
	const service = "waf-reload-protected"
	addr, calls := setup(service)
	sibling, siblingCalls := setup("waf-reload-sibling")
	fetch := func(a, marker string, want int, wantBody string) {
		t.Helper()
		req, e := http.NewRequest("GET", "http://"+a+"/", nil)
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("X-Fixture-Canary", marker)
		c := http.Client{Timeout: 3 * time.Second}
		res, e := c.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		b, e := io.ReadAll(io.LimitReader(res.Body, 4096))
		if e != nil || res.StatusCode != want || (wantBody != "" && string(b) != wantBody) {
			t.Fatalf("canary result: status=%d body=%q err=%v", res.StatusCode, b, e)
		}
	}
	read := func() core.WAFView {
		var v core.WAFView
		call("GET", "/api/http/waf?service="+service, nil, &v, 200)
		return v
	}
	stage := func(mode string) core.WAFPlan {
		p := waf.Policy{Version: "coraza-typed-v1", Mode: mode, Rules: []waf.Rule{{ID: 7101, Phase: 1, Variable: "REQUEST_HEADERS", Operator: "contains", Pattern: "waf-owned-lifecycle-canary"}}, MaxRequestBytes: 65536, MaxResponseBytes: 65536, MaxHeaderBytes: 8192, MaxConcurrent: 4, TimeoutMillis: 1000}
		v := read()
		var st core.WAFStagePublic
		call("POST", "/api/http/waf/stage", core.WAFStageDraft{Service: service, Version: v.Version, Policy: p}, &st, 200)
		var plan core.WAFPlan
		call("POST", "/api/http/waf/preview", core.WAFDraft{Service: service, Version: v.Version, StageID: st.ID, Enabled: true}, &plan, 200)
		return plan
	}
	execute := func(plan core.WAFPlan, key string) core.Job {
		var j core.Job
		call("POST", "/api/http/waf/execute", map[string]any{"planId": plan.ID, "key": key, "confirm": true}, &j, 200)
		if j.Status != "succeeded" {
			t.Fatalf("unexpected WAF job: %+v", j)
		}
		return j
	}
	const marker = "waf-owned-lifecycle-canary"
	enforce := stage("enforce")
	fetch(addr, marker, 200, service)
	first := execute(enforce, "waf-owned-enforce")
	fetch(addr, marker, 403, "")
	fetch(sibling, marker, 200, "waf-reload-sibling")
	detect := stage("detect")
	fetch(addr, marker, 403, "")
	execute(detect, "waf-owned-detect")
	fetch(addr, marker, 200, service)
	fetch(sibling, marker, 200, "waf-reload-sibling")
	var again core.WAFPlan
	call("POST", "/api/http/waf/preview", core.WAFDraft{Service: service, Version: read().Version, RollbackRevision: first.Version, Enabled: true}, &again, 200)
	fetch(addr, marker, 200, service)
	execute(again, "waf-owned-rollback")
	fetch(addr, marker, 403, "")
	fetch(addr, "benign-input", 200, service)
	fetch(sibling, marker, 200, "waf-reload-sibling")
	if calls.Load() != 4 || siblingCalls.Load() != 3 {
		t.Fatalf("unexpected upstream calls: protected=%d sibling=%d", calls.Load(), siblingCalls.Load())
	}
}
