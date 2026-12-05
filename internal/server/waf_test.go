package server

import (
	"encoding/json"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/waf"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestWAFHTTPApprovedManagementAndRealRequest(t *testing.T) {
	s := enrolledFixture(t)
	intent := request(s, "GET", "/api/auth/mode", "", nil).Result().Cookies()[0]
	login := request(s, "POST", "/api/login", `{"username":"fixture-owner","password":"synthetic enrolled server fixture"}`, intent)
	if login.Code != 200 {
		t.Fatal(login.Code)
	}
	cookie := login.Result().Cookies()[0]
	var calls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "owned-upstream")
	}))
	defer up.Close()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	address := l.Addr().String()
	l.Close()
	spec := core.Spec{Name: "protected-http", Kind: "http", Listen: address, Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true}
	wire, _ := json.Marshal(spec)
	w := request(s, "POST", "/api/preview", string(wire), cookie)
	if w.Code != 200 {
		t.Fatal("service preview", w.Code, w.Body.String())
	}
	var plan core.Plan
	json.Unmarshal(w.Body.Bytes(), &plan)
	command, _ := json.Marshal(map[string]any{"planId": plan.ID, "key": "waf-seed-http", "confirm": true})
	w = request(s, "POST", "/api/execute", string(command), cookie)
	if w.Code != 200 {
		t.Fatal("service execute", w.Code, w.Body.String())
	}
	w = request(s, "GET", "/api/http/waf?service=protected-http", "", cookie)
	if w.Code != 200 {
		t.Fatal("view", w.Code, w.Body.String())
	}
	var view core.WAFView
	json.Unmarshal(w.Body.Bytes(), &view)
	policy := waf.Policy{Version: "coraza-typed-v1", Mode: "enforce", Rules: []waf.Rule{{ID: 1001, Phase: 2, Variable: "ARGS", Operator: "detectSQLi"}}, MaxRequestBytes: 65536, MaxResponseBytes: 65536, MaxHeaderBytes: 8192, MaxConcurrent: 4, TimeoutMillis: 1000}
	wire, _ = json.Marshal(core.WAFStageDraft{Service: spec.Name, Version: view.Version, Policy: policy})
	if w = request(s, "POST", "/api/http/waf/stage", string(wire), nil); w.Code != 401 {
		t.Fatal("anonymous stage", w.Code)
	}
	for _, bad := range []string{strings.Replace(string(wire), `"policy":`, `"Policy":`, 1), strings.Replace(string(wire), `"mode":"enforce"`, `"mode":"detect","mode":"enforce"`, 1), strings.Replace(string(wire), `"operator":"detectSQLi"`, `"operator":"detectSQLi","actions":"exec:/tmp/evil"`, 1)} {
		if w = request(s, "POST", "/api/http/waf/stage", bad, cookie); w.Code != 400 {
			t.Fatal("ambiguous rules", w.Code, w.Body.String())
		}
	}
	w = request(s, "POST", "/api/http/waf/stage", string(wire), cookie)
	if w.Code != 200 {
		t.Fatal("stage", w.Code, w.Body.String())
	}
	var stage core.WAFStagePublic
	json.Unmarshal(w.Body.Bytes(), &stage)
	wire, _ = json.Marshal(core.WAFDraft{Service: spec.Name, Version: view.Version, StageID: stage.ID, Enabled: true})
	w = request(s, "POST", "/api/http/waf/preview", string(wire), cookie)
	if w.Code != 200 {
		t.Fatal("waf preview", w.Code, w.Body.String())
	}
	var wp core.WAFPlan
	json.Unmarshal(w.Body.Bytes(), &wp)
	command, _ = json.Marshal(map[string]any{"planId": wp.ID, "key": "waf-enable-http", "confirm": false})
	if w = request(s, "POST", "/api/http/waf/execute", string(command), cookie); w.Code != 400 {
		t.Fatal("missing confirmation", w.Code)
	}
	command, _ = json.Marshal(map[string]any{"planId": wp.ID, "key": "waf-enable-http", "confirm": true})
	w = request(s, "POST", "/api/http/waf/execute", string(command), cookie)
	if w.Code != 200 {
		t.Fatal("waf execute", w.Code, w.Body.String())
	}
	var job core.Job
	json.Unmarshal(w.Body.Bytes(), &job)
	resp, e := http.Get("http://" + address + "/?q=1%20OR%201%3D1--")
	if e != nil {
		t.Fatal(e)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 403 || calls.Load() != 0 {
		t.Fatal("actual Coraza gateway", resp.StatusCode, calls.Load(), string(body))
	}
	wire, _ = json.Marshal(map[string]string{"jobId": job.ID})
	w = request(s, "POST", "/api/http/waf/receipt", string(wire), cookie)
	if w.Code != 200 || strings.Contains(w.Body.String(), "waf-enable-http") {
		t.Fatal("private receipt", w.Code, w.Body.String())
	}
	w = request(s, "GET", "/api/http/waf?service=protected-http", "", cookie)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	json.Unmarshal(w.Body.Bytes(), &view)
	if view.Status != "active" || view.Blocked != 1 || len(view.Last.Matches) == 0 {
		t.Fatal("safe diagnostics", view)
	}
}
