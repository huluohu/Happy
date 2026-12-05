package server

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

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

func transferAPIAddress(t *testing.T) string {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	a := l.Addr().String()
	l.Close()
	return a
}
func transferAPISpec(t *testing.T) core.Spec {
	return core.Spec{Name: "allowed", Kind: "http", Listen: transferAPIAddress(t), Target: transferAPIAddress(t), HTTPTransfer: &core.HTTPTransferPolicy{Version: "bounded-v1", TotalSeconds: 120, UploadSeconds: 120, ResponseHeaderSeconds: 15}}
}
func transferAPIPreview(t *testing.T, s *Server, c *http.Cookie, spec core.Spec) core.Plan {
	t.Helper()
	raw, _ := json.Marshal(spec)
	w := request(s, "POST", "/api/preview", string(raw), c)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var plan core.Plan
	if e := json.Unmarshal(w.Body.Bytes(), &plan); e != nil {
		t.Fatal(e)
	}
	return plan
}
func transferAPIExecute(t *testing.T, s *Server, c *http.Cookie, plan core.Plan, key string) core.Job {
	t.Helper()
	w := request(s, "POST", "/api/execute", fmt.Sprintf(`{"planId":%q,"key":%q,"confirm":true}`, plan.ID, key), c)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var job core.Job
	if e := json.Unmarshal(w.Body.Bytes(), &job); e != nil {
		t.Fatal(e)
	}
	return job
}

func TestHTTPTransferAPIStrictPolicy(t *testing.T) {
	s := enrolledFixture(t)
	c := namedProfileLogin(t, s, "fixture-owner")
	spec := transferAPISpec(t)
	base, _ := json.Marshal(spec)
	valid := `{"version":"bounded-v1","totalSeconds":120,"uploadSeconds":120,"responseHeaderSeconds":15}`
	bad := []string{`{}`, `[]`, `true`, strings.Replace(valid, `120`, `0`, 1), strings.Replace(valid, `120`, `901`, 1), strings.Replace(valid, `120`, `5.5`, 1), strings.Replace(valid, `120`, `"120"`, 1), strings.Replace(valid, `120`, `null`, 1), strings.Replace(valid, `"uploadSeconds":120`, `"uploadSeconds":121`, 1), strings.Replace(valid, `"responseHeaderSeconds":15`, `"responseHeaderSeconds":121`, 1), strings.Replace(valid, `bounded-v1`, `future`, 1), strings.Replace(valid, `"totalSeconds"`, `"TotalSeconds"`, 1), strings.Replace(valid, `}`, `,"extra":1}`, 1), strings.Replace(valid, `}`, `,"totalSeconds":120}`, 1), strings.Replace(valid, `"uploadSeconds":120,`, "", 1)}
	for _, policy := range bad {
		raw := strings.Replace(string(base), valid, policy, 1)
		w := request(s, "POST", "/api/preview", raw, c)
		if w.Code != 400 {
			t.Fatalf("malformed %s admitted: %d", policy, w.Code)
		}
	}
	without := spec
	without.HTTPTransfer = nil
	omitted, _ := json.Marshal(without)
	for _, raw := range []string{strings.Replace(string(base), valid, `null`, 1), string(omitted)} {
		w := request(s, "POST", "/api/preview", raw, c)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		var p core.Plan
		json.Unmarshal(w.Body.Bytes(), &p)
		if p.After.HTTPTransfer != nil {
			t.Fatal("nil gained policy")
		}
	}
	for _, change := range []string{"static", "redirect"} {
		badSpec := spec
		if change == "static" {
			badSpec.Kind = "static"
		} else {
			badSpec.HTTPAction = "redirect"
		}
		raw, _ := json.Marshal(badSpec)
		if w := request(s, "POST", "/api/preview", string(raw), c); w.Code != 400 {
			t.Fatal("policy on non-proxy", w.Code)
		}
	}
}
func TestHTTPTransferAPIObjectPermissions(t *testing.T) {
	s := enrolledFixture(t, identity.Account{Username: "reader", DisplayName: "Reader", Role: "viewer"}, identity.Account{Username: "operator", DisplayName: "Scoped owner", Role: "owner", Scoped: true, ServiceNames: []string{"allowed"}})
	owner := namedProfileLogin(t, s, "fixture-owner")
	reader := namedProfileLogin(t, s, "reader")
	operator := namedProfileLogin(t, s, "operator")
	spec := transferAPISpec(t)
	transferAPIPreview(t, s, owner, spec)
	transferAPIPreview(t, s, operator, spec)
	raw, _ := json.Marshal(spec)
	if w := request(s, "POST", "/api/preview", string(raw), reader); w.Code != 403 {
		t.Fatal("viewer write", w.Code)
	}
	spec.Name = "outside"
	raw, _ = json.Marshal(spec)
	if w := request(s, "POST", "/api/preview", string(raw), operator); w.Code != 403 {
		t.Fatal("scope bypass", w.Code)
	}
}
func TestHTTPTransferAPIStopEditAndReceipts(t *testing.T) {
	s := enrolledFixture(t)
	c := namedProfileLogin(t, s, "fixture-owner")
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "owned") }))
	defer up.Close()
	spec := transferAPISpec(t)
	spec.Target = strings.TrimPrefix(up.URL, "http://")
	spec.Enabled = true
	first := transferAPIPreview(t, s, c, spec)
	job := transferAPIExecute(t, s, c, first, "enable")
	repeat := transferAPIExecute(t, s, c, first, "enable")
	if repeat.ID != job.ID || repeat.PlanID != job.PlanID || repeat.Digest != job.Digest || repeat.Version != job.Version || repeat.Status != "succeeded" {
		t.Fatal("receipt replaced")
	}
	for _, mode := range []string{"change", "remove"} {
		changed := spec
		p := *spec.HTTPTransfer
		changed.HTTPTransfer = &p
		if mode == "remove" {
			changed.HTTPTransfer = nil
		} else {
			changed.HTTPTransfer.TotalSeconds = 121
		}
		changed.Listen = transferAPIAddress(t)
		raw, _ := json.Marshal(changed)
		w := request(s, "POST", "/api/preview", string(raw), c)
		if w.Code != 400 || !strings.Contains(w.Body.String(), "http_request_policy_change_requires_restart") {
			t.Fatal("active mutation admitted", w.Code, w.Body.String())
		}
	}
	spec.Enabled = false
	transferAPIExecute(t, s, c, transferAPIPreview(t, s, c, spec), "stop")
	spec.HTTPTransfer = nil
	transferAPIExecute(t, s, c, transferAPIPreview(t, s, c, spec), "edit")
	spec.Enabled = true
	transferAPIExecute(t, s, c, transferAPIPreview(t, s, c, spec), "enable-legacy")
	spec.HTTPTransfer = first.After.HTTPTransfer
	raw, _ := json.Marshal(spec)
	if w := request(s, "POST", "/api/preview", string(raw), c); !strings.Contains(w.Body.String(), "http_request_policy_change_requires_restart") {
		t.Fatal("active add admitted")
	}
	spec.Enabled = false
	transferAPIExecute(t, s, c, transferAPIPreview(t, s, c, spec), "stop-add")
	spec.Enabled = true
	transferAPIExecute(t, s, c, transferAPIPreview(t, s, c, spec), "enable-profile")
	spec.Enabled = false
	conflicting := transferAPIPreview(t, s, c, spec)
	conflict := request(s, "POST", "/api/execute", fmt.Sprintf(`{"planId":%q,"key":"enable","confirm":true}`, conflicting.ID), c)
	if conflict.Code != 409 || !strings.Contains(conflict.Body.String(), "idempotency_conflict") {
		t.Fatal("key reused for different approval", conflict.Code, conflict.Body.String())
	}
	state := request(s, "GET", "/api/state", "", c)
	if state.Code != 200 || !strings.Contains(state.Body.String(), `"schema":17`) {
		t.Fatal("schema/history lost", state.Body.String())
	}
}
func TestHTTPTransferAPIPreviewCancelBinding(t *testing.T) {
	s := enrolledFixture(t)
	c := namedProfileLogin(t, s, "fixture-owner")
	spec := transferAPISpec(t)
	var accepted, requests atomic.Int32
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1) }))
	up.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			accepted.Add(1)
		}
	}
	up.Start()
	defer up.Close()
	spec.Target = strings.TrimPrefix(up.URL, "http://")
	plan := transferAPIPreview(t, s, c, spec)
	if w := request(s, "POST", "/api/cancel", fmt.Sprintf(`{"planId":%q}`, plan.ID), c); w.Code != 200 {
		t.Fatal(w.Code)
	}
	w := request(s, "POST", "/api/execute", fmt.Sprintf(`{"planId":%q,"key":"cancelled","confirm":true}`, plan.ID), c)
	if !strings.Contains(w.Body.String(), "cancelled") {
		t.Fatal(w.Body.String())
	}
	if accepted.Load() != 0 || requests.Load() != 0 {
		t.Fatal("disabled preview/cancel probed target")
	}
	plan = transferAPIPreview(t, s, c, spec)
	other := namedProfileLogin(t, s, "fixture-owner")
	w = request(s, "POST", "/api/execute", fmt.Sprintf(`{"planId":%q,"key":"other-session","confirm":true}`, plan.ID), other)
	if w.Code != 403 {
		t.Fatal("different session consumed approval", w.Code, w.Body.String())
	}
	spec.Name = "newer"
	transferAPIExecute(t, s, c, transferAPIPreview(t, s, c, spec), "newer-config")
	w = request(s, "POST", "/api/execute", fmt.Sprintf(`{"planId":%q,"key":"stale-version","confirm":true}`, plan.ID), c)
	if !strings.Contains(w.Body.String(), "config_conflict") {
		t.Fatal(w.Body.String())
	}
	spec.Name = "identity"
	spec.Listen = transferAPIAddress(t)
	plan = transferAPIPreview(t, s, c, spec)
	profile := profilePreview(t, s, c, "Identity changed")
	w = request(s, "POST", "/api/account/profile-execute", fmt.Sprintf(`{"planId":%q,"key":"identity-change","confirm":true}`, profile.ID), c)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	w = request(s, "POST", "/api/execute", fmt.Sprintf(`{"planId":%q,"key":"stale-identity","confirm":true}`, plan.ID), c)
	if w.Code != 403 && w.Code != 401 {
		t.Fatal("identity change admitted stale plan", w.Code, w.Body.String())
	}
	s.mu.Lock()
	session := s.sessions[c.Value]
	session.expires = time.Now().Add(-time.Second)
	s.sessions[c.Value] = session
	s.mu.Unlock()
	if w := request(s, "GET", "/api/state", "", c); w.Code != 401 {
		t.Fatal("expired session survived")
	}
}

func TestHTTPTransferAPIPreviewProbeBudgetUnchanged(t *testing.T) {
	s := enrolledFixture(t)
	c := namedProfileLogin(t, s, "fixture-owner")
	var accepts, requests atomic.Int32
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1) }))
	up.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			accepts.Add(1)
		}
	}
	up.Start()
	defer up.Close()
	for _, profile := range []bool{false, true} {
		spec := transferAPISpec(t)
		spec.Enabled = true
		spec.Target = strings.TrimPrefix(up.URL, "http://")
		if !profile {
			spec.HTTPTransfer = nil
		}
		before := accepts.Load()
		plan := transferAPIPreview(t, s, c, spec)
		until := time.Now().Add(time.Second)
		for accepts.Load() < before+1 && time.Now().Before(until) {
			time.Sleep(time.Millisecond)
		}
		if accepts.Load() != before+1 || requests.Load() != 0 {
			t.Fatal("preview changed existing connect-only preflight budget", profile, accepts.Load()-before, requests.Load())
		}
		if w := request(s, "POST", "/api/cancel", fmt.Sprintf(`{"planId":%q}`, plan.ID), c); w.Code != 200 {
			t.Fatal(w.Code)
		}
		time.Sleep(10 * time.Millisecond)
		if accepts.Load() != before+1 || requests.Load() != 0 {
			t.Fatal("cancel introduced probe")
		}
	}
}
