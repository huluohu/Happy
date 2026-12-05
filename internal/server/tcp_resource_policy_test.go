package server

import (
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/core"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestTCPResourcePolicyHandlerApprovalTrafficAndScope(t *testing.T) {
	s := setup(t)
	cookie := login(t, s)
	up, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer up.Close()
	go func() {
		for {
			c, e := up.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	reserve, e := net.Listen("tcp6", "[::1]:0")
	if e != nil {
		t.Fatal(e)
	}
	address := reserve.Addr().String()
	reserve.Close()
	v := core.Spec{Name: "tcp-policy-handler", Kind: "tcp", Listen: address, Target: up.Addr().String(), Enabled: true, TCPMaxConnections: 1, TCPIdleSeconds: 3}
	preview := func(v core.Spec) core.Plan {
		t.Helper()
		raw, _ := json.Marshal(v)
		w := request(s, "POST", "/api/preview", string(raw), cookie)
		if w.Code != 200 {
			t.Fatal("preview", w.Code, w.Body.String())
		}
		var p core.Plan
		if e := json.Unmarshal(w.Body.Bytes(), &p); e != nil {
			t.Fatal(e)
		}
		if p.After.TCPMaxConnections != v.TCPMaxConnections || p.After.TCPIdleSeconds != v.TCPIdleSeconds {
			t.Fatal("review lost policy", p.After)
		}
		return p
	}
	seq := 0
	execute := func(p core.Plan) {
		t.Helper()
		seq++
		raw, _ := json.Marshal(map[string]any{"planId": p.ID, "key": fmt.Sprintf("tcp-policy-handler-%d", seq), "confirm": true})
		w := request(s, "POST", "/api/execute", string(raw), cookie)
		if w.Code != 200 {
			t.Fatal("execute", w.Code, w.Body.String())
		}
	}
	p := preview(v)
	if c, e := net.DialTimeout("tcp6", address, 100*time.Millisecond); e == nil {
		c.Close()
		t.Fatal("preview opened listener")
	}
	execute(p)
	c, e := net.DialTimeout("tcp6", address, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	c.Write([]byte("cap"))
	raw := make([]byte, 3)
	if _, e = io.ReadFull(c, raw); e != nil || string(raw) != "cap" {
		t.Fatal("real policy forwarding", e)
	}
	rejected, e := net.DialTimeout("tcp6", address, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer rejected.Close()
	rejected.SetDeadline(time.Now().Add(time.Second))
	rejected.Write([]byte("x"))
	if _, e = rejected.Read(make([]byte, 1)); e == nil {
		t.Fatal("cap1 bypass")
	}
	w := request(s, "GET", "/api/state", "", cookie)
	var state core.State
	if e = json.Unmarshal(w.Body.Bytes(), &state); e != nil {
		t.Fatal(e)
	}
	if len(state.Services) != 1 || state.Services[0].TCPMaxConnections != 1 || state.Services[0].TCPIdleSeconds != 3 {
		t.Fatal("public state lost policy", w.Body.String())
	}
	bad := v
	bad.Enabled = false
	bad.TCPMaxConnections = 2
	body, _ := json.Marshal(bad)
	w = request(s, "POST", "/api/preview", string(body), cookie)
	if w.Code < 400 || !strings.Contains(w.Body.String(), "tcp_policy_change_requires_stop") {
		t.Fatal("combined stop/change accepted", w.Code, w.Body.String())
	}
	for _, key := range []string{"tcpIdleSeconds", "tcpMaxConnections"} {
		w = request(s, "POST", "/api/preview", `{"`+key+`":null}`, cookie)
		if w.Code < 400 {
			t.Fatal("null policy accepted")
		}
	}
	viewerID := "policy-viewer"
	s.sessions[viewerID] = session{core.Principal{Actor: "viewer", Session: viewerID, Role: "viewer", Scoped: true, ServiceNames: map[string]bool{}}, time.Now().Add(time.Minute)}
	vc := &http.Cookie{Name: core.ManagementCookieName, Value: viewerID}
	w = request(s, "GET", "/api/state", "", vc)
	var hidden core.State
	if e = json.Unmarshal(w.Body.Bytes(), &hidden); e != nil || len(hidden.Services) != 0 {
		t.Fatal("policy leaked outside scope", e, w.Body.String())
	}
	w = request(s, "POST", "/api/preview", string(body), vc)
	if w.Code != 403 {
		t.Fatal("viewer policy edit", w.Code)
	}
	v.Enabled = false
	execute(preview(v))
	v.TCPMaxConnections = 2
	v.TCPIdleSeconds = 1
	v.Enabled = true
	execute(preview(v))
	w = request(s, "GET", "/api/state", "", cookie)
	if e = json.Unmarshal(w.Body.Bytes(), &state); e != nil || state.Services[0].TCPMaxConnections != 2 || state.Services[0].TCPIdleSeconds != 1 {
		t.Fatal("stop then new approved policy failed", e)
	}
}
