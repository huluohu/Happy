package server

import (
	"encoding/json"
	"happy.local/happy/internal/core"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// Actual Handler JSON round trips plus real sockets; not a browser fixture.
func TestForwardingIPv6HandlerCrossFamilyAndScope(t *testing.T) {
	s := setup(t)
	cookie := login(t, s)
	specs := []core.Spec{}
	for _, kind := range []string{"tcp", "udp"} {
		spec := core.Spec{Name: "handler-ipv6-" + kind, Kind: kind, Enabled: true}
		if kind == "tcp" {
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
			reserved, e := net.Listen("tcp6", "[::1]:0")
			if e != nil {
				t.Fatal(e)
			}
			spec.Listen = reserved.Addr().String()
			reserved.Close()
			spec.Target = up.Addr().String()
		} else {
			up, e := net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP("::1")})
			if e != nil {
				t.Fatal(e)
			}
			defer up.Close()
			go func() {
				b := make([]byte, 65536)
				for {
					n, p, e := up.ReadFromUDP(b)
					if e != nil {
						return
					}
					up.WriteToUDP(b[:n], p)
				}
			}()
			reserved, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
			if e != nil {
				t.Fatal(e)
			}
			spec.Listen = reserved.LocalAddr().String()
			reserved.Close()
			spec.Target = up.LocalAddr().String()
		}
		payload, _ := json.Marshal(spec)
		if w := request(s, "POST", "/api/preview", string(payload), nil); w.Code != 401 {
			t.Fatal("anonymous preview", w.Code)
		}
		w := request(s, "POST", "/api/preview", string(payload), cookie)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		var plan core.Plan
		if e := json.Unmarshal(w.Body.Bytes(), &plan); e != nil {
			t.Fatal(e)
		}
		if plan.After.Listen != spec.Listen || plan.After.Target != spec.Target {
			t.Fatal("preview endpoint changed", plan.After)
		}
		execution, _ := json.Marshal(map[string]any{"planId": plan.ID, "key": "ipv6-" + kind, "confirm": true})
		w = request(s, "POST", "/api/execute", string(execution), cookie)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		var job core.Job
		if e := json.Unmarshal(w.Body.Bytes(), &job); e != nil || job.Status != "succeeded" {
			t.Fatal("receipt", job, e)
		}
		network := "tcp6"
		if kind == "udp" {
			network = "udp4"
		}
		c, e := net.DialTimeout(network, spec.Listen, time.Second)
		if e != nil {
			t.Fatal(e)
		}
		c.SetDeadline(time.Now().Add(time.Second))
		if _, e = c.Write([]byte("handler-ipv6")); e != nil {
			t.Fatal(e)
		}
		if kind == "tcp" {
			c.(*net.TCPConn).CloseWrite()
		}
		b := make([]byte, 128)
		n, e := c.Read(b)
		c.Close()
		if e != nil || string(b[:n]) != "handler-ipv6" {
			t.Fatal("actual cross-family traffic", n, e)
		}
		specs = append(specs, spec)
	}
	var state core.State
	w := request(s, "GET", "/api/state", "", cookie)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	if e := json.Unmarshal(w.Body.Bytes(), &state); e != nil {
		t.Fatal(e)
	}
	for _, want := range specs {
		found := false
		for _, actual := range state.Services {
			if actual.Name == want.Name {
				found = true
				if actual.Listen != want.Listen || actual.Target != want.Target {
					t.Fatal("state endpoint changed", actual)
				}
			}
		}
		if !found {
			t.Fatal("missing persisted service", want.Name)
		}
	}
	id := "ipv6-scoped-session"
	p := core.Principal{Actor: "synthetic-viewer", Session: id, Role: "viewer", Scoped: true, ServiceNames: map[string]bool{specs[0].Name: true}}
	s.sessions[id] = session{p, time.Now().Add(time.Minute)}
	viewer := &http.Cookie{Name: core.ManagementCookieName, Value: id}
	w = request(s, "GET", "/api/state", "", viewer)
	var scoped core.State
	if e := json.Unmarshal(w.Body.Bytes(), &scoped); e != nil || w.Code != 200 {
		t.Fatal(w.Code, e)
	}
	if len(scoped.Services) != 1 || scoped.Services[0].Name != specs[0].Name || len(scoped.ForwardingDiagnostics) != 1 {
		t.Fatal("scope leaked IPv6 state", scoped.Services)
	}
	payload, _ := json.Marshal(specs[0])
	if w = request(s, "POST", "/api/preview", string(payload), viewer); w.Code != 403 {
		t.Fatal("viewer mutation", w.Code)
	}
}
