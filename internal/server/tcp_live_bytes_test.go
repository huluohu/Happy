package server

import (
	"encoding/json"
	"happy.local/happy/internal/core"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func TestTCPLiveBytesAuthorizedHandlerActivePassiveAndScoped(t *testing.T) {
	s := setup(t)
	cookie := login(t, s)
	if w := request(s, "GET", "/api/state", "", nil); w.Code != 401 {
		t.Fatal("anonymous state", w.Code)
	}
	var accepts atomic.Uint64
	up, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	go func() {
		for {
			c, err := up.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	names := []string{"diag-alpha", "diag-beta"}
	addresses := map[string]string{}
	for _, name := range names {
		reserved, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		address := reserved.Addr().String()
		reserved.Close()
		addresses[name] = address
		payload, _ := json.Marshal(core.Spec{Name: name, Kind: "tcp", Listen: address, Target: up.Addr().String(), Enabled: true})
		w := request(s, "POST", "/api/preview", string(payload), cookie)
		if w.Code != 200 {
			t.Fatal("preview", w.Code, w.Body.String())
		}
		var plan core.Plan
		if err = json.Unmarshal(w.Body.Bytes(), &plan); err != nil {
			t.Fatal(err)
		}
		execute, _ := json.Marshal(map[string]any{"planId": plan.ID, "key": "handler-" + name, "confirm": true})
		w = request(s, "POST", "/api/execute", string(execute), cookie)
		if w.Code != 200 {
			t.Fatal("execute", w.Code, w.Body.String())
		}
	}
	c, err := net.DialTimeout("tcp4", addresses[names[0]], time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	c.Write([]byte("handler"))
	b := make([]byte, 7)
	_, err = io.ReadFull(c, b)
	if err != nil || string(b) != "handler" {
		t.Fatal("actual forwarding", err)
	}
	var state core.State
	deadline := time.Now().Add(time.Second)
	for {
		w := request(s, "GET", "/api/state", "", cookie)
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("state/cache", w.Code)
		}
		if err = json.Unmarshal(w.Body.Bytes(), &state); err != nil {
			t.Fatal(err)
		}
		if d := state.ForwardingDiagnostics[names[0]]; d.TCP != nil && d.TCP.BytesToClient == 7 && d.TCP.BytesToTarget == 7 && d.TCP.Active == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("missing actual observation")
		}
		time.Sleep(time.Millisecond)
	}
	beforeVersion, beforeJobs, beforeAccepts := state.Version, len(state.Jobs), accepts.Load()
	for i := 0; i < 3; i++ {
		w := request(s, "GET", "/api/state", "", cookie)
		if err = json.Unmarshal(w.Body.Bytes(), &state); err != nil {
			t.Fatal(err)
		}
	}
	if state.Version != beforeVersion || len(state.Jobs) != beforeJobs || accepts.Load() != beforeAccepts {
		t.Fatal("state reads probed/mutated")
	}
	id := "diag-scoped-session"
	p := core.Principal{Actor: "synthetic-viewer", Session: id, Role: "viewer", Scoped: true, ServiceNames: map[string]bool{names[0]: true}}
	s.sessions[id] = session{p, time.Now().Add(time.Minute)}
	viewer := &http.Cookie{Name: core.ManagementCookieName, Value: id}
	w := request(s, "GET", "/api/state", "", viewer)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	var scoped core.State
	if err = json.Unmarshal(w.Body.Bytes(), &scoped); err != nil {
		t.Fatal(err)
	}
	if len(scoped.ForwardingDiagnostics) != 1 || scoped.ForwardingDiagnostics[names[0]].TCP == nil || scoped.ForwardingDiagnostics[names[1]].TCP != nil {
		t.Fatal("scope leaked observations", scoped.ForwardingDiagnostics)
	}
	if w = request(s, "POST", "/api/preview", `{}`, viewer); w.Code != 403 {
		t.Fatal("viewer mutation permitted", w.Code)
	}
	p.ServiceNames = map[string]bool{}
	s.sessions[id] = session{p, time.Now().Add(time.Minute)}
	w = request(s, "GET", "/api/state", "", viewer)
	scoped = core.State{}
	if err = json.Unmarshal(w.Body.Bytes(), &scoped); err != nil {
		t.Fatal(err)
	}
	if len(scoped.ForwardingDiagnostics) != 0 {
		t.Fatal("reduced scope leaked prior observations")
	}
	delete(s.sessions, id)
	if w = request(s, "GET", "/api/state", "", viewer); w.Code != 401 {
		t.Fatal("retired session still reads")
	}
	// Both streams were open through all reads above. Completion must not add
	// those already observed local writes a second time.
	if err = c.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if remaining, e := io.ReadAll(c); e != nil || len(remaining) != 0 {
		t.Fatal("half-close", e)
	}
	deadline = time.Now().Add(time.Second)
	for {
		w = request(s, "GET", "/api/state", "", cookie)
		if e := json.Unmarshal(w.Body.Bytes(), &state); e != nil {
			t.Fatal(e)
		}
		d := state.ForwardingDiagnostics[names[0]]
		if d.TCP != nil && d.TCP.Active == 0 {
			if d.TCP.BytesToClient != 7 || d.TCP.BytesToTarget != 7 {
				t.Fatal("completed count duplicated", d)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("completed handler count missing")
		}
		time.Sleep(time.Millisecond)
	}

}
