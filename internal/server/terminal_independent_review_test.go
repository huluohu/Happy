//go:build linux

package server

import (
	"bytes"
	"encoding/json"
	"github.com/gorilla/websocket"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/terminalmanager"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestIndependentTerminalHTTPSAdmissionNegatives(t *testing.T) {
	base, _ := wolHTTPServer(t)
	ts := httptest.NewUnstartedServer(nil)
	s, e := NewWithOrigin(base.gateway, "secret-local-token", "https://"+ts.Listener.Addr().String(), nil)
	if e != nil {
		t.Fatal(e)
	}
	ts.Config.Handler = s
	ts.StartTLS()
	defer ts.Close()
	f := &fileServerFixture{s: s, ts: ts}
	f.login(t, "fixture-owner")
	if !f.cookie.Secure {
		t.Fatal("not TLS formal login")
	}
	dir := t.TempDir() + "/terminal-private"
	if e = os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	manager, e := terminalmanager.New([]terminalmanager.Profile{{Name: "upper", Executable: "/usr/bin/tr", Args: []string{"a-z", "A-Z"}, Directory: dir}}, terminalmanager.Limits{Duration: 3 * time.Second})
	if e != nil {
		t.Fatal(e)
	}
	if e = s.gateway.ConfigureTerminal(manager); e != nil {
		manager.Close()
		t.Fatal(e)
	}
	state := f.call(t, "GET", "/api/state", nil, "")
	var stamps struct {
		OwnerStamp string `json:"ownerStamp"`
	}
	if json.Unmarshal(state.body, &stamps) != nil || stamps.OwnerStamp == "" {
		t.Fatal("missing owner stamp")
	}
	call := func(path string, v any) fileHTTPReply {
		raw, _ := json.Marshal(v)
		r, _ := http.NewRequest("POST", ts.URL+path, bytes.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", ts.URL)
		r.Header.Set("X-Happy-Session", f.stamp)
		r.Header.Set("X-Happy-Owner", stamps.OwnerStamp)
		r.AddCookie(f.cookie)
		return f.send(t, r)
	}
	for _, mode := range []string{"origin", "duplicate-origin", "host", "owner", "session", "query", "duplicate-cookie"} {
		t.Run(mode, func(t *testing.T) {
			path := ts.URL + "/api/terminal/status"
			if mode == "query" {
				path += "?ticket=forbidden"
			}
			req, _ := http.NewRequest("POST", path, strings.NewReader("{}"))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Origin", ts.URL)
			req.Header.Set("X-Happy-Session", f.stamp)
			req.Header.Set("X-Happy-Owner", stamps.OwnerStamp)
			req.AddCookie(f.cookie)
			switch mode {
			case "origin":
				req.Header.Set("Origin", "https://wrong.test:8443")
			case "duplicate-origin":
				req.Header.Add("Origin", ts.URL)
			case "host":
				req.Host = "wrong.test:8443"
			case "owner":
				req.Header.Del("X-Happy-Owner")
			case "session":
				req.Header.Del("X-Happy-Session")
			case "duplicate-cookie":
				req.AddCookie(f.cookie)
			}
			got := f.send(t, req)
			if got.status < 400 || got.status >= 500 {
				t.Fatalf("admission %s accepted/unexpected: %d %s", mode, got.status, got.body)
			}
		})
	}
	response := call("/api/terminal/preview", core.TerminalDraft{Operation: "terminal.start", Profile: "upper", Rows: 24, Cols: 80})
	var plan core.TerminalReview
	if response.status != 200 || json.Unmarshal(response.body, &plan) != nil {
		t.Fatal("preview", response.status, string(response.body))
	}
	response = call("/api/terminal/execute", map[string]any{"planId": plan.ID, "digest": plan.Digest, "key": "k-" + strings.Repeat("a", 32), "confirm": true})
	if response.status != 200 {
		t.Fatal("execute", response.status, string(response.body))
	}
	response = call("/api/terminal/receipt", map[string]string{"planId": plan.ID, "digest": plan.Digest})
	if response.status != 200 {
		t.Fatal("receipt", response.status, string(response.body))
	}
	response = call("/api/terminal/ticket", map[string]string{"sessionId": plan.SessionID})
	var ticket core.TerminalTicket
	if response.status != 200 || json.Unmarshal(response.body, &ticket) != nil {
		t.Fatal("ticket", response.status, string(response.body))
	}
	dialer := websocket.Dialer{TLSClientConfig: ts.Client().Transport.(*http.Transport).TLSClientConfig.Clone(), Subprotocols: []string{terminalmanager.Protocol}, HandshakeTimeout: time.Second}
	if dialer.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("TLS test verification bypass")
	}
	socket, _, e := dialer.Dial("wss"+strings.TrimPrefix(ts.URL, "https")+"/api/terminal/connect", http.Header{"Origin": []string{ts.URL}, "Cookie": []string{f.cookie.String()}})
	if e != nil {
		t.Fatal(e)
	}
	defer socket.Close()
	socket.SetReadDeadline(time.Now().Add(time.Second))
	if e = socket.WriteMessage(websocket.BinaryMessage, append([]byte{2}, []byte(ticket.Token)...)); e != nil {
		t.Fatal(e)
	}
	if e = socket.WriteMessage(websocket.BinaryMessage, append([]byte{0}, []byte("owned-end-to-end-terminal\n")...)); e != nil {
		t.Fatal(e)
	}
	var output []byte
	for !bytes.Contains(output, []byte("OWNED-END-TO-END-TERMINAL")) {
		kind, b, e := socket.ReadMessage()
		if e != nil {
			t.Fatal(e)
		}
		if kind != websocket.BinaryMessage || len(b) < 1 || b[0] != 0 {
			t.Fatal("bad output")
		}
		output = append(output, b[1:]...)
	}
	response = f.json(t, "/api/logout", map[string]any{})
	if response.status != 200 {
		t.Fatal("logout", response.status, string(response.body))
	}
	socket.SetReadDeadline(time.Now().Add(time.Second))
	for {
		_, _, e = socket.ReadMessage()
		if e != nil {
			break
		}
	}
}
