package core

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestAccessLogActualSharedHTTPStreamWebSocketAndRestart(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Trace", "SYNTHETIC_SECRET")
		w.WriteHeader(202)
		io.WriteString(w, "first\n")
		w.(http.Flusher).Flush()
		io.WriteString(w, "last\n")
	}))
	defer up.Close()
	g := accessLogGatewayTest(t)
	setAccessPolicy(t, g, AccessLogPolicy{Enabled: true, RetentionHours: 24, MaxEntries: 16})
	s := sharedSpec(t, "alpha", freeAddress(t), "alpha.example.test", strings.TrimPrefix(up.URL, "http://"), "")
	applyShared(t, g, owner, s, "access-alpha")
	req, _ := http.NewRequest("GET", "http://"+s.Listen+"/SYNTHETIC_SECRET?token=SYNTHETIC_SECRET", nil)
	req.Host = s.HTTPHost
	req.Header.Set("Cookie", "app=SYNTHETIC_SECRET")
	req.Header.Set("Referer", "https://SYNTHETIC_SECRET.invalid/")
	resp, e := (&http.Client{Timeout: 2 * time.Second}).Do(req)
	if e != nil {
		t.Fatal(e)
	}
	body, e := io.ReadAll(resp.Body)
	resp.Body.Close()
	if e != nil || resp.StatusCode != 202 || string(body) != "first\nlast\n" {
		t.Fatal(string(body), e)
	}
	ws := websocketFixture(t)
	b := sharedSpec(t, "socket", s.Listen, "socket.example.test", strings.TrimPrefix(ws.URL, "http://"), "")
	b.WebSocket = true
	b.WebSocketMaxSeconds = 10
	applyShared(t, g, owner, b, "access-socket")
	conn, _, handshake := dialWebSocket(t, b, "http://"+b.HTTPHost, wsKey, b.HTTPHost)
	if handshake.StatusCode != 101 {
		t.Fatal(handshake.Status)
	}
	conn.Close()
	// Unknown Host with multiple owners must not be attributed to a sibling.
	unknown := s
	unknown.HTTPHost = "unmatched.example.test"
	if code, _ := sharedGet(t, unknown, "/"); code != 421 {
		t.Fatal(code)
	}
	deadline := time.Now().Add(2 * time.Second)
	var page AccessLogPage
	for time.Now().Before(deadline) {
		g.accessLogs.flush()
		page, e = g.QueryAccessLog(owner, AccessLogQuery{})
		if e != nil {
			t.Fatal(e)
		}
		if len(page.Entries) == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(page.Entries) != 2 {
		t.Fatal(page)
	}
	found := map[string]int{}
	for _, r := range page.Entries {
		found[r.Service] = r.Status
	}
	if found["alpha"] != 202 || found["socket"] != 101 {
		t.Fatal(found)
	}
	raw, e := os.ReadFile(g.accessLogs.path)
	if e != nil || strings.Contains(string(raw), "SYNTHETIC_SECRET") {
		t.Fatal("request metadata persisted", e)
	}
	path := g.path
	g.Close()
	reopened, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	saved, e := reopened.QueryAccessLog(owner, AccessLogQuery{})
	if e != nil || len(saved.Entries) != 2 {
		t.Fatal(saved, e)
	}
}
