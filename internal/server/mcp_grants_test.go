package server

import (
	"bufio"
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMCPHTTPFormalGrantNarrowReadAndRevoke(t *testing.T) {
	s := enrolledFixture(t, identity.Account{Username: "mcp-viewer", DisplayName: "Viewer", Role: "viewer"})
	s.mcpNativeLocalAvailable = true
	owner := namedProfileLogin(t, s, "fixture-owner")
	call := func(path string, v any, out any) {
		t.Helper()
		raw, _ := json.Marshal(v)
		w := request(s, "POST", path, string(raw), owner)
		if w.Code != 200 {
			t.Fatal(path, w.Code, w.Body.String())
		}
		if e := json.Unmarshal(w.Body.Bytes(), out); e != nil {
			t.Fatal(e)
		}
	}
	var plan core.Plan
	call("/api/preview", core.Spec{Name: "alpha", Listen: "127.0.0.1:19880", Target: "127.0.0.1:19881", Enabled: false}, &plan)
	var job core.Job
	call("/api/execute", map[string]any{"planId": plan.ID, "key": "mcp-http-service", "confirm": true}, &job)
	w := request(s, "GET", "/api/mcp/grants", "", owner)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var list core.MCPGrantList
	if json.Unmarshal(w.Body.Bytes(), &list) != nil || !list.Available {
		t.Fatal("missing available list")
	}
	var review core.MCPGrantPlan
	call("/api/mcp/grants/preview", core.MCPGrantRequest{Version: list.ConfigVersion, Names: []string{"alpha"}, TTLSeconds: 60}, &review)
	var issued struct {
		Receipt    core.MCPGrantReceipt `json:"receipt"`
		Credential *struct {
			Version  int    `json:"version"`
			Endpoint string `json:"endpoint"`
			Token    string `json:"token"`
		} `json:"credential"`
	}
	body := map[string]any{"planId": review.ID, "key": "mcp-http-issue", "confirm": true}
	call("/api/mcp/grants/execute", body, &issued)
	if issued.Credential == nil || len(issued.Credential.Token) != 64 || issued.Credential.Endpoint != review.Audience {
		t.Fatal("missing bound credential")
	}
	secret := issued.Credential.Token
	read := func(token string, cookie bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "http://127.0.0.1:16666/api/mcp/read", strings.NewReader(`{}`))
		r.RemoteAddr = "127.0.0.1:19999"
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+token)
		if cookie {
			r.AddCookie(owner)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	if w = read(secret, false); w.Code != 200 || !strings.Contains(w.Body.String(), `"name":"alpha"`) {
		t.Fatal("narrow read", w.Code, w.Body.String())
	}
	if w = read(secret, true); w.Code != 401 {
		t.Fatal("mixed cookie accepted", w.Code)
	}
	call("/api/mcp/grants/execute", body, &issued)
	if issued.Credential != nil {
		t.Fatal("replayed secret")
	}
	var revoked core.MCPGrantReceipt
	call("/api/mcp/grants/revoke", map[string]any{"grantId": issued.Receipt.GrantID, "key": "mcp-http-revoke", "confirm": true}, &revoked)
	if w = read(secret, false); w.Code != 401 {
		t.Fatal("revoked read accepted", w.Code)
	}
	if w = request(s, "POST", "/mcp", `{}`, owner); w.Code != 404 {
		t.Fatal("opened HTTP MCP")
	}
}

func TestMCPHTTPStrictAdmissionAndDefaultOff(t *testing.T) {
	s := enrolledFixture(t, identity.Account{Username: "mcp-reader", DisplayName: "Reader", Role: "viewer"})
	owner := namedProfileLogin(t, s, "fixture-owner")
	viewer := namedProfileLogin(t, s, "mcp-reader")
	w := request(s, "GET", "/api/mcp/grants", "", owner)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	var list core.MCPGrantList
	if json.Unmarshal(w.Body.Bytes(), &list) != nil || list.Available || list.Reason != "mcp_native_local_required" {
		t.Fatal("default capability not disabled")
	}
	for _, path := range []string{"preview", "execute", "receipt", "cancel", "revoke"} {
		route := "/api/mcp/grants/" + path
		if w = request(s, "POST", route, `{`, nil); w.Code != 401 {
			t.Fatal("anonymous admission", path, w.Code)
		}
		if w = request(s, "POST", route, `{`, viewer); w.Code != 403 {
			t.Fatal("owner before shape", path, w.Code)
		}
		for _, body := range []string{`null`, `{}`, `{"planId":"x","planId":"y"}`, `{"planId":null}`, `{"PlanId":"x"}`, `{"planId":"x","extra":1}`} {
			if w = request(s, "POST", route, body, owner); w.Code != 400 {
				t.Fatal("strict shape", path, w.Code)
			}
		}
	}
	s.ConfigureMCPNativeLocal(true)
	for _, mutate := range []func(*http.Request){func(r *http.Request) { r.Header.Set("Origin", "http://127.0.0.1:16666") }, func(r *http.Request) { r.Header.Set("Cookie", "owned=x") }, func(r *http.Request) { r.RemoteAddr = "192.168.1.2:1234" }, func(r *http.Request) { r.Header.Add("Authorization", "Bearer "+strings.Repeat("b", 64)) }, func(r *http.Request) { r.Header.Set("Proxy-Authorization", "x") }} {
		r := httptest.NewRequest("POST", "http://127.0.0.1:16666/api/mcp/read", strings.NewReader(`{}`))
		r.RemoteAddr = "127.0.0.1:19000"
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+strings.Repeat("a", 64))
		mutate(r)
		w = httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != 401 {
			t.Fatal("private transport gate", w.Code)
		}
	}
}

// The two state-changing grant calls name the missing confirmation when a
// correctly shaped request withholds it, before any grant is issued or
// revoked. The identifiers below match nothing: reaching the grant store
// would answer differently.
func TestMCPHTTPExecuteAndRevokeNameAMissingConfirmation(t *testing.T) {
	s := enrolledFixture(t, identity.Account{Username: "mcp-reader", DisplayName: "Reader", Role: "viewer"})
	s.mcpNativeLocalAvailable = true
	owner := namedProfileLogin(t, s, "fixture-owner")
	for _, route := range []struct{ path, fields string }{
		{"execute", `{"planId":"plan-missing","key":"mcp-http-service"`},
		{"revoke", `{"grantId":"grant-missing","key":"mcp-http-revoke"`},
	} {
		for _, c := range []struct{ confirm, code string }{
			{`,"confirm":false`, "confirmation_required"},
			{`,"confirm":"true"`, "invalid_input"},
			{`,"confirm":null`, "invalid_input"},
			{`,"confirm":0`, "invalid_input"},
		} {
			w := request(s, "POST", "/api/mcp/grants/"+route.path, route.fields+c.confirm+"}", owner)
			if w.Code != 400 || !strings.Contains(w.Body.String(), `"`+c.code+`"`) {
				t.Fatal(route.path, c.confirm, w.Code, w.Body.String())
			}
		}
		// Leaving the field out is an incomplete request, not a refusal.
		w := request(s, "POST", "/api/mcp/grants/"+route.path, route.fields+"}", owner)
		if w.Code != 400 || !strings.Contains(w.Body.String(), `"invalid_input"`) {
			t.Fatal(route.path, "omitted", w.Code, w.Body.String())
		}
	}
}

// A stalled request body is admitted before reading and occupies only one of
// four slots. A duplicate credential must not occupy another slot.
func TestMCPHTTPReadBudgetsBeforeBody(t *testing.T) {
	s := enrolledFixture(t)
	s.ConfigureMCPNativeLocal(true)
	readers := []*io.PipeReader{}
	writers := []*io.PipeWriter{}
	dones := []chan struct{}{}
	defer func() {
		for _, w := range writers {
			w.Close()
		}
		for _, d := range dones {
			<-d
		}
	}()
	makeReq := func(token string, body io.Reader) *http.Request {
		r := httptest.NewRequest("POST", "http://127.0.0.1:16666/api/mcp/read", body)
		r.RemoteAddr = "127.0.0.1:19999"
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+token)
		return r
	}
	for i := 0; i < 4; i++ {
		rd, wr := io.Pipe()
		readers = append(readers, rd)
		writers = append(writers, wr)
		entered := make(chan struct{})
		body := &mcpObservedBody{Reader: rd, entered: entered}
		r := makeReq(strings.Repeat(string(rune('a'+i)), 64), body)
		d := make(chan struct{})
		dones = append(dones, d)
		go func() { defer close(d); s.ServeHTTP(httptest.NewRecorder(), r) }()
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("body not reached")
		}
		if i == 0 {
			w := httptest.NewRecorder()
			s.ServeHTTP(w, makeReq(strings.Repeat("a", 64), strings.NewReader("{}")))
			if w.Code != 429 {
				t.Errorf("duplicate grant not rejected before body: %d", w.Code)
			}
		}
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, makeReq(strings.Repeat("e", 64), strings.NewReader("{}")))
	if w.Code != 429 {
		t.Errorf("global budget not enforced before body: %d", w.Code)
	}

	for _, wr := range writers {
		wr.Close()
	}
	for _, d := range dones {
		<-d
	}
	s.mcpReadMu.Lock()
	occupied := len(s.mcpReadActive) + len(s.mcpControls)
	s.mcpReadMu.Unlock()
	if occupied != 0 {
		t.Fatal("body failure leaked admission", occupied)
	}
	w = httptest.NewRecorder()
	s.ServeHTTP(w, makeReq(strings.Repeat("e", 64), strings.NewReader("{}")))
	if w.Code != 401 {
		t.Fatal("admission not reusable after body failure", w.Code)
	}
}

type mcpObservedBody struct {
	io.Reader
	entered chan struct{}
	once    sync.Once
}

func (b *mcpObservedBody) Read(p []byte) (int, error) {
	b.once.Do(func() { close(b.entered) })
	return b.Reader.Read(p)
}

func TestMCPHTTPNativeBodyCancellationAndDeadlineRelease(t *testing.T) {
	s := enrolledFixture(t)
	s.ConfigureMCPNativeLocal(true)
	ts := httptest.NewServer(s)
	defer ts.Close()
	waitSlots := func(n int) {
		t.Helper()
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			s.mcpReadMu.Lock()
			v := len(s.mcpReadActive)
			s.mcpReadMu.Unlock()
			if v == n {
				return
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatalf("slots did not reach %d", n)
	}
	start := func() net.Conn {
		t.Helper()
		c, e := net.DialTimeout("tcp", ts.Listener.Addr().String(), time.Second)
		if e != nil {
			t.Fatal(e)
		}
		_, e = fmt.Fprintf(c, "POST /api/mcp/read HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{", s.host, strings.Repeat("a", 64))
		if e != nil {
			c.Close()
			t.Fatal(e)
		}
		waitSlots(1)
		return c
	}
	c := start()
	c.Close()
	waitSlots(0)
	c = start()
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(4 * time.Second))
	resp, e := http.ReadResponse(bufio.NewReader(c), nil)
	if e != nil {
		t.Fatal("body deadline did not return an actual HTTP response", e)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatal("stalled body result", resp.StatusCode)
	}
	waitSlots(0)
}
