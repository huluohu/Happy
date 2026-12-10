package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	fb "happy.local/happy/internal/filebrowser"
)

type fileServerFixture struct {
	s            *Server
	ts           *httptest.Server
	nativeOrigin string
	nativeClient *http.Client
	nativePID    func() int
	cookie       *http.Cookie
	stamp        string
}
type fileHTTPReply struct {
	status int
	header http.Header
	body   []byte
}

func fileManagementServer(t *testing.T, wrap func(http.Handler) http.Handler) *fileServerFixture {
	t.Helper()
	return fileManagementServerOptions(t, wrap, nil)
}
func fileManagementServerOptions(t *testing.T, wrap func(http.Handler) http.Handler, connState func(net.Conn, http.ConnState)) *fileServerFixture {
	t.Helper()
	base, _ := wolHTTPServer(t)
	ts := httptest.NewUnstartedServer(nil)
	s := New(base.gateway, "secret-local-token", ts.Listener.Addr().String(), nil)
	var handler http.Handler = s
	if wrap != nil {
		handler = wrap(handler)
	}
	ts.Config.ConnState = connState
	ts.Config.Handler = handler
	ts.Config.ReadHeaderTimeout = 5 * time.Second
	ts.Config.ReadTimeout = 10 * time.Second
	ts.Config.WriteTimeout = 15 * time.Second
	ts.Config.IdleTimeout = 30 * time.Second
	ts.Config.MaxHeaderBytes = 16 << 10
	ts.Start()
	t.Cleanup(ts.Close)
	f := &fileServerFixture{s: s, ts: ts}
	f.login(t, "fixture-owner")
	return f
}
func (f *fileServerFixture) origin() string {
	if f.nativeOrigin != "" {
		return f.nativeOrigin
	}
	return f.ts.URL
}
func (f *fileServerFixture) call(t *testing.T, method, path string, body []byte, media string) fileHTTPReply {
	t.Helper()
	req, e := http.NewRequest(method, f.origin()+path, bytes.NewReader(body))
	if e != nil {
		t.Fatal(e)
	}
	if media != "" {
		req.Header.Set("Content-Type", media)
	}
	req.Header.Set("Origin", f.origin())
	if f.cookie != nil {
		req.AddCookie(f.cookie)
	}
	if f.stamp != "" {
		req.Header.Set("X-Happy-Session", f.stamp)
	}
	return f.send(t, req)
}
func (f *fileServerFixture) send(t *testing.T, req *http.Request) fileHTTPReply {
	t.Helper()
	client := f.nativeClient
	if client == nil {
		client = f.ts.Client()
	}
	client.Timeout = 20 * time.Second
	res, e := client.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	raw, e := io.ReadAll(io.LimitReader(res.Body, fb.MaxFileBytes+4096))
	if e != nil {
		t.Fatal(e)
	}
	return fileHTTPReply{res.StatusCode, res.Header, raw}
}
func (f *fileServerFixture) json(t *testing.T, path string, v any) fileHTTPReply {
	t.Helper()
	raw, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return f.call(t, "POST", path, raw, "application/json")
}
func (f *fileServerFixture) login(t *testing.T, name string) {
	t.Helper()
	f.cookie = nil
	f.stamp = ""
	mode := f.call(t, "GET", "/api/auth/mode", nil, "")
	res := http.Response{Header: mode.header}
	cookies := res.Cookies()
	if mode.status != 200 || len(cookies) == 0 {
		t.Fatal("missing login intent", mode.status)
	}
	f.cookie = cookies[0]
	reply := f.json(t, "/api/login", map[string]string{"username": name, "password": "synthetic enrolled server fixture"})
	res = http.Response{Header: reply.header}
	cookies = res.Cookies()
	if reply.status != 200 || len(cookies) == 0 {
		t.Fatal("login", reply.status, string(reply.body))
	}
	f.cookie = cookies[0]
	state := f.call(t, "GET", "/api/state", nil, "")
	var v struct {
		SessionStamp string `json:"sessionStamp"`
	}
	if state.status != 200 || json.Unmarshal(state.body, &v) != nil || v.SessionStamp == "" {
		t.Fatal("session stamp", state.status, string(state.body))
	}
	f.stamp = v.SessionStamp
}
func (f *fileServerFixture) initialize(t *testing.T) core.Job {
	t.Helper()
	reply := f.json(t, "/api/files/initialize/preview", fb.InitializeRequest{Version: 0})
	var plan fb.InitPlan
	if reply.status != 200 || fb.DecodeExact(reply.body, &plan) != nil {
		t.Fatal("initialize preview", reply.status, string(reply.body))
	}
	reply = f.json(t, "/api/files/initialize/execute", fb.InitExecuteRequest{PlanID: plan.ID, Key: "k-" + strings.Repeat("a", 32)})
	var job core.Job
	if reply.status != 200 || json.Unmarshal(reply.body, &job) != nil || job.Status != "succeeded" || job.Version != 0 || job.PlanID != plan.ID || job.Digest != plan.Digest {
		t.Fatal("initialize execute", reply.status, string(reply.body))
	}
	return job
}
func (f *fileServerFixture) publish(t *testing.T, name string, body []byte, key string) fb.Item {
	t.Helper()
	reply := f.json(t, "/api/files/stages", fb.ReserveRequest{Name: name, Bytes: int64(len(body))})
	var stage fb.Stage
	if reply.status != 201 || fb.DecodeExact(reply.body, &stage) != nil {
		t.Fatal("reserve", reply.status, string(reply.body))
	}
	req, _ := http.NewRequest("POST", f.origin()+"/api/files/stages/body", bytes.NewReader(body))
	req.Header.Set("Origin", f.origin())
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Happy-Session", f.stamp)
	req.Header.Set("X-Happy-File-Stage", stage.ID)
	req.AddCookie(f.cookie)
	reply = f.send(t, req)
	if reply.status != 200 || fb.DecodeExact(reply.body, &stage) != nil || stage.Status != "ready" {
		t.Fatal("upload", reply.status, string(reply.body))
	}
	reply = f.call(t, "GET", "/api/files", nil, "")
	var snap fb.Snapshot
	if reply.status != 200 || fb.DecodeExact(reply.body, &snap) != nil {
		t.Fatal("snapshot", reply.status, string(reply.body))
	}
	reply = f.json(t, "/api/files/preview", fb.Mutation{Operation: "publish", Version: snap.Version, StageID: stage.ID})
	var plan fb.Plan
	if reply.status != 200 || fb.DecodeExact(reply.body, &plan) != nil {
		t.Fatal("publish preview", reply.status, string(reply.body))
	}
	reply = f.json(t, "/api/files/execute", fb.ExecuteRequest{PlanID: plan.ID, Key: key})
	var receipt fb.Receipt
	if reply.status != 200 || fb.DecodeExact(reply.body, &receipt) != nil || receipt.Status != "committed" {
		t.Fatal("publish execute", reply.status, string(reply.body))
	}
	return receipt.After
}
func TestFileHTTPClosedContract(t *testing.T) {
	f := fileManagementServer(t, nil)
	reply := f.call(t, "GET", "/api/files", nil, "")
	if reply.status != 409 || string(reply.body) != `{"code":"files_conflict"}` {
		t.Fatal("uninitialized contract", reply.status, string(reply.body))
	}
	for _, tc := range []struct {
		name, path, method, media, body string
		status                          int
	}{
		{"query", "/api/files/initialize/preview?x=1", "POST", "application/json", `{"version":0}`, 400},
		{"escaped", "/api/files/initialize/%70review", "POST", "application/json", `{"version":0}`, 400},
		{"slash", "/api/files/initialize/preview/", "POST", "application/json", `{"version":0}`, 404},
		{"head", "/api/files", "HEAD", "", "", 405},
		{"case", "/api/files/initialize/preview", "POST", "application/json", `{"Version":0}`, 400},
		{"duplicate", "/api/files/initialize/preview", "POST", "application/json", `{"version":0,"version":0}`, 400},
		{"unknown", "/api/files/initialize/preview", "POST", "application/json", `{"version":0,"extra":true}`, 400},
		{"null", "/api/files/initialize/preview", "POST", "application/json", `{"version":null}`, 400},
		{"surrogate", "/api/files/initialize/receipt", "POST", "application/json", `{"planId":"\ud800"}`, 400},
		{"unsafe", "/api/files/initialize/preview", "POST", "application/json", `{"version":9007199254740992}`, 400},
		{"media", "/api/files/initialize/preview", "POST", "text/plain", `{"version":0}`, 415},
		{"size", "/api/files/initialize/preview", "POST", "application/json", strings.Repeat(" ", 4097), 413},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := f.call(t, tc.method, tc.path, []byte(tc.body), tc.media)
			if v.status != tc.status {
				t.Fatal(v.status, string(v.body))
			}
			if tc.method != "HEAD" {
				var e fb.ErrorResponse
				if len(v.body) > 1024 || fb.DecodeExact(v.body, &e) != nil {
					t.Fatal("unbounded error", string(v.body))
				}
			}
		})
	}
	for _, name := range []string{"missing-stamp", "wrong-stamp", "missing-cookie", "origin", "fetch", "range", "encoding"} {
		t.Run(name, func(t *testing.T) {
			req, _ := http.NewRequest("POST", f.ts.URL+"/api/files/initialize/preview", strings.NewReader(`{"version":0}`))
			req.Header.Set("Origin", f.ts.URL)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Happy-Session", f.stamp)
			req.AddCookie(f.cookie)
			want := 403
			switch name {
			case "missing-stamp":
				req.Header.Del("X-Happy-Session")
				want = 401
			case "wrong-stamp":
				req.Header.Set("X-Happy-Session", "wrong")
				want = 401
			case "missing-cookie":
				req.Header.Del("Cookie")
				want = 401
			case "origin":
				req.Header.Set("Origin", "http://other.invalid")
			case "fetch":
				req.Header.Set("Sec-Fetch-Site", "cross-site")
			case "range":
				req.Header.Set("Range", "bytes=0-1")
				want = 416
			case "encoding":
				req.Header.Set("Content-Encoding", "gzip")
				want = 415
			}
			v := f.send(t, req)
			if v.status != want {
				t.Fatal(v.status, string(v.body))
			}
		})
	}
}
func TestFileHTTPInitializationAndCapability(t *testing.T) {
	f := fileManagementServer(t, nil)
	before := f.call(t, "GET", "/api/state", nil, "")
	var state map[string]json.RawMessage
	if json.Unmarshal(before.body, &state) != nil {
		t.Fatal("state")
	}
	var cap map[string]bool
	if json.Unmarshal(state["fileBrowser"], &cap) != nil || len(cap) != 3 || !cap["available"] || cap["initialized"] || cap["blocked"] {
		t.Fatal("capability", string(before.body))
	}
	job := f.initialize(t)
	reply := f.json(t, "/api/files/initialize/receipt", fb.InitPlanRequest{PlanID: job.PlanID})
	var got core.Job
	if reply.status != 200 || json.Unmarshal(reply.body, &got) != nil || got.ID != job.ID || got.Version != 0 {
		t.Fatal("receipt", reply.status, string(reply.body))
	}
	after := f.call(t, "GET", "/api/state", nil, "")
	if json.Unmarshal(after.body, &state) != nil || json.Unmarshal(state["fileBrowser"], &cap) != nil || len(cap) != 3 || !cap["initialized"] || cap["blocked"] || string(state["schema"]) != "19" || string(state["version"]) != "0" || string(state["appliedVersion"]) != "0" {
		t.Fatal("ready capability", string(after.body))
	}
	for _, name := range []string{"scoped-owner", "scoped-viewer"} {
		f.login(t, name)
		reply = f.call(t, "GET", "/api/files", nil, "")
		if reply.status != 403 {
			t.Fatal("restricted files", name, reply.status, string(reply.body))
		}
		reply = f.call(t, "GET", "/api/state", nil, "")
		if json.Unmarshal(reply.body, &state) != nil || json.Unmarshal(state["fileBrowser"], &cap) != nil || cap["available"] {
			t.Fatal("restricted capability")
		}
	}
}
func TestFileDownloadHeaders(t *testing.T) {
	f := fileManagementServer(t, nil)
	f.initialize(t)
	original := []byte("<html>\x00\xffprivate original</html>")
	item := f.publish(t, "文件 résumé.html", original, "k-"+strings.Repeat("b", 32))
	reply := f.json(t, "/api/files/download", fb.DownloadRequest{FileID: item.ID, Revision: item.Revision, SHA256: item.SHA256})
	if reply.status != 200 || !bytes.Equal(reply.body, original) {
		t.Fatal("download bytes", reply.status, string(reply.body))
	}
	for key, want := range map[string]string{"Content-Type": "application/octet-stream", "Content-Length": fmt.Sprint(len(original)), "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Content-Security-Policy": "default-src 'none'; sandbox", "Content-Disposition": `attachment; filename="download.bin"; filename*=UTF-8''%E6%96%87%E4%BB%B6%20r%C3%A9sum%C3%A9.html`} {
		if reply.header.Get(key) != want {
			t.Fatalf("%s: %q", key, reply.header.Get(key))
		}
	}
}
