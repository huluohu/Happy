package core

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func headerFields(t *testing.T, s Spec, rows ...map[string]string) Spec {
	t.Helper()
	raw, _ := json.Marshal(s)
	var object map[string]any
	json.Unmarshal(raw, &object)
	object["httpResponseHeaders"] = rows
	raw, _ = json.Marshal(object)
	if e := json.Unmarshal(raw, &s); e != nil {
		t.Fatal(e)
	}
	return s
}
func headerRow(name, value string) map[string]string {
	return map[string]string{"name": name, "value": value}
}
func TestResponseHeadersValidationAndSealing(t *testing.T) {
	base := Spec{Name: "headers", Kind: "http", Listen: freeAddress(t), Target: "127.0.0.1:19090"}
	valid := headerFields(t, base, headerRow("x-demo", "public"), headerRow("X-Content-Type-Options", "nosniff"))
	if e := validate(valid); e != nil {
		t.Fatal(e)
	}
	for _, row := range []map[string]string{headerRow("Content-Length", "1"), headerRow("Connection", "close"), headerRow("Content-Encoding", "gzip"), headerRow("Set-Cookie", "happy_session=x"), headerRow("Authorization", "x"), headerRow("Access-Control-Allow-Origin", "*"), headerRow("X-Happy-Session", "x"), headerRow("X-Forwarded-For", "x"), headerRow("X-Accel-Redirect", "/api"), headerRow("Bad Name", "x"), headerRow("X-Key", "x"), headerRow("X-Test\r\nOther", "x"), headerRow("X-Test", "x\r\nOther:x"), headerRow("X-Test", "x\t"), headerRow("X-Test", "中文"), headerRow("X-Test", " value"), headerRow("X-Frame-Options", "ALLOWALL"), headerRow("X-Test", strings.Repeat("x", 1025))} {
		if e := validate(headerFields(t, base, row)); e == nil {
			t.Errorf("invalid header accepted: %q", row)
		}
	}
	if e := validate(headerFields(t, base, headerRow("X-Demo", "a"), headerRow("x-demo", "b"))); e == nil {
		t.Error("case duplicate accepted")
	}
	if digest(base) == digest(valid) {
		t.Error("headers absent from sealed digest")
	}
}
func TestResponseHeadersRealSingleValueAndCookiePreservation(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("X-Demo", "old-one")
		w.Header().Add("X-Demo", "old-two")
		w.Header().Add("X-Other", "one")
		w.Header().Add("X-Other", "two")
		w.Header().Add("Set-Cookie", "ordinary=one")
		w.Header().Add("Set-Cookie", "ordinary2=two")
		w.Header().Add("Set-Cookie", "happy_session=invalid")
		w.WriteHeader(418)
		io.WriteString(w, "exact upstream body")
	}))
	defer up.Close()
	g := openTest(t)
	s := Spec{Name: "headers", Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true}
	s = headerFields(t, s, headerRow("x-demo", "public"))
	applyShared(t, g, owner, s, "headers-create")
	res, e := http.Get("http://" + s.Listen + "/")
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if values := res.Header.Values("X-Demo"); len(values) != 1 || values[0] != "public" {
		t.Error("fixed single value absent", values)
	}
	if len(res.Header.Values("X-Other")) != 2 || len(res.Cookies()) != 2 || res.StatusCode != 418 || string(body) != "exact upstream body" {
		t.Fatal("unrelated response changed", res.Header, string(body))
	}
}

func TestResponseHeadersApprovalCopyAndLifecycle(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	defer up.Close()
	g := openTest(t)
	s := Spec{Name: "headers", Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true}
	s = headerFields(t, s, headerRow("x-demo", "public"))
	plan, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	s.HTTPResponseHeaders[0].Value = "caller"
	plan.After.HTTPResponseHeaders[0].Value = "changed-after-review"
	job, e := g.Execute(owner, plan.ID, "header-create")
	if e != nil || job.Status != "succeeded" {
		t.Fatal(job, e)
	}
	res, e := http.Get("http://" + s.Listen)
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if res.Header.Get("X-Demo") != "public" {
		t.Error("caller mutated sealed policy", res.Header)
	}
	saved, _ := g.Snapshot(owner)
	next := copySpec(saved.Services[0])
	next.HTTPResponseHeaders[0].Value = "next"
	if _, e = g.Preview(owner, next); e == nil || e.Error() != "http_request_policy_change_requires_restart" {
		t.Fatal("live policy changed", e)
	}
}
func TestResponseHeadersStreamingTrailersCannotOverride(t *testing.T) {
	release := make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Trailer", "X-Demo, X-Checksum, Set-Cookie")
		w.Header().Set("X-Demo", "old")
		io.WriteString(w, "first-")
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		w.Header().Set("X-Demo", "late")
		w.Header().Set("X-Checksum", "public-checksum")
		w.Header().Add("Set-Cookie", "happy_session=invalid")
		w.Header().Add("Set-Cookie", "ordinary=public")
		io.WriteString(w, "last")
	}))
	defer up.Close()
	g := openTest(t)
	s := headerFields(t, Spec{Name: "stream", Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true}, headerRow("X-Demo", "public"))
	applyShared(t, g, owner, s, "stream-create")
	res, e := (&http.Client{Timeout: 2 * time.Second}).Get("http://" + s.Listen)
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	first := make([]byte, 6)
	if _, e = io.ReadFull(res.Body, first); e != nil || string(first) != "first-" {
		t.Fatal("response buffered", string(first), e)
	}
	close(release)
	last, _ := io.ReadAll(res.Body)
	if string(last) != "last" || res.Header.Get("X-Demo") != "public" {
		t.Fatal(string(last), res.Header)
	}
	if len(res.Trailer.Values("X-Demo")) != 0 || res.Trailer.Get("X-Checksum") != "public-checksum" {
		t.Error("configured trailer override/unrelated trailer loss", res.Trailer)
	}
	for _, value := range res.Trailer.Values("Set-Cookie") {
		if strings.Contains(value, "happy_session") {
			t.Error("management cookie in trailer")
		}
	}
}
func TestResponseHeadersGzipHEADAndLocalErrors(t *testing.T) {
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	writer.Write([]byte("exact payload"))
	writer.Close()
	encoded := compressed.Bytes()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Length", strconv.Itoa(len(encoded)))
		w.Write(encoded)
	}))
	defer up.Close()
	g := openTest(t)
	s := headerFields(t, Spec{Name: "gzip", Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true}, headerRow("X-Demo", "public"))
	applyShared(t, g, owner, s, "gzip-create")
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{DisableCompression: true}}
	for _, method := range []string{"GET", "HEAD"} {
		req, _ := http.NewRequest(method, "http://"+s.Listen, nil)
		req.Header.Set("Accept-Encoding", "gzip")
		res, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.Header.Get("X-Demo") != "public" || res.Header.Get("Content-Encoding") != "gzip" || res.ContentLength != int64(len(encoded)) || method == "GET" && !bytes.Equal(body, encoded) || method == "HEAD" && len(body) != 0 {
			t.Fatal("framing/compression changed", method, res.Header, len(body))
		}
	}
	up.Close()
	res, e := client.Get("http://" + s.Listen)
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if res.StatusCode != 502 || res.Header.Get("X-Demo") != "" {
		t.Fatal("local error disguised", res.Status, res.Header)
	}
}
func TestResponseHeadersSkipWebSocketHandshake(t *testing.T) {
	up := websocketFixture(t)
	g := openTest(t)
	s := headerFields(t, Spec{Name: "socket", Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true, WebSocket: true, WebSocketMaxSeconds: 10}, headerRow("X-Demo", "public"))
	applyShared(t, g, owner, s, "socket-create")
	c, reader, res := dialWebSocket(t, s, "http://"+s.Listen, wsKey)
	defer c.Close()
	if res.StatusCode != 101 || res.Header.Get("X-Demo") != "" {
		t.Fatal("handshake rewritten", res.Status, res.Header)
	}
	c.Write([]byte{0x81, 0x82, 1, 2, 3, 4, 'h' ^ 1, 'i' ^ 2})
	header := make([]byte, 2)
	io.ReadFull(reader, header)
	data := make([]byte, int(header[1]&127))
	io.ReadFull(reader, data)
	if string(data) != "echo:hi" {
		t.Fatal("websocket broken", string(data))
	}
}

func TestResponseHeadersSummaryAndBounds(t *testing.T) {
	base := Spec{Name: "headers", Kind: "http", Listen: freeAddress(t), Target: "127.0.0.1:19090"}
	s := headerFields(t, base, headerRow("X-Demo", "public-value-not-for-model"))
	raw, _ := json.Marshal(SummarizeServices([]Spec{s}))
	if !strings.Contains(string(raw), "X-Demo") || strings.Contains(string(raw), "public-value-not-for-model") {
		t.Error("summary did not project safe names only", string(raw))
	}
	rows := []map[string]string{}
	for i := 0; i < 9; i++ {
		rows = append(rows, headerRow("X-Item-"+strconv.Itoa(i), "value"))
	}
	if e := validate(headerFields(t, base, rows...)); e == nil {
		t.Error("header count unbounded")
	}
	rows = rows[:4]
	for i := range rows {
		rows[i]["value"] = strings.Repeat("x", 1024)
	}
	if e := validate(headerFields(t, base, rows...)); e == nil {
		t.Error("aggregate unbounded")
	}
	for _, kind := range []string{"tcp", "static", "udp"} {
		bad := s
		bad.Kind = kind
		if e := validate(bad); e == nil {
			t.Error("nonHTTP hidden policy", kind)
		}
	}
	redirect := redirectSpec(t, "http://127.0.0.1:19090/fixed", 302, "drop")
	redirect = headerFields(t, redirect, headerRow("X-Demo", "value"))
	if e := validate(redirect); e == nil {
		t.Error("redirect ignored proxy-only policy")
	}
}

func TestResponseHeadersSharedPersistenceAndUnknown(t *testing.T) {
	for _, unknown := range []bool{false, true} {
		t.Run(strconv.FormatBool(unknown), func(t *testing.T) {
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
			defer up.Close()
			g := openTest(t)
			listen := freeAddress(t)
			target := strings.TrimPrefix(up.URL, "http://")
			a := sharedSpec(t, "alpha", listen, "a.example.test", target, "")
			a.HTTPResponseHeaders = []HTTPResponseHeader{{"X-Demo", "alpha"}}
			b := sharedSpec(t, "beta", listen, "b.example.test", target, "")
			b.HTTPResponseHeaders = []HTTPResponseHeader{{"X-Demo", "beta"}}
			check := func(s Spec, status int, value string) {
				t.Helper()
				req, _ := http.NewRequest("GET", "http://"+listen, nil)
				req.Host = s.HTTPHost
				res, e := (&http.Client{Timeout: time.Second}).Do(req)
				if e != nil {
					t.Fatal(e)
				}
				io.Copy(io.Discard, res.Body)
				res.Body.Close()
				if res.StatusCode != status || res.Header.Get("X-Demo") != value {
					t.Fatal("rule isolation", res.Status, res.Header)
				}
			}
			applyShared(t, g, owner, a, "headers-a")
			applyShared(t, g, owner, b, "headers-b")
			check(a, 200, "alpha")
			check(b, 200, "beta")
			a.Enabled = false
			applyShared(t, g, owner, a, "stop")
			check(a, 503, "")
			check(b, 200, "beta")
			a.HTTPResponseHeaders[0].Value = "changed"
			applyShared(t, g, owner, a, "edit-stopped")
			a.Enabled = true
			if unknown {
				plan, e := g.Preview(owner, a)
				if e != nil {
					t.Fatal(e)
				}
				g.writer = &failingWriter{path: g.path, at: 2, after: true}
				if _, e = g.Execute(owner, plan.ID, "uncertain-enable"); e == nil || e.Error() != "outcome_unknown" {
					t.Fatal(e)
				}
				check(a, 503, "")
				check(b, 200, "beta")
				return
			}
			applyShared(t, g, owner, a, "enable")
			check(a, 200, "changed")
			check(b, 200, "beta")
			path := g.path
			g.Close()
			fresh, e := Open(path)
			if e != nil {
				t.Fatal(e)
			}
			defer fresh.Close()
			check(a, 200, "changed")
			check(b, 200, "beta")
		})
	}
}
func TestResponseHeadersCanonicalEqualityAndNoPolicyTrailers(t *testing.T) {
	a := []HTTPResponseHeader{{"x-b", ""}, {"X-A", "value"}}
	b := []HTTPResponseHeader{{"x-a", "value"}, {"X-B", ""}}
	if !responseHeadersEqual(a, b) || !responseHeadersEqual(nil, []HTTPResponseHeader{}) {
		t.Fatal("equivalent policy unequal")
	}
	c := canonicalResponseHeaders(a)
	c[0].Value = "changed"
	if a[1].Value != "value" {
		t.Fatal("canonical alias")
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Trailer", "Set-Cookie, X-Other")
		io.WriteString(w, "body")
		w.Header().Add("Set-Cookie", "happy_session=forbidden")
		w.Header().Add("Set-Cookie", "ordinary=public")
		w.Header().Set("X-Other", "kept")
	}))
	defer up.Close()
	g := openTest(t)
	s := Spec{Name: "plain", Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true}
	applyShared(t, g, owner, s, "plain")
	res, e := http.Get("http://" + s.Listen)
	if e != nil {
		t.Fatal(e)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
	if res.Trailer.Get("X-Other") != "kept" || len(res.Trailer.Values("Set-Cookie")) != 1 || res.Trailer.Get("Set-Cookie") != "ordinary=public" {
		t.Fatal(res.Trailer)
	}
}
