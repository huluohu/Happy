package core

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func corsFields(t *testing.T, s Spec, p map[string]any) Spec {
	t.Helper()
	raw, _ := json.Marshal(s)
	var v map[string]any
	json.Unmarshal(raw, &v)
	v["httpCORS"] = p
	raw, _ = json.Marshal(v)
	if e := json.Unmarshal(raw, &s); e != nil {
		t.Fatal(e)
	}
	return s
}
func corsPolicy() map[string]any {
	return map[string]any{"origins": []string{"https://reader.example"}, "methods": []string{"GET", "POST"}, "requestHeaders": []string{"content-type", "x-public"}}
}
func TestCORSValidation(t *testing.T) {
	s := Spec{Name: "cors", Kind: "http", Listen: freeAddress(t), Target: "127.0.0.1:19090"}
	valid := corsFields(t, s, corsPolicy())
	if e := validate(valid); e != nil {
		t.Fatal(e)
	}
	if digest(s) == digest(valid) {
		t.Error("policy missing sealed digest")
	}
	for _, origin := range []string{"*", "null", "https://reader.example/", "HTTPS://reader.example", "https://Reader.example", "https://reader.example:443", "http://reader.example:080", "http://reader.example:0", "https://u:p@reader.example", "https://reader.example?x", "https://reader.example#x", "https://reader.example.", "https://reader.example,https://evil.example", "https://*.example", "file://reader.example", "https://汉.example", "https://[::1%25lo]:18080"} {
		p := corsPolicy()
		p["origins"] = []string{origin}
		if e := validate(corsFields(t, s, p)); e == nil {
			t.Errorf("invalid origin accepted %q", origin)
		}
	}
	for _, field := range []string{"origins", "methods", "requestHeaders"} {
		p := corsPolicy()
		p[field] = []string{"*"}
		if e := validate(corsFields(t, s, p)); e == nil {
			t.Errorf("wildcard %s", field)
		}
	}
	for _, h := range []string{"Authorization", "Cookie", "X-Happy-Session", "X-Api-Key", "X-Forwarded-For", "X-Frame-Options", "X-Key", "X-A\r\nB"} {
		p := corsPolicy()
		p["requestHeaders"] = []string{h}
		if e := validate(corsFields(t, s, p)); e == nil {
			t.Errorf("reserved request header %q", h)
		}
	}
	for _, field := range []string{"origins", "methods", "requestHeaders"} {
		p := corsPolicy()
		p[field] = []string{}
		if field != "requestHeaders" && validate(corsFields(t, s, p)) == nil {
			t.Error("empty", field)
		}
	}
	for _, kind := range []string{"tcp", "udp", "static"} {
		b := valid
		b.Kind = kind
		if e := validate(b); e == nil {
			t.Error("nonproxy accepted", kind)
		}
	}
}
func TestCORSRealPreflightAndResponseBoundary(t *testing.T) {
	var calls atomic.Int32
	var connections atomic.Int32
	probeClosed := make(chan struct{}, 1)
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.Header().Set("Access-Control-Expose-Headers", "*")
		w.Header().Add("Vary", "Accept-Encoding")
		w.Header().Set("Cache-Control", "public,max-age=60")
		io.WriteString(w, "public body")
	}))
	up.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
		if state == http.StateClosed {
			select {
			case probeClosed <- struct{}{}:
			default:
			}
		}
	}
	up.Start()
	defer up.Close()
	g := openTest(t)
	s := corsFields(t, Spec{Name: "cors", Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true}, corsPolicy())
	applyShared(t, g, owner, s, "cors-create")
	// Config preview intentionally makes a TCP reachability check, not an
	// HTTP request. Dial+Close can return before the target has accepted it.
	// Drain that exact pre-existing socket before judging the OPTIONS request.
	select {
	case <-probeClosed:
	case <-time.After(3 * time.Second):
		t.Fatal("expected setup connection did not close")
	}
	if connections.Load() != 1 || calls.Load() != 0 {
		t.Fatal("unexpected target traffic during setup", connections.Load(), calls.Load())
	}
	send := func(method string, headers http.Header) (*http.Response, string) {
		t.Helper()
		req, _ := http.NewRequest(method, "http://"+s.Listen+"/", nil)
		req.Header = headers
		res, e := (&http.Client{Timeout: time.Second}).Do(req)
		if e != nil {
			t.Fatal(e)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		return res, string(body)
	}
	p := http.Header{"Origin": {"https://reader.example"}, "Access-Control-Request-Method": {"POST"}, "Access-Control-Request-Headers": {"X-Public, Content-Type"}}
	before := calls.Load()
	tcpBefore := connections.Load()
	res, body := send("OPTIONS", p)
	if res.StatusCode != 204 || body != "" || calls.Load() != before || connections.Load() != tcpBefore || res.Header.Get("Access-Control-Allow-Origin") != "https://reader.example" || res.Header.Get("Access-Control-Allow-Credentials") != "" || res.Header.Get("Access-Control-Max-Age") != "0" || res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("invalid preflight %v %v body=%q HTTP=%d→%d TCP=%d→%d", res.Status, res.Header, body, before, calls.Load(), tcpBefore, connections.Load())
	}
	for _, v := range []string{"Origin", "Access-Control-Request-Method", "Access-Control-Request-Headers"} {
		if !strings.Contains(strings.ToLower(strings.Join(res.Header.Values("Vary"), ",")), strings.ToLower(v)) {
			t.Error("missing vary", v, res.Header)
		}
	}
	res, body = send("GET", http.Header{"Origin": {"https://reader.example"}})
	if res.StatusCode != 200 || body != "public body" || res.Header.Get("Access-Control-Allow-Origin") != "https://reader.example" || res.Header.Get("Access-Control-Allow-Credentials") != "" || res.Header.Get("Access-Control-Expose-Headers") != "" || res.Header.Get("Cache-Control") != "public,max-age=60" {
		t.Error("upstream bypass", res.Status, res.Header, body)
	}
	vary := strings.ToLower(strings.Join(res.Header.Values("Vary"), ","))
	if !strings.Contains(vary, "origin") || !strings.Contains(vary, "accept-encoding") {
		t.Error("vary overwritten", vary)
	}
	before = calls.Load()
	res, body = send("GET", http.Header{})
	if res.StatusCode != 200 || body != "public body" || calls.Load() != before+1 || res.Header.Get("Access-Control-Allow-Origin") != "" || res.Header.Get("Access-Control-Expose-Headers") != "" || res.Header.Get("Access-Control-Allow-Credentials") != "" || !strings.Contains(strings.ToLower(strings.Join(res.Header.Values("Vary"), ",")), "origin") {
		t.Error("no-origin cache poisoning", res.Header)
	}
	for _, headers := range []http.Header{{"Origin": {"https://evil.example"}}, {"Origin": {"null"}}, {"Origin": {"https://reader.example", "https://evil.example"}}, {"Origin": {"https://reader.example"}, "Cookie": {"ordinary=secret"}}, {"Origin": {"https://reader.example"}, "Authorization": {"Bearer synthetic"}}, {"Origin": {"https://reader.example"}, "Proxy-Authorization": {""}}, {"Access-Control-Request-Method": {"GET"}}} {
		before = calls.Load()
		res, _ = send("GET", headers)
		if res.StatusCode < 400 || res.Header.Get("Access-Control-Allow-Origin") != "" || calls.Load() != before {
			t.Error("denied request proxied", res.Status, res.Header, calls.Load(), before)
		}
	}
	for _, headers := range []http.Header{{"Origin": {"https://reader.example"}, "Access-Control-Request-Method": {"TRACE"}}, {"Origin": {"https://reader.example"}, "Access-Control-Request-Method": {"GET"}, "Access-Control-Request-Headers": {"Authorization"}}, {"Origin": {"https://reader.example"}, "Access-Control-Request-Method": {"GET", "POST"}}, {"Origin": {"https://reader.example"}, "Access-Control-Request-Method": {"GET"}, "Access-Control-Request-Headers": {"X-Public,x-public"}}} {
		before = calls.Load()
		res, _ = send("OPTIONS", headers)
		if res.StatusCode < 400 || res.Header.Get("Access-Control-Allow-Origin") != "" || calls.Load() != before {
			t.Error("bad preflight forwarded", res.Status, res.Header)
		}
	}
}

func TestCORSPreviewRejectsNonCanonicalOriginAndUnicodeHeader(t *testing.T) {
	g := openTest(t)
	s := Spec{Name: "cors", Kind: "http", Listen: freeAddress(t), Target: "127.0.0.1:19090"}
	for _, origin := range []string{"https://xn--a.example", "https://xn--abc", "https://xn--bcher-kva.example", "http://127.1", "http://2130706433", "http://0x7f000001", "http://0177.0.0.1", "http://test.123", "http://[::ffff:127.0.0.1]"} {
		p := corsPolicy()
		p["origins"] = []string{origin}
		if _, e := g.Preview(owner, corsFields(t, s, p)); e == nil {
			t.Error("nonserialized origin accepted", origin)
		}
	}
	p := corsPolicy()
	p["requestHeaders"] = []string{"X-Key"}
	if _, e := g.Preview(owner, corsFields(t, s, p)); e == nil {
		t.Error("canonicalization repaired invalid Unicode header")
	}
}
func TestCORSPreflightRejectsUnicodeHeaderBeforeNormalization(t *testing.T) {
	for _, raw := range []string{"X-Key", "\u00a0X-Key\u00a0"} {
		p := &HTTPCORSPolicy{Origins: []string{"https://reader.example"}, Methods: []string{"GET"}, RequestHeaders: []string{"x-key"}}
		req := httptest.NewRequest("OPTIONS", "http://business.example/", nil)
		req.Header.Set("Origin", p.Origins[0])
		req.Header.Set("Access-Control-Request-Method", "GET")
		req.Header.Set("Access-Control-Request-Headers", raw)
		w := httptest.NewRecorder()
		handled, _, status := corsRequest(w, req, p)
		if !handled || status < 400 || w.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Error("nonASCII header repaired", raw, status, w.Header())
		}
	}
}
func TestCORSSealedSharedLifecycleAndUnknown(t *testing.T) {
	for _, unknown := range []bool{false, true} {
		t.Run(map[bool]string{false: "restart", true: "unknown"}[unknown], func(t *testing.T) {
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
			defer up.Close()
			g := openTest(t)
			listen := freeAddress(t)
			target := strings.TrimPrefix(up.URL, "http://")
			a := corsFields(t, sharedSpec(t, "alpha", listen, "a.example.test", target, ""), corsPolicy())
			bp := corsPolicy()
			bp["origins"] = []string{"https://other.example"}
			b := corsFields(t, sharedSpec(t, "beta", listen, "b.example.test", target, ""), bp)
			plan, e := g.Preview(owner, a)
			if e != nil {
				t.Fatal(e)
			}
			a.HTTPCORS.Origins[0] = "https://caller.example"
			plan.After.HTTPCORS.Methods[0] = "DELETE"
			job, e := g.Execute(owner, plan.ID, "cors-alpha-create")
			if e != nil || job.Status != "succeeded" {
				t.Fatal(job, e)
			}
			a.HTTPCORS.Origins[0] = "https://reader.example"
			applyShared(t, g, owner, b, "cors-beta-create")
			check := func(s Spec, origin string, status int) {
				t.Helper()
				r, _ := http.NewRequest("GET", "http://"+listen, nil)
				r.Host = s.HTTPHost
				r.Header.Set("Origin", origin)
				res, e := (&http.Client{Timeout: time.Second}).Do(r)
				if e != nil {
					t.Fatal(e)
				}
				io.Copy(io.Discard, res.Body)
				res.Body.Close()
				if res.StatusCode != status || status == 200 && res.Header.Get("Access-Control-Allow-Origin") != origin || status != 200 && res.Header.Get("Access-Control-Allow-Origin") != "" {
					t.Fatal(res.Status, res.Header)
				}
			}
			check(a, "https://reader.example", 200)
			check(a, "https://caller.example", 403)
			check(b, "https://reader.example", 403)
			check(b, "https://other.example", 200)
			changed := copySpec(a)
			changed.HTTPCORS.Origins[0] = "https://changed.example"
			if _, e = g.Preview(owner, changed); e == nil || e.Error() != "http_request_policy_change_requires_restart" {
				t.Fatal(e)
			}
			a.Enabled = false
			applyShared(t, g, owner, a, "cors-alpha-stop")
			check(a, "https://reader.example", 503)
			check(b, "https://other.example", 200)
			changed.Enabled = false
			applyShared(t, g, owner, changed, "cors-alpha-edit")
			changed.Enabled = true
			if unknown {
				p, e := g.Preview(owner, changed)
				if e != nil {
					t.Fatal(e)
				}
				g.writer = &failingWriter{path: g.path, at: 2, after: true}
				if _, e = g.Execute(owner, p.ID, "cors-uncertain-start"); e == nil || e.Error() != "outcome_unknown" {
					t.Fatal(e)
				}
				check(a, "https://changed.example", 503)
				check(b, "https://other.example", 200)
				return
			}
			applyShared(t, g, owner, changed, "cors-alpha-start")
			check(a, "https://reader.example", 403)
			check(a, "https://changed.example", 200)
			path := g.path
			g.Close()
			fresh, e := Open(path)
			if e != nil {
				t.Fatal(e)
			}
			defer fresh.Close()
			check(a, "https://changed.example", 200)
			check(b, "https://other.example", 200)
		})
	}
}
func TestCORSTrailerStreamingAndVaryStar(t *testing.T) {
	release := make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Vary", "*")
		w.Header().Set("Trailer", "Access-Control-Allow-Origin, Access-Control-Allow-Credentials, Access-Control-Expose-Headers, X-Checksum")
		w.Header().Set("Access-Control-Expose-Headers", "*")
		w.Header().Set("X-Public", "public")
		io.WriteString(w, "first-")
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.Header().Set("Access-Control-Expose-Headers", "*")
		w.Header().Set("X-Checksum", "kept")
		io.WriteString(w, "last")
	}))
	defer up.Close()
	g := openTest(t)
	s := corsFields(t, Spec{Name: "stream", Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true}, corsPolicy())
	s.HTTPCORS.ExposeHeaders = []string{"x-public"}
	applyShared(t, g, owner, s, "cors-stream")
	req, _ := http.NewRequest("GET", "http://"+s.Listen, nil)
	req.Header.Set("Origin", "https://reader.example")
	res, e := (&http.Client{Timeout: 2 * time.Second}).Do(req)
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	first := make([]byte, 6)
	if _, e = io.ReadFull(res.Body, first); e != nil || string(first) != "first-" {
		t.Fatal("buffered", e)
	}
	close(release)
	last, _ := io.ReadAll(res.Body)
	if string(last) != "last" || res.Header.Get("Vary") != "*" || res.Header.Get("Access-Control-Allow-Origin") != "https://reader.example" || res.Trailer.Get("Access-Control-Allow-Origin") != "" || res.Trailer.Get("Access-Control-Allow-Credentials") != "" || res.Trailer.Get("Access-Control-Expose-Headers") != "" || res.Header.Get("Access-Control-Expose-Headers") != "x-public" || res.Trailer.Get("X-Checksum") != "kept" {
		t.Fatal(res.Header, res.Trailer, string(last))
	}
}
func TestCORSCanonicalCopiesAndSummary(t *testing.T) {
	p := &HTTPCORSPolicy{Origins: []string{"https://b.example", "https://a.example"}, Methods: []string{"POST", "GET"}, RequestHeaders: []string{"X-Public", "Content-Type"}}
	q := canonicalCORS(p)
	if !corsEqual(p, q) {
		t.Fatal("equivalent mismatch")
	}
	q.Origins[0] = "https://changed.example"
	q.Methods[0] = "HEAD"
	q.RequestHeaders[0] = "x-other"
	if p.Origins[0] != "https://b.example" || p.Methods[0] != "POST" || p.RequestHeaders[0] != "X-Public" {
		t.Fatal("copy alias")
	}
	s := Spec{Kind: "http", HTTPCORS: p}
	raw, _ := json.Marshal(SummarizeServices([]Spec{s}))
	if strings.Contains(string(raw), "b.example") || !strings.Contains(string(raw), "httpCORSFingerprint") || !strings.Contains(string(raw), "httpCORSOriginCount\":2") {
		t.Fatal("unsafe/missing summary", string(raw))
	}
}
func TestCORSPreservesWebSocketOwnOrigin(t *testing.T) {
	up := websocketFixture(t)
	g := openTest(t)
	s := corsFields(t, Spec{Name: "socket-cors", Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true, WebSocket: true, WebSocketMaxSeconds: 10}, corsPolicy())
	s.HTTPCORS.ExposeHeaders = []string{"x-public"}
	s.HTTPCORS.Origins = append(s.HTTPCORS.Origins, "http://"+s.Listen)
	applyShared(t, g, owner, s, "cors-socket")
	c, reader, res := dialWebSocket(t, s, "http://"+s.Listen, wsKey)
	defer c.Close()
	if res.StatusCode != 101 || res.Header.Get("Access-Control-Allow-Origin") != "" || res.Header.Get("Access-Control-Expose-Headers") != "" {
		t.Fatal(res.Status, res.Header)
	}
	c.Write([]byte{0x81, 0x82, 1, 2, 3, 4, 'h' ^ 1, 'i' ^ 2})
	header := make([]byte, 2)
	io.ReadFull(reader, header)
	body := make([]byte, int(header[1]&127))
	io.ReadFull(reader, body)
	if string(body) != "echo:hi" {
		t.Fatal(string(body))
	}
}

func TestCORSGzipHEADAndDisabledPassThrough(t *testing.T) {
	var compressed bytes.Buffer
	z := gzip.NewWriter(&compressed)
	z.Write([]byte("public wire body"))
	z.Close()
	encoded := compressed.Bytes()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Length", strconv.Itoa(len(encoded)))
		w.Write(encoded)
	}))
	defer up.Close()
	g := openTest(t)
	s := corsFields(t, Spec{Name: "gzip-cors", Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true}, corsPolicy())
	s.HTTPCORS.ExposeHeaders = []string{"x-public"}
	applyShared(t, g, owner, s, "cors-gzip-create")
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{DisableCompression: true}}
	for _, method := range []string{"GET", "HEAD"} {
		// HEAD is deliberately not allowed in the first policy: approve it while stopped.
		if method == "HEAD" {
			s.Enabled = false
			applyShared(t, g, owner, s, "cors-gzip-stop")
			s.HTTPCORS.Methods = append(s.HTTPCORS.Methods, "HEAD")
			applyShared(t, g, owner, s, "cors-gzip-edit")
			s.Enabled = true
			applyShared(t, g, owner, s, "cors-gzip-restart")
		}
		req, _ := http.NewRequest(method, "http://"+s.Listen, nil)
		req.Header.Set("Origin", "https://reader.example")
		req.Header.Set("Accept-Encoding", "gzip")
		res, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.Header.Get("Access-Control-Allow-Origin") != "https://reader.example" || res.Header.Get("Access-Control-Expose-Headers") != "x-public" || res.Header.Get("Content-Encoding") != "gzip" || res.ContentLength != int64(len(encoded)) || method == "GET" && !bytes.Equal(body, encoded) || method == "HEAD" && len(body) != 0 {
			t.Fatal(res.Status, res.Header, len(body))
		}
	}
	s.Enabled = false
	applyShared(t, g, owner, s, "cors-disable-stop")
	s.HTTPCORS = nil
	applyShared(t, g, owner, s, "cors-disable-edit")
	s.Enabled = true
	applyShared(t, g, owner, s, "cors-disable-enable")
	res, e := client.Get("http://" + s.Listen)
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if res.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatal("legacy upstream policy changed", res.Header)
	}
}
func TestCORSRejectsMalformedPreflightBodyAndBounds(t *testing.T) {
	p := &HTTPCORSPolicy{Origins: []string{"https://reader.example"}, Methods: []string{"GET"}, RequestHeaders: []string{"x-public"}}
	for _, patch := range []func(*http.Request){func(r *http.Request) { r.ContentLength = 1 }, func(r *http.Request) { r.TransferEncoding = []string{"chunked"} }, func(r *http.Request) { r.Header.Set("Access-Control-Request-Headers", strings.Repeat("x", 601)) }, func(r *http.Request) { r.Header["Access-Control-Request-Headers"] = []string{"X-Public", "X-Public"} }} {
		req := httptest.NewRequest("OPTIONS", "http://business.example/", nil)
		req.Header.Set("Origin", p.Origins[0])
		req.Header.Set("Access-Control-Request-Method", "GET")
		patch(req)
		w := httptest.NewRecorder()
		handled, _, status := corsRequest(w, req, p)
		if !handled || status < 400 || w.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Fatal("invalid preflight", status, w.Header())
		}
	}
	base := Spec{Kind: "http", HTTPCORS: p}
	for _, field := range []string{"origins", "methods", "headers"} {
		b := copySpec(base)
		switch field {
		case "origins":
			b.HTTPCORS.Origins = append(b.HTTPCORS.Origins, b.HTTPCORS.Origins[0])
		case "methods":
			b.HTTPCORS.Methods = append(b.HTTPCORS.Methods, "GET")
		case "headers":
			b.HTTPCORS.RequestHeaders = append(b.HTTPCORS.RequestHeaders, "X-Public")
		}
		if validateCORS(b) == nil {
			t.Fatal("duplicate", field)
		}
	}
	b := copySpec(base)
	b.HTTPCORS.Origins = nil
	for i := 0; i < 9; i++ {
		b.HTTPCORS.Origins = append(b.HTTPCORS.Origins, "https://a"+strconv.Itoa(i)+".example")
	}
	if validateCORS(b) == nil {
		t.Fatal("unbounded origins")
	}
	b = copySpec(base)
	b.HTTPCORS.RequestHeaders = nil
	for i := 0; i < 9; i++ {
		b.HTTPCORS.RequestHeaders = append(b.HTTPCORS.RequestHeaders, "X-Item-"+strconv.Itoa(i))
	}
	if validateCORS(b) == nil {
		t.Fatal("unbounded headers")
	}
	b = copySpec(base)
	b.HTTPAction = "redirect"
	if validateCORS(b) == nil {
		t.Fatal("redirect policy hidden")
	}
}
