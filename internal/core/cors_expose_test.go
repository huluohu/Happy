package core

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func exposureSpec(t *testing.T, s Spec, names ...string) Spec {
	p := corsPolicy()
	p["exposeHeaders"] = names
	return corsFields(t, s, p)
}
func TestCORSExposeValidationAndSeal(t *testing.T) {
	base := Spec{Name: "expose", Kind: "http", Listen: freeAddress(t), Target: "127.0.0.1:19090"}
	old := corsFields(t, base, corsPolicy())
	s := exposureSpec(t, base, "X-Public", "ETag")
	if e := validate(s); e != nil {
		t.Fatal(e)
	}
	if digest(old) == digest(s) {
		t.Error("exposure absent from sealed policy")
	}
	for _, name := range []string{"*", "Set-Cookie", "Cookie", "Authorization", "Proxy-Authenticate", "X-Happy-Session", "X-Forwarded-For", "X-Api-Key", "X-Access-Token", "X-Refresh-Token", "X-Client-Secret", "X-Encryption-Key", "X-User-Password", "X-Response-Credentials", "X-Secret", "X-Token", "X-Session", "X-Key", "X-Credential", "Connection", "Content-Length", "Content-Encoding", "Access-Control-Allow-Origin", "Sec-WebSocket-Accept", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy", "X-Public-Kind", "X-Key", "X-Value\r\nOther", "X--Bad", strings.Repeat("X", 65)} {
		if validate(exposureSpec(t, base, name)) == nil {
			t.Errorf("reserved/invalid exposure accepted %q", name)
		}
	}
	if validate(exposureSpec(t, base, "X-Public", "x-public")) == nil {
		t.Error("case duplicate accepted")
	}
	names := []string{}
	for i := 0; i < 9; i++ {
		names = append(names, "X-Public-"+string(rune('a'+i)))
	}
	if validate(exposureSpec(t, base, names...)) == nil {
		t.Error("count unbounded")
	}
	g := openTest(t)
	if _, e := g.Preview(owner, exposureSpec(t, base, "X-Public-Kind")); e == nil {
		t.Error("Preview repaired Unicode")
	}
}
func TestCORSExposeRealFinalOnly(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.Header().Set("Access-Control-Expose-Headers", "*")
		w.Header().Set("X-Public", "dynamic-public")
		w.Header().Set("X-Hidden", "unlisted")
		w.Header().Set("ETag", "\"public-tag\"")
		w.Header().Set("Cache-Control", "public,max-age=60")
		w.Header().Set("Vary", "Accept-Encoding")
		io.WriteString(w, "public body")
	}))
	defer up.Close()
	g := openTest(t)
	s := exposureSpec(t, Spec{Name: "expose", Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true}, "X-Public", "X-Fixed", "ETag")
	s.HTTPResponseHeaders = []HTTPResponseHeader{{Name: "X-Fixed", Value: "fixed-public"}}
	applyShared(t, g, owner, s, "expose-create")
	send := func(method, origin string, headers http.Header) *http.Response {
		t.Helper()
		r, _ := http.NewRequest(method, "http://"+s.Listen, nil)
		r.Header = headers
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		res, e := (&http.Client{Timeout: time.Second}).Do(r)
		if e != nil {
			t.Fatal(e)
		}
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
		return res
	}
	res := send("GET", "https://reader.example", http.Header{})
	if res.StatusCode != 200 || res.Header.Get("Access-Control-Expose-Headers") != "etag, x-fixed, x-public" || len(res.Header.Values("Access-Control-Expose-Headers")) != 1 || res.Header.Get("Access-Control-Allow-Credentials") != "" || res.Header.Get("X-Fixed") != "fixed-public" || res.Header.Get("X-Public") != "dynamic-public" || res.Header.Get("X-Hidden") != "unlisted" || res.Header.Get("Cache-Control") != "public,max-age=60" {
		t.Fatal("unapproved or missing exposure", res.Status, res.Header)
	}
	for _, tc := range []struct {
		method, origin string
		headers        http.Header
	}{{"GET", "", http.Header{}}, {"GET", "https://denied.example", http.Header{}}, {"OPTIONS", "https://reader.example", http.Header{"Access-Control-Request-Method": {"GET"}}}} {
		res = send(tc.method, tc.origin, tc.headers)
		expected := http.StatusOK
		if tc.origin == "https://denied.example" {
			expected = 403
		}
		if tc.method == "OPTIONS" {
			expected = 204
		}
		if res.StatusCode != expected || res.Header.Get("Access-Control-Expose-Headers") != "" {
			t.Error("exposure outside actual approved response", res.Status, res.Header)
		}
	}
	up.Close()
	res = send("GET", "https://reader.example", http.Header{})
	if res.StatusCode != 502 || res.Header.Get("Access-Control-Expose-Headers") != "" {
		t.Error("local error exposed", res.Status, res.Header)
	}
	raw, _ := json.Marshal(SummarizeServices([]Spec{s}))
	if strings.Contains(string(raw), "x-public") || strings.Contains(string(raw), "dynamic-public") {
		t.Fatal("summary leaked raw policy", string(raw))
	}
}
func TestCORSExposeCanonicalCopiesLifecycleAndUnknown(t *testing.T) {
	for _, unknown := range []bool{false, true} {
		t.Run(map[bool]string{false: "restart", true: "unknown"}[unknown], func(t *testing.T) {
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Public", "public")
				w.Header().Set("X-Other", "other")
				w.Header().Set("ETag", "\"public-tag\"")
				io.WriteString(w, "body")
			}))
			defer up.Close()
			g := openTest(t)
			listen := freeAddress(t)
			target := strings.TrimPrefix(up.URL, "http://")
			a := exposureSpec(t, sharedSpec(t, "alpha", listen, "a.example.test", target, ""), "X-Public")
			b := exposureSpec(t, sharedSpec(t, "beta", listen, "b.example.test", target, ""), "X-Other")
			p, e := g.Preview(owner, a)
			if e != nil {
				t.Fatal(e)
			}
			a.HTTPCORS.ExposeHeaders[0] = "X-Input"
			p.After.HTTPCORS.ExposeHeaders[0] = "x-plan"
			job, e := g.Execute(owner, p.ID, "expose-alpha-create")
			if e != nil || job.Status != "succeeded" {
				t.Fatal(job, e)
			}
			a.HTTPCORS.ExposeHeaders[0] = "X-Public"
			applyShared(t, g, owner, b, "expose-beta-create")
			check := func(s Spec, status int, expose string) {
				t.Helper()
				r, _ := http.NewRequest("GET", "http://"+listen, nil)
				r.Host = s.HTTPHost
				r.Header.Set("Origin", "https://reader.example")
				res, e := (&http.Client{Timeout: time.Second}).Do(r)
				if e != nil {
					t.Fatal(e)
				}
				io.Copy(io.Discard, res.Body)
				res.Body.Close()
				if res.StatusCode != status || res.Header.Get("Access-Control-Expose-Headers") != expose {
					t.Fatal(res.Status, res.Header)
				}
			}
			check(a, 200, "x-public")
			check(b, 200, "x-other")
			changed := copySpec(a)
			changed.HTTPCORS.ExposeHeaders[0] = "ETag"
			if _, e = g.Preview(owner, changed); e == nil || e.Error() != "http_request_policy_change_requires_restart" {
				t.Fatal(e)
			}
			a.Enabled = false
			applyShared(t, g, owner, a, "expose-alpha-stop")
			check(a, 503, "")
			check(b, 200, "x-other")
			changed.Enabled = false
			applyShared(t, g, owner, changed, "expose-alpha-edit")
			changed.Enabled = true
			if unknown {
				p, e = g.Preview(owner, changed)
				if e != nil {
					t.Fatal(e)
				}
				g.writer = &failingWriter{path: g.path, at: 2, after: true}
				if _, e = g.Execute(owner, p.ID, "expose-uncertain-enable"); e == nil || e.Error() != "outcome_unknown" {
					t.Fatal(e)
				}
				check(a, 503, "")
				check(b, 200, "x-other")
				return
			}
			applyShared(t, g, owner, changed, "expose-alpha-enable")
			check(a, 200, "etag")
			check(b, 200, "x-other")
			path := g.path
			g.Close()
			fresh, e := Open(path)
			if e != nil {
				t.Fatal(e)
			}
			defer fresh.Close()
			check(a, 200, "etag")
			check(b, 200, "x-other")
		})
	}
	p := &HTTPCORSPolicy{Origins: []string{"https://reader.example"}, Methods: []string{"GET"}, ExposeHeaders: []string{"X-Public", "ETag"}}
	q := canonicalCORS(p)
	if !corsEqual(p, q) {
		t.Fatal("case/order mismatch")
	}
	q.ExposeHeaders[0] = "x-other"
	if p.ExposeHeaders[1] != "ETag" {
		t.Fatal("canonical copy alias")
	}
	x := copyCORS(p)
	x.ExposeHeaders = nil
	y := copyCORS(p)
	y.ExposeHeaders = []string{}
	if !corsEqual(x, y) {
		t.Fatal("nil/empty mismatch")
	}
	a, _ := json.Marshal(SummarizeServices([]Spec{{Kind: "http", HTTPCORS: p}}))
	b, _ := json.Marshal(SummarizeServices([]Spec{{Kind: "http", HTTPCORS: x}}))
	if string(a) == string(b) || strings.Contains(string(a), "x-public") || !strings.Contains(string(a), "httpCORSExposeCount\":2") {
		t.Fatal("unsafe/missing summary", string(a), string(b))
	}
}
