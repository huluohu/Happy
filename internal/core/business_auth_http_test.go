package core

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestBusinessAuthSessionOriginHostLogoutAndGeneration(t *testing.T) {
	b, s := syntheticBusinessRuntime(t)
	s.HTTPAuth.Mode = "session"
	b.binding.policyDigest = digest(s)
	call := func(method, path, body, origin string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Host = "business.test:18888"
		r.TLS = &tls.ConnectionState{}
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		if method == "POST" {
			serveBusinessAuthTestRoute(t, w, r, s, b)
		} else {
			_, release, _ := b.gate(w, r, s)
			release()
		}
		return w
	}
	form := call("GET", "/.happy-auth/login", "", "", nil)
	match := regexp.MustCompile(`name="csrf" value="([a-f0-9]+)"`).FindStringSubmatch(form.Body.String())
	if len(match) != 2 {
		t.Fatal("no bounded challenge", form.Code)
	}
	body := url.Values{"csrf": {match[1]}, "username": {"visitor"}, "password": {"correct horse synthetic business password"}}.Encode()
	if w := call("POST", "/.happy-auth/login", body, "", nil); w.Code != 403 {
		t.Fatal("missing Origin trusted", w.Code)
	}
	w := call("POST", "/.happy-auth/login", body, "https://business.test:18888", nil)
	if w.Code != 303 {
		t.Fatal("login", w.Code, w.Body.String())
	}
	cookie := w.Result().Cookies()[0]
	if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.Domain != "" {
		t.Fatal("cookie scope")
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.Host = "business.test:18888"
	r.TLS = &tls.ConnectionState{}
	r.AddCookie(cookie)
	out, release, ok := b.gate(httptest.NewRecorder(), r, s)
	defer release()
	if !ok {
		t.Fatal("session rejected")
	}
	r.Host = "other.test:18888"
	_, release2, ok := b.gate(httptest.NewRecorder(), r, s)
	release2()
	if ok {
		t.Fatal("cookie crossed actual host")
	}
	r.Host = "business.test:18888"
	r.AddCookie(cookie)
	_, release3, ok := b.gate(httptest.NewRecorder(), r, s)
	release3()
	if ok {
		t.Fatal("duplicate cookie accepted")
	}
	form = call("GET", "/.happy-auth/login", "", "", cookie)
	match = regexp.MustCompile(`name="csrf" value="([a-f0-9]+)"`).FindStringSubmatch(form.Body.String())
	w = call("POST", "/.happy-auth/logout", url.Values{"csrf": {match[1]}}.Encode(), "https://business.test:18888", cookie)
	if w.Code != 303 {
		t.Fatal("logout", w.Code)
	}
	select {
	case <-out.Context().Done():
	case <-time.After(time.Second):
		t.Fatal("logout did not revoke stream")
	}
}
