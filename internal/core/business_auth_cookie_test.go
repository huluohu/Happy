package core

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBusinessAuthCookieNeverReachesPublicSiblingOrOtherPort(t *testing.T) {
	g, p := credentialGateway(t)
	captured := make(chan string, 2)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { captured <- r.Header.Get("Cookie"); w.WriteHeader(204) }))
	defer up.Close()
	first := freeAddress(t)
	protected := Spec{Name: "protected", Kind: "http", Listen: first, Target: strings.TrimPrefix(up.URL, "http://"), HTTPAuth: &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "session"}}
	plan, e := g.Preview(p, protected)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "cookie-reservation"); e != nil {
		t.Fatal(e)
	}
	for i, listen := range []string{first, freeAddress(t)} {
		s := Spec{Name: []string{"public-sibling", "public-other-port"}[i], Kind: "http", Listen: listen, Target: strings.TrimPrefix(up.URL, "http://"), HTTPPathPrefix: "/public", Enabled: true}
		plan, e = g.Preview(p, s)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = g.Execute(p, plan.ID, s.Name); e != nil {
			t.Fatal(e)
		}
		r, _ := http.NewRequest("GET", "http://"+listen+"/public", nil)
		r.AddCookie(&http.Cookie{Name: "__Secure-happy-business-synthetic", Value: "synthetic-business-bearer"})
		r.AddCookie(&http.Cookie{Name: "application", Value: "keep-me"})
		res, e := http.DefaultClient.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		res.Body.Close()
		value := <-captured
		if strings.Contains(value, "happy-business") || strings.Contains(value, "synthetic-business-bearer") || !strings.Contains(value, "application=keep-me") {
			t.Fatal("public route leaked business cookie or removed app cookie", value)
		}
	}
}
