package core

import (
	"io"
	"net"
	"net/http/httptest"
	"testing"
)

func TestStaticExactReservationPrecedesPublicWildcard(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(map[bool]string{false: "disabled", true: "locked"}[enabled], func(t *testing.T) {
			h, e := newSharedHTTPListener("127.0.0.1:0", make(chan struct{}, 8))
			if e != nil {
				t.Fatal(e)
			}
			defer h.failed()
			_, port, _ := net.SplitHostPort(h.listener.Addr().String())
			public := Spec{Name: "wildcard", Kind: "static", Listen: h.listener.Addr().String(), HTTPHost: "*.example.test:" + port, Enabled: true}
			f := &forward{spec: public, kind: "static", shared: h, conns: map[net.Conn]bool{}}
			f.l = &httpRuleListener{group: h, owner: f}
			f.server = f.staticHTTPServer(&siteSnapshot{files: map[string]siteAsset{"index.html": {data: []byte("PUBLIC WILDCARD"), mime: "text/html"}}})
			exact := Spec{Name: "exact", Kind: "static", Listen: public.Listen, HTTPHost: "private.example.test:" + port, Enabled: enabled, HTTPAuth: &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "session"}}
			var locked *forward
			if enabled {
				locked = &forward{spec: exact, kind: "static", shared: h, conns: map[net.Conn]bool{}}
				locked.l = &httpRuleListener{group: h, owner: locked}
				locked.server = locked.staticHTTPServer(&siteSnapshot{files: map[string]siteAsset{}})
			}
			// Exercise selection through the shared handler without binding any real host.
			h.routes = []httpRoute{{spec: public, forward: f}, {spec: exact, forward: locked}}
			for _, tc := range []struct {
				host   string
				status int
			}{{exact.HTTPHost, 503}, {"other.example.test:" + port, 200}} {
				r := httptest.NewRequest("GET", "/", nil)
				r.Host = tc.host
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != tc.status {
					t.Fatalf("host=%s code=%d body=%s", tc.host, w.Code, w.Body.String())
				}
				if tc.status == 503 && w.Body.String() == "PUBLIC WILDCARD" {
					t.Fatal("protected exact host fell through")
				}
				if tc.status == 200 {
					body, _ := io.ReadAll(w.Result().Body)
					if string(body) != "PUBLIC WILDCARD" {
						t.Fatal("wildcard sibling changed")
					}
				}
			}
		})
	}
}
