package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
)

func TestIndependentCloudflareActualCoreErrorCodes(t *testing.T) {
	for _, v := range []struct {
		code   string
		status int
	}{{"cloudflare_dns_unknown_fenced", 409}, {"cloudflare_dns_request_expired", 408}, {"ddns_noop", 409}, {"recovery_required", 503}} {
		t.Run(v.code, func(t *testing.T) {
			g := &cfTransportProbe{err: errors.New(v.code)}
			w := cfDo(g, cfRequest("execute", `{"planId":"a","key":"key","confirm":"a"}`))
			if w.Code != v.status || strings.TrimSpace(w.Body.String()) != `{"code":"`+v.code+`"}` {
				t.Fatalf("real core code lost: %d %s", w.Code, w.Body.String())
			}
		})
	}
}
func TestIndependentCloudflareStrictTransportBoundary(t *testing.T) {
	for _, path := range []string{"execute", "receipt", "read-current"} {
		for _, body := range []string{`null`, `{}`, `{"planId":null,"key":"key","confirm":"a"}`, `{"planId":"a","key":"key","confirm":"a","secret":"x"}`, `{"planId":"a","key":"key","confirm":"a","key":"again"}`} {
			g := &cfTransportProbe{}
			w := cfDo(g, cfRequest(path, body))
			if w.Code != 400 || g.calls != 0 {
				t.Fatalf("shape dispatched %s %d", path, w.Code)
			}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := cfRequest("execute", `{"planId":"a","key":"key","confirm":"a"}`).WithContext(ctx)
	g := &cfTransportProbe{}
	w := cfDo(g, r)
	if w.Code != 202 || g.ctx != ctx || ctx.Err() != nil {
		t.Fatal("handler changed admission context")
	}
	for _, edit := range []func(*http.Request){func(r *http.Request) {
		r.Header.Add("Sec-Fetch-Site", "same-origin")
		r.Header.Add("Sec-Fetch-Site", "none")
	}, func(r *http.Request) { r.Header.Add("Content-Type", "application/json") }} {
		g := &cfTransportProbe{}
		r := cfRequest("execute", `{"planId":"a","key":"key","confirm":"a"}`)
		edit(r)
		w := cfDo(g, r)
		if w.Code < 400 || g.calls != 0 {
			t.Fatal("ambiguous headers dispatched")
		}
	}
}
