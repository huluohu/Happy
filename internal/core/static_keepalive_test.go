package core

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"testing"
)

func TestStaticTLSCompletedRequestCannotPoisonNextKeepalive(t *testing.T) {
	h, client, authority := staticOwnedTLS(t)
	b, _ := syntheticBusinessRuntime(t)
	s := Spec{Name: "keepalive", Kind: "static", Listen: h.listener.Addr().String(), HTTPHost: authority, Enabled: true, HTTPAuth: &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "basic"}}
	b.binding.service = s.Name
	b.binding.policyDigest = digest(s)
	f := &forward{spec: s, kind: "static", shared: h, conns: map[net.Conn]bool{}}
	f.l = &httpRuleListener{group: h, owner: f}
	f.businessAuth.Store(b)
	f.server = f.staticHTTPServer(&siteSnapshot{files: map[string]siteAsset{"index.html": {data: []byte("small complete response"), mime: "text/html"}}})
	h.refs[f] = true
	h.publish([]httpRoute{{spec: s, forward: f}})
	var first net.Conn
	for i := 0; i < 3; i++ {
		if i == 2 {
			b.close()
		}
		var got httptrace.GotConnInfo
		ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { got = info }})
		r, _ := http.NewRequestWithContext(ctx, "GET", "https://"+authority+"/", nil)
		r.SetBasicAuth("visitor", "correct horse synthetic business password")
		res, e := client.Do(r)
		if e != nil {
			t.Fatal("later keepalive write deadline poisoned", e)
		}
		_, e = io.ReadAll(res.Body)
		res.Body.Close()
		if e != nil {
			t.Fatal(e)
		}
		want := 200
		if i == 2 {
			want = 503
		}
		if res.StatusCode != want {
			t.Fatal(res.StatusCode, want)
		}
		if i == 0 {
			first = got.Conn
		} else if !got.Reused || got.Conn != first {
			t.Fatal("test failed to reuse the original completed-response connection")
		}
	}
}
