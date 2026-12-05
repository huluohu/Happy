package core

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestStaticTLSSessionRevocationCancelsBlockedWrite(t *testing.T) {
	for _, mode := range []string{"session-logout", "runtime-revocation", "tls-expiry"} {
		t.Run(mode, func(t *testing.T) {
			h, client, authority := staticOwnedTLS(t)
			// Keep the production connection-owner hooks installed. Only bound the
			// owned socket buffers before that owner registers each accepted socket.
			httpTransferHooksOwner(h.server).previousContext = func(ctx context.Context, c net.Conn) context.Context {
				raw := c.(*tls.Conn).NetConn().(*frontendPrefixConn).Conn.(*cappedConn).Conn.(*net.TCPConn)
				if e := raw.SetWriteBuffer(1024); e != nil {
					t.Error(e)
				}
				return ctx
			}
			b, _ := syntheticBusinessRuntime(t)
			s := Spec{Name: "stream", Kind: "static", Listen: h.listener.Addr().String(), HTTPHost: authority, HTTPPathPrefix: "/site", HTTPStripPrefix: true, Enabled: true, HTTPAuth: &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "session"}}
			b.binding.service = s.Name
			b.binding.policyDigest = digest(s)
			f := &forward{spec: s, kind: "static", shared: h, conns: map[net.Conn]bool{}}
			f.l = &httpRuleListener{group: h, owner: f}
			f.businessAuth.Store(b)
			data := bytes.Repeat([]byte("x"), 2<<20)
			f.server = f.staticHTTPServer(&siteSnapshot{files: map[string]siteAsset{"large.txt": {data: data, mime: "text/plain"}}})
			finished := make(chan int, 1)
			handler := f.server.Handler
			f.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/site/large.txt" {
					handler.ServeHTTP(w, r)
					return
				}
				counted := &staticCountingWriter{ResponseWriter: w}
				handler.ServeHTTP(counted, r)
				finished <- counted.written
			})
			h.refs[f] = true
			siblingSpec := Spec{Name: "sibling", Kind: "static", Listen: s.Listen, HTTPHost: authority, HTTPPathPrefix: "/sibling", HTTPStripPrefix: true, Enabled: true}
			sibling := &forward{spec: siblingSpec, kind: "static", shared: h, conns: map[net.Conn]bool{}}
			sibling.l = &httpRuleListener{group: h, owner: sibling}
			sibling.server = sibling.staticHTTPServer(&siteSnapshot{files: map[string]siteAsset{"ok.txt": {data: []byte("SIBLING"), mime: "text/plain"}}})
			h.refs[sibling] = true
			h.publish([]httpRoute{{spec: s, forward: f}, {spec: siblingSpec, forward: sibling}})
			nativeForm := func(client *http.Client, kind string) (string, url.Values) {
				res, e := client.Get("https://" + authority + "/site/.happy-auth/login?lang=eo&theme=cangqiu")
				if e != nil {
					t.Fatal(e)
				}
				body, e := io.ReadAll(res.Body)
				res.Body.Close()
				if e != nil || res.StatusCode != 200 {
					t.Fatal("native form", res.StatusCode, e)
				}
				return visitorTLSForm(t, string(body), kind)
			}
			post := func(client *http.Client, action string, form url.Values) {
				r, e := http.NewRequest("POST", "https://"+authority+action, strings.NewReader(form.Encode()))
				if e != nil {
					t.Fatal(e)
				}
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				r.Header.Set("Origin", "https://"+authority)
				res, e := client.Do(r)
				if e != nil {
					t.Fatal(e)
				}
				io.Copy(io.Discard, res.Body)
				res.Body.Close()
				if res.StatusCode != 303 || res.Header.Get("Location") != "/site/" {
					t.Fatalf("native POST status=%d", res.StatusCode)
				}
			}
			action, form := nativeForm(client, "login")
			form.Set("username", "visitor")
			form.Set("password", "correct horse synthetic business password")
			post(client, action, form)
			u, _ := url.Parse("https://" + authority + "/site/large.txt")
			cookies := client.Jar.Cookies(u)
			if len(cookies) != 1 {
				t.Fatal("missing session")
			}
			key := sha256.Sum256([]byte(cookies[0].Value))
			b.mu.Lock()
			session := b.sessions[key]
			b.mu.Unlock()
			if session == nil || session.ctx.Err() != nil {
				t.Fatal("stream fixture did not obtain a live session")
			}
			var other *http.Client
			if mode == "session-logout" {
				independent := *client
				independent.Jar, _ = cookiejar.New(nil)
				other = &independent
				action, form := nativeForm(other, "login")
				form.Set("username", "visitor")
				form.Set("password", "correct horse synthetic business password")
				post(other, action, form)
			}
			raw, e := net.DialTCP("tcp", nil, h.listener.Addr().(*net.TCPAddr))
			if e != nil {
				t.Fatal(e)
			}
			defer raw.Close()
			raw.SetReadBuffer(1024)
			conn := tls.Client(raw, client.Transport.(*http.Transport).TLSClientConfig.Clone())
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			if e = conn.Handshake(); e != nil {
				t.Fatal(e)
			}
			io.WriteString(conn, "GET /site/large.txt HTTP/1.1\r\nHost: "+authority+"\r\nCookie: "+cookies[0].String()+"\r\n\r\n")
			res, e := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: "GET"})
			if e != nil {
				t.Fatal(e)
			}
			defer func() { conn.Close(); res.Body.Close() }()
			if res.StatusCode != 200 {
				t.Fatal(res.Status)
			}
			select {
			case <-finished:
				t.Fatal("stream not blocked")
			default:
			}
			if mode == "session-logout" {
				action, form := nativeForm(client, "session")
				if !strings.HasPrefix(action, "/site/.happy-auth/logout?") {
					t.Fatal("session page did not provide logout action")
				}
				post(client, action, form)
				b.mu.Lock()
				retained := b.sessions[key] != nil
				b.mu.Unlock()
				if retained || session.ctx.Err() != context.Canceled || b.ctx.Err() != nil {
					t.Fatal("logout did not revoke only the streaming session")
				}
			} else if mode == "tls-expiry" {
				policy := frontendTLSPolicy{MaterialID: "synthetic-stream-expiry"}
				provider := &frontendTLSProvider{entries: map[string]*frontendTLSMaterialEntry{policy.MaterialID: {binding: policy.materialBinding(), public: frontendTLSMaterial{Expires: time.Now().Add(time.Hour)}}}}
				runtime := &frontendTLSRuntime{policy: policy, provider: provider, expires: time.Now().Add(50 * time.Millisecond)}
				if !h.installFrontendRuntime(runtime) {
					t.Fatal("install synthetic expiring runtime")
				}
			} else {
				b.close()
			}
			select {
			case written := <-finished:
				if written >= len(data) {
					t.Fatal("revoked stream completed")
				}
			case <-time.After(time.Second):
				t.Fatal("revoked TLS stream remained blocked")
			}
			if mode == "tls-expiry" {
				if h.healthy() {
					t.Fatal("expired TLS listener remains healthy")
				}
				return
			}
			if !h.healthy() {
				t.Fatal("revocation closed listener")
			}
			// Retry the original credential, not merely the now-empty cookie jar.
			stale := *client
			stale.Jar = nil
			request, _ := http.NewRequest("HEAD", "https://"+authority+"/site/large.txt", nil)
			request.AddCookie(cookies[0])
			check, e := stale.Do(request)
			if e != nil {
				t.Fatal(e)
			}
			check.Body.Close()
			want := 401
			if mode == "runtime-revocation" {
				want = 503
			}
			if check.StatusCode != want {
				t.Fatalf("after revocation=%d want%d", check.StatusCode, want)
			}
			if other != nil {
				check, e := other.Head("https://" + authority + "/site/large.txt")
				if e != nil {
					t.Fatal("unrelated session request", e)
				}
				check.Body.Close()
				if check.StatusCode != 200 || check.ContentLength != int64(len(data)) {
					t.Fatal("logout affected an unrelated session", check.StatusCode)
				}
			}
			check, e = client.Get("https://" + authority + "/sibling/ok.txt")
			if e != nil {
				t.Fatal(e)
			}
			body, e := io.ReadAll(check.Body)
			check.Body.Close()
			if e != nil || check.StatusCode != 200 || string(body) != "SIBLING" {
				t.Fatal("business revocation affected sibling", e, check.StatusCode)
			}
		})
	}
}
