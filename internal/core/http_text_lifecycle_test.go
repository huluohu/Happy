package core

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestHTTPTextSharedReservation(t *testing.T) {
	for _, kind := range []string{"http", "static"} {
		for _, mode := range []string{"disabled", "source", "auth", "exact"} {
			t.Run(kind+"/"+mode, func(t *testing.T) {
				f, h := textRuntimeFixture(t, func(s *Spec) {
					s.HTTPPathPrefix = "/text"
					if mode == "exact" {
						s.HTTPHost = "exact.test:18080"
					}
					if mode == "auth" {
						s.HTTPAuth = &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "basic"}
					}
				})
				root := Spec{Name: "root", Kind: kind, Listen: f.spec.Listen, Enabled: true}
				if mode == "exact" {
					root.HTTPHost = "*.test:18080"
					root.HTTPPathPrefix = "/text/more"
				}
				sibling := &forward{spec: root, kind: kind, shared: h, conns: map[net.Conn]bool{}}
				sibling.l = &httpRuleListener{group: h, owner: sibling}
				t.Cleanup(sibling.close)
				hits := 0
				sibling.server = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++; io.WriteString(w, "sibling") })}
				h.refs[sibling] = true
				selected := httpRoute{spec: f.spec, forward: f}
				want := 200
				switch mode {
				case "disabled":
					selected.spec.Enabled = false
					selected.forward = nil
					want = 503
				case "source":
					selected.allow = func(net.Addr) bool { return false }
					want = 403
				case "auth":
					want = 503
				case "exact":
					selected.spec.Enabled = false
					selected.forward = nil
					want = 503
				}
				h.publish([]httpRoute{{spec: root, forward: sibling}, selected})
				r := textRequest(f, "GET", "/text/more")
				if mode == "exact" {
					r.Host = "exact.test:18080"
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != want || hits != 0 {
					t.Fatal("text selection fell through", w.Code, want, hits)
				}
				connect := textRequest(f, "CONNECT", "/")
				if mode == "exact" {
					connect.Host = "exact.test:18080"
				}
				w = httptest.NewRecorder()
				h.ServeHTTP(w, connect)
				if w.Code != 405 || w.Header().Get("Allow") != "GET, HEAD" {
					t.Fatal("shared CONNECT allowance", w.Code)
				}
				if f.httpDiagnostics().Responses != 0 {
					t.Fatal("unselected shared request attributed to text")
				}
			})
		}
	}
}

func textTLSFixture(t *testing.T, mode, body string) (*forward, *sharedHTTPListener, *businessAuthRuntime, *http.Client, string) {
	t.Helper()
	h, client, authority := staticOwnedTLS(t)
	s := textSpecFixture()
	s.Listen = h.listener.Addr().String()
	s.HTTPHost = authority
	s.Enabled = true
	s.HTTPText.Body = body
	var b *businessAuthRuntime
	if mode != "" {
		s.HTTPAuth = &BusinessAuthPolicy{Version: "rebuild-v1", Mode: mode, ExcludedPaths: []string{"/public"}}
		b, _ = syntheticBusinessRuntime(t)
		b.binding.service = s.Name
		b.binding.policyDigest = digest(s)
	}
	f := textForwardFixture(t, h, s)
	f.businessAuth.Store(b)
	h.publish([]httpRoute{{spec: s, forward: f}})
	return f, h, b, client, authority
}
func textAuthCall(t *testing.T, client *http.Client, authority, method, path string, values url.Values, basic bool) (*http.Response, string) {
	t.Helper()
	var body io.Reader
	if values != nil {
		body = strings.NewReader(values.Encode())
	}
	r, err := http.NewRequest(method, "https://"+authority+path, body)
	if err != nil {
		t.Fatal(err)
	}
	if basic {
		r.SetBasicAuth("visitor", "correct horse synthetic business password")
	}
	if values != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "https://"+authority)
	}
	res, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	return res, string(raw)
}
func textSessionChange(t *testing.T, client *http.Client, authority string, login bool) {
	t.Helper()
	res, form := textAuthCall(t, client, authority, "GET", "/.happy-auth/login", nil, false)
	if res.StatusCode != 200 {
		t.Fatal("session form", res.StatusCode)
	}
	match := regexp.MustCompile(`name="csrf" value="([a-f0-9]+)"`).FindStringSubmatch(form)
	if len(match) != 2 {
		t.Fatal("session challenge missing")
	}
	values := url.Values{"csrf": {match[1]}}
	path := "/.happy-auth/logout"
	if login {
		path = "/.happy-auth/login"
		values.Set("username", "visitor")
		values.Set("password", "correct horse synthetic business password")
	}
	res, _ = textAuthCall(t, client, authority, "POST", path, values, false)
	if res.StatusCode != 303 {
		t.Fatal("session mutation", res.StatusCode)
	}
}
func TestHTTPTextAuthAndCancellation(t *testing.T) {
	for _, mode := range []string{"basic", "session"} {
		t.Run(mode, func(t *testing.T) {
			f, _, b, client, authority := textTLSFixture(t, mode, "private constant")
			for _, method := range []string{"GET", "HEAD"} {
				res, body := textAuthCall(t, client, authority, method, "/", nil, false)
				if res.StatusCode != 401 || method == "HEAD" && body != "" {
					t.Fatal("auth denial framing", res.StatusCode)
				}
			}
			if d := f.httpDiagnostics(); d.Responses != 0 || d.Failures != 0 || d.Rejected != 0 {
				t.Fatal("gate response counted as text", d)
			}
			res, body := textAuthCall(t, client, authority, "GET", "/public", nil, false)
			if res.StatusCode != 200 || body != f.spec.HTTPText.Body {
				t.Fatal("excluded path did not use live gate")
			}
			if mode == "session" {
				textSessionChange(t, client, authority, true)
			}
			// Joined cleanup must leave this authenticated HEAD→GET connection healthy.
			var first net.Conn
			for _, method := range []string{"HEAD", "GET"} {
				var got httptrace.GotConnInfo
				r, _ := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { got = info }}), method, "https://"+authority+"/", nil)
				if mode == "basic" {
					r.SetBasicAuth("visitor", "correct horse synthetic business password")
				}
				res, err := client.Do(r)
				if err != nil {
					t.Fatal(err)
				}
				raw, err := io.ReadAll(res.Body)
				res.Body.Close()
				if err != nil || res.StatusCode != 200 || method == "HEAD" && len(raw) != 0 {
					t.Fatal("authorized framing", err)
				}
				if first == nil {
					first = got.Conn
				} else if got.Conn != first || !got.Reused {
					t.Fatal("auth cleanup poisoned keep-alive")
				}
			}
			if mode == "session" {
				textSessionChange(t, client, authority, false)
				res, _ = textAuthCall(t, client, authority, "GET", "/", nil, false)
				if res.StatusCode != 401 {
					t.Fatal("logout did not remove authority")
				}
			}
			// Direct synthetic TLS absence exercises the selected gate's unchanged426.
			r := textRequest(f, "GET", "/public")
			r.Host = authority
			w := httptest.NewRecorder()
			f.server.Handler.ServeHTTP(w, r)
			if w.Code != 426 {
				t.Fatal("plaintext auth bypass")
			}
			for _, path := range []string{"/.happy-auth/login", "/%252ehappy-auth/login"} {
				response, raw := textAuthCall(t, client, authority, "HEAD", path, nil, false)
				if raw != "" {
					t.Fatal("auth HEAD emitted wire body")
				}
				if path != "/.happy-auth/login" && response.StatusCode != 400 {
					t.Fatal("encoded namespace accepted")
				}
			}
			b.close()
			f.businessAuth.Store(nil)
			res, _ = textAuthCall(t, client, authority, "GET", "/public", nil, false)
			if res.StatusCode != 503 {
				t.Fatal("restart lost auth lock")
			}
		})
	}
}

func TestHTTPTextFlushCancellation(t *testing.T) {
	for _, logging := range []bool{false, true} {
		for _, shape := range []string{"get", "empty", "head"} {
			for _, action := range []string{"stop", "invalidate", "listener", "tls-expiry", "revoke", "logout"} {
				for _, protected := range []bool{false, true} {
					if !protected && (action == "revoke" || action == "logout") {
						continue
					}
					t.Run(fmt.Sprintf("log=%v/%s/%s/protected=%v", logging, shape, action, protected), func(t *testing.T) {
						mode := ""
						if protected {
							mode = "session"
						}
						body := "small constant"
						if shape == "empty" {
							body = ""
						}
						f, h, b, client, authority := textTLSFixture(t, mode, body)
						if protected {
							textSessionChange(t, client, authority, true)
						}
						if logging {
							f.accessLogs = textSyntheticStore()
						}
						method := "GET"
						if shape == "head" {
							method = "HEAD"
						}
						r := textRequest(f, method, "/")
						r.Host = authority
						r.TLS = &tls.ConnectionState{ServerName: "business.test"}
						var session *businessAuthSession
						if protected {
							u, _ := url.Parse("https://" + authority + "/")
							for _, cookie := range client.Jar.Cookies(u) {
								r.AddCookie(cookie)
							}
							var ok bool
							session, ok = b.currentSession(r)
							if !ok {
								t.Fatal("session fixture missing")
							}
						}
						w := newTextControlledWriter()
						done := make(chan struct{})
						go func() { h.ServeHTTP(w, r); close(done) }()
						textAwait(t, w.entered, "final flush not reached")
						if textSharedCount(f) != 1 {
							t.Fatal("shared request released during flush")
						}
						if protected && (session.ctx.Err() != nil || b.ctx.Err() != nil) {
							t.Fatal("auth lease revoked before event")
						}
						if d := f.httpDiagnostics(); d.Responses != 0 || d.Failures != 0 {
							t.Fatal("completion before flush", d)
						}
						switch action {
						case "stop":
							f.close()
						case "invalidate":
							f.invalidateHTTPRequests()
						case "listener":
							h.failed()
						case "tls-expiry":
							runtime := *h.frontendTLS.Load()
							runtime.expires = time.Now().Add(20 * time.Millisecond)
							if !h.installFrontendRuntime(&runtime) {
								t.Fatal("TLS expiry fixture admission")
							}
						case "revoke":
							b.close()
						case "logout":
							textSessionChange(t, client, authority, false)
						}
						textAwait(t, done, "cancellation did not unblock final flush")
						d := f.httpDiagnostics()
						if d.Code != "http_text_write_failed" || d.Failures != 1 || d.Responses != 0 || w.aborts.Load() == 0 || textSharedCount(f) != 0 {
							t.Fatal("cancelled flush was not terminal", d)
						}
						if w.writes > 1 || w.flushes != 1 {
							t.Fatal("cancelled flush appended/retried output")
						}
					})
				}
			}
		}
	}
	t.Run("source-revoked-before-derived-context", func(t *testing.T) {
		for _, phase := range []string{"before", "during-flush"} {
			t.Run(phase, func(t *testing.T) {
				f, _ := textRuntimeFixture(t, nil)
				authority, cancel := context.WithCancel(context.Background())
				defer cancel()
				r := textRequest(f, "GET", "/")
				r = r.WithContext(context.WithValue(r.Context(), businessTransferAuthorityKey{}, businessTransferAuthority{runtime: authority}))
				w := newTextControlledWriter()
				close(w.proceed)
				if phase == "before" {
					cancel()
				} else {
					w.onFlush = cancel
				}
				f.server.Handler.ServeHTTP(w, r)
				if r.Context().Err() != nil {
					t.Fatal("fixture did not retain delayed derived context")
				}
				d := f.httpDiagnostics()
				if d.Failures != 1 || d.Responses != 0 || w.aborts.Load() == 0 {
					t.Fatal("already revoked source was ignored", d)
				}
			})
		}
	})
	t.Run("join-before-owner-release", func(t *testing.T) {
		f, _ := textRuntimeFixture(t, nil)
		w := newTextControlledWriter()
		release := make(chan struct{})
		var once sync.Once
		defer once.Do(func() { close(release) })
		w.onAbort = func() { <-release }
		r := textRequest(f, "HEAD", "/")
		done := make(chan struct{})
		go func() { serveHTTPRule(w, r, httpRoute{spec: f.spec, forward: f}); close(done) }()
		textAwait(t, w.entered, "flush absent")
		f.invalidateHTTPRequests()
		textAwait(t, w.aborted, "callback absent")
		select {
		case <-done:
			t.Fatal("handler returned before callback join")
		case <-time.After(20 * time.Millisecond):
		}
		if textSharedCount(f) != 1 {
			t.Fatal("owner released while callback running")
		}
		if d := f.httpDiagnostics(); d.Responses+d.Failures != 0 {
			t.Fatal("classified before callback cleanup")
		}
		once.Do(func() { close(release) })
		textAwait(t, done, "callback was not joined")
		if f.httpDiagnostics().Failures != 1 {
			t.Fatal("join outcome")
		}
	})
	t.Run("cleanup-stops-next-request-abort", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		w := newTextControlledWriter()
		r := httptest.NewRequest("HEAD", "/", nil).WithContext(ctx)
		cleanup := bindHTTPTextResponseCancellation(w, r)
		cleanup()
		cancel()
		select {
		case <-w.aborted:
			t.Fatal("stopped callback aborted later request")
		case <-time.After(20 * time.Millisecond):
		}
	})
}

func TestHTTPTextUncertainWriteFence(t *testing.T) {
	for _, mode := range []string{"new", "body", "to-proxy", "move"} {
		for at := 1; at <= 3; at++ {
			for _, after := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%d/after=%v", mode, at, after), func(t *testing.T) {
					g, p := textGateway(t)
					up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "root") }))
					defer up.Close()
					// Keep all three ports reserved until handing each to its root.
					// A closed ephemeral port can be returned by the next allocation.
					var reserved [3]net.Listener
					defer func() {
						for _, listener := range reserved {
							if listener != nil {
								_ = listener.Close()
							}
						}
					}()
					var addresses [len(reserved)]string
					for i := range reserved {
						listener, err := net.Listen("tcp4", "127.0.0.1:0")
						if err != nil {
							t.Fatal("reserve root listener", i, err)
						}
						reserved[i] = listener
						addresses[i] = listener.Addr().String()
					}
					for i, address := range addresses {
						if err := reserved[i].Close(); err != nil {
							t.Fatal("release root listener", i, err)
						}
						reserved[i] = nil
						applyShared(t, g, p, Spec{Name: fmt.Sprint("root", i), Kind: "http", Listen: address, Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true}, fmt.Sprint("root", i))
					}
					s := textSpecFixture()
					s.Listen = addresses[0]
					s.HTTPPathPrefix = "/text"
					s.HTTPText.Body = "original constant"
					if mode != "new" {
						applyShared(t, g, p, s, "original-text")
					}
					before := append([]Job{}, g.state.Jobs...)
					switch mode {
					case "body":
						s.HTTPText.Body = "updated constant"
					case "to-proxy":
						s.HTTPAction = "proxy"
						s.HTTPText = nil
						s.Target = strings.TrimPrefix(up.URL, "http://")
					case "move":
						s.Listen = addresses[1]
					}
					plan, err := g.Preview(p, s)
					if err != nil {
						t.Fatal(err)
					}
					writer := &failingWriter{path: g.path, at: at, after: after}
					g.writer = writer
					_, err = g.Execute(p, plan.ID, "original-text-change")
					code(t, err, "outcome_unknown")
					transferAssertListenerClosed(t, g, addresses[0])
					if mode == "move" {
						transferAssertListenerClosed(t, g, addresses[1])
					}
					res, err := textClient(t).Get("http://" + addresses[2] + "/")
					if err != nil {
						t.Fatal("unrelated listener closed", err)
					}
					res.Body.Close()
					if res.StatusCode != 200 {
						t.Fatal("unrelated status")
					}
					found := false
					for _, j := range g.state.Jobs {
						if j.PlanID == plan.ID {
							found = j.Status == "unknown" && j.Digest == plan.Digest
						}
					}
					if !found {
						t.Fatal("original unknown receipt missing")
					}
					for i, j := range before {
						if !sameTransferJob(j, g.state.Jobs[i]) {
							t.Fatal("unrelated receipt changed")
						}
					}
					calls := writer.calls
					_, err = g.Execute(p, plan.ID, "original-text-change")
					code(t, err, "unauthorized")
					if writer.calls != calls {
						t.Fatal("unknown receipt replayed write")
					}
				})
			}
		}
	}
	t.Run("actual-old-address", func(t *testing.T) {
		g, p := textGateway(t)
		s := textSpecFixture()
		s.Listen = freeAddress(t)
		s.Enabled = true
		applyShared(t, g, p, s, "original")
		f := g.forwards[s.Name]
		old := s.Listen
		next := freeAddress(t)
		g.mu.Lock()
		f.mu.Lock()
		f.spec.Listen = next
		f.mu.Unlock()
		f.shared.mu.Lock()
		for i := range f.shared.routes {
			f.shared.routes[i].spec.Listen = next
		}
		f.shared.mu.Unlock()
		g.state.Services[0].Listen = next
		s.Listen = next
		s.Enabled = false
		g.fence(clone(g.state), s)
		g.mu.Unlock()
		transferAssertListenerClosed(t, g, old)
	})
}
func TestHTTPTextMetadataOnly(t *testing.T) {
	g, p := textGateway(t)
	s := textSpecFixture()
	s.Listen = freeAddress(t)
	s.Enabled = true
	s.HTTPText.Status = 503
	s.HTTPText.Body = "BODY_SENTINEL_never_metadata"
	applyShared(t, g, p, s, "text-metadata")
	f := g.forwards[s.Name]
	store := textSyntheticStore()
	f.accessLogs = store
	r, _ := http.NewRequest("GET", "http://"+s.Listen+"/?QUERY_SENTINEL_never_metadata", nil)
	r.Header.Set("Authorization", "Bearer AUTH_SENTINEL_never_metadata")
	res, err := textClient(t).Do(r)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
	// Capture runs after selected handler return; wait for that metadata boundary.
	var row accessLogQueued
	select {
	case row = <-store.queue:
	case <-time.After(time.Second):
		t.Fatal("metadata capture missing")
	}
	if row.row.Status != 503 {
		t.Fatal("access status lost")
	}
	outputs := []any{row.row.AccessLogEntry, f.httpDiagnostics(), g.state.Jobs, g.state.Audit, SummarizeServices(g.state.Services)}
	for _, output := range outputs {
		raw, err := json.Marshal(output)
		if err != nil {
			t.Fatal(err)
		}
		for _, sentinel := range []string{"BODY_SENTINEL", "QUERY_SENTINEL", "AUTH_SENTINEL"} {
			if strings.Contains(string(raw), sentinel) {
				t.Fatal("private bytes entered metadata")
			}
		}
	}
	if d := f.httpDiagnostics(); d.Code != "http_text_response" || d.Responses != 1 || d.Failures != 0 {
		t.Fatal("configured503 treated as upstream health", d)
	}
}

// Real HTTP/1.1 auth-denial HEAD framing must not poison the next GET.
func TestHTTPTextAuthHEADFraming(t *testing.T) {
	f, h, _, client, authority := textTLSFixture(t, "basic", "public constant")
	roots := client.Transport.(*http.Transport).TLSClientConfig.Clone()
	c, err := tls.Dial("tcp", h.listener.Addr().String(), roots)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	fmt.Fprintf(c, "HEAD / HTTP/1.1\r\nHost: %s\r\n\r\nGET /public HTTP/1.1\r\nHost: %s\r\n\r\n", authority, authority)
	reader := bufio.NewReader(c)
	head, err := http.ReadResponse(reader, &http.Request{Method: "HEAD"})
	if err != nil {
		t.Fatal(err)
	}
	head.Body.Close()
	if head.StatusCode != 401 {
		t.Fatal("auth HEAD status")
	}
	get, err := http.ReadResponse(reader, &http.Request{Method: "GET"})
	if err != nil {
		t.Fatal("auth HEAD bled bytes", err)
	}
	body, err := io.ReadAll(get.Body)
	get.Body.Close()
	if err != nil || string(body) != f.spec.HTTPText.Body {
		t.Fatal("GET after auth HEAD failed")
	}
}

func TestHTTPTextProtectedFlushCompletion(t *testing.T) {
	for _, logging := range []bool{false, true} {
		for _, shape := range []string{"get", "empty", "head"} {
			t.Run(fmt.Sprintf("logging=%v/%s", logging, shape), func(t *testing.T) {
				body := "private constant"
				if shape == "empty" {
					body = ""
				}
				f, h, b, client, authority := textTLSFixture(t, "session", body)
				textSessionChange(t, client, authority, true)
				if logging {
					f.accessLogs = textSyntheticStore()
				}
				method := "GET"
				if shape == "head" {
					method = "HEAD"
				}
				r := textRequest(f, method, "/")
				r.Host = authority
				r.TLS = &tls.ConnectionState{ServerName: "business.test"}
				u, _ := url.Parse("https://" + authority + "/")
				for _, cookie := range client.Jar.Cookies(u) {
					r.AddCookie(cookie)
				}
				session, ok := b.currentSession(r)
				if !ok {
					t.Fatal("session missing")
				}
				w := newTextControlledWriter()
				done := make(chan struct{})
				go func() { h.ServeHTTP(w, r); close(done) }()
				textAwait(t, w.entered, "protected final flush missing")
				if b.ctx.Err() != nil || session.ctx.Err() != nil || textSharedCount(f) != 1 {
					t.Fatal("authority released before final flush")
				}
				if d := f.httpDiagnostics(); d.Responses+d.Failures != 0 {
					t.Fatal("protected response classified before flush")
				}
				close(w.proceed)
				textAwait(t, done, "protected response did not finish")
				if d := f.httpDiagnostics(); d.Responses != 1 || d.Failures != 0 || d.Code != "http_text_response" {
					t.Fatal("protected completion classification", d)
				}
				if textSharedCount(f) != 0 {
					t.Fatal("shared owner leaked")
				}
				// The real gate releases its derived request context on return. An owned
				// callback left registered would abort here and poison the next request.
				select {
				case <-w.aborted:
					t.Fatal("auth lease cleanup aborted completed response")
				case <-time.After(20 * time.Millisecond):
				}
			})
		}
	}
}

type textBlockedWrite struct{ *textControlledWriter }

func (w textBlockedWrite) Write(p []byte) (int, error) {
	w.writes++
	close(w.entered)
	<-w.aborted
	return 0, context.Canceled
}
func TestHTTPTextWriteCancellation(t *testing.T) {
	for _, action := range []string{"stop", "logout", "tls-expiry"} {
		t.Run(action, func(t *testing.T) {
			f, h, _, client, authority := textTLSFixture(t, "session", "small constant")
			textSessionChange(t, client, authority, true)
			r := textRequest(f, "GET", "/")
			r.Host = authority
			r.TLS = &tls.ConnectionState{ServerName: "business.test"}
			u, _ := url.Parse("https://" + authority + "/")
			for _, cookie := range client.Jar.Cookies(u) {
				r.AddCookie(cookie)
			}
			w := newTextControlledWriter()
			done := make(chan struct{})
			go func() { h.ServeHTTP(textBlockedWrite{w}, r); close(done) }()
			textAwait(t, w.entered, "write did not block")
			switch action {
			case "stop":
				f.close()
			case "logout":
				textSessionChange(t, client, authority, false)
			case "tls-expiry":
				runtime := *h.frontendTLS.Load()
				runtime.expires = time.Now().Add(20 * time.Millisecond)
				if !h.installFrontendRuntime(&runtime) {
					t.Fatal("TLS expiry fixture")
				}
			}
			textAwait(t, done, "cancelled write remained blocked")
			d := f.httpDiagnostics()
			if d.Failures != 1 || d.Responses != 0 || d.Code != "http_text_write_failed" || w.writes != 1 || w.flushes != 0 || textSharedCount(f) != 0 {
				t.Fatal("blocked write completion differs", d)
			}
		})
	}
}
