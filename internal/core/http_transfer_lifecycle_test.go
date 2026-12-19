package core

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// The peer deliberately does not read. A small buffered proxy response is first
// written by net/http after the real handler returns, so this is final flush,
// not a blocked handler Write or a test-published completion event.
func transferBlockedTail(t *testing.T, f *forward, handler http.Handler, authority, cookie string, secure bool) *httpTransferLease {
	t.Helper()
	a, b := net.Pipe()
	signal := &transferTLSCloseSignal{Conn: a, writing: make(chan struct{})}
	var accepted, peer net.Conn = signal, b
	if secure {
		public, key := frontendNamedMaterial(t, "business.test")
		pair, e := tls.X509KeyPair(public, key)
		if e != nil {
			t.Fatal(e)
		}
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(public)
		accepted = tls.Server(signal, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12})
		peer = tls.Client(b, &tls.Config{RootCAs: roots, ServerName: "business.test", MinVersion: tls.VersionTLS12})
	}
	listener := &transferOneConnListener{conn: accepted, done: make(chan struct{})}
	leases := make(chan *httpTransferLease, 1)
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second}
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
		f.mu.Lock()
		for l := range f.httpTransfers {
			if l.connection.conn == accepted {
				leases <- l
				break
			}
		}
		f.mu.Unlock()
		signal.armed.Store(true)
	})
	configureHTTPTransferConnections(srv)
	served := make(chan error, 1)
	go func() { served <- srv.Serve(listener) }()
	t.Cleanup(func() { a.Close(); b.Close(); srv.Close(); <-served })
	if secure {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if e := peer.(*tls.Conn).HandshakeContext(ctx); e != nil {
			t.Fatal(e)
		}
	}
	peer.SetWriteDeadline(time.Now().Add(time.Second))
	if _, e := io.WriteString(peer, "GET /tail HTTP/1.1\r\nHost: "+authority+"\r\n"+cookie+"\r\n"); e != nil {
		t.Fatal(e)
	}
	var l *httpTransferLease
	select {
	case l = <-leases:
	case <-time.After(2 * time.Second):
		t.Fatal("proxy did not return with live tail lease")
	}
	select {
	case <-signal.writing:
	case <-time.After(time.Second):
		t.Fatal("final flush did not reach peer")
	}
	l.connection.mu.Lock()
	finishing := l.handlerCompleted && !l.requestActive && l.reason == ""
	l.connection.mu.Unlock()
	if !finishing {
		t.Fatal("not an authorized post-handler final flush")
	}
	return l
}
func transferAwaitEnded(t *testing.T, l *httpTransferLease) {
	t.Helper()
	select {
	case <-l.endDone:
	case <-time.After(time.Second):
		t.Fatal("revoked final-flush lease remained live")
	}
	l.owner.mu.Lock()
	_, registered := l.owner.httpTransfers[l]
	l.owner.mu.Unlock()
	if registered {
		t.Fatal("ended lease remains registered")
	}
}

// Unknown must close the actual owning listener before Execute returns, not
// merely leave a 503 reservation that happens to hide the public root.
func transferAssertListenerClosed(t *testing.T, g *Gateway, address string) {
	t.Helper()
	g.mu.Lock()
	_, retained := g.httpListeners[address]
	g.mu.Unlock()
	if retained {
		t.Fatal("uncertain listener remains registered", address)
	}
	conn, e := net.DialTimeout("tcp", address, time.Second)
	if e == nil {
		conn.Close()
		t.Fatal("uncertain actual listener still accepts", address)
	}
}

func transferAssertRevoked(t *testing.T, l *httpTransferLease) {
	t.Helper()
	l.connection.mu.Lock()
	revoked := l.reason != "" && l.connection.closed
	l.connection.mu.Unlock()
	if !revoked {
		t.Fatal("uncertain Execute returned before revoking the active lease")
	}
	transferAwaitEnded(t, l)
}

func transferStillLive(t *testing.T, l *httpTransferLease) {
	t.Helper()
	select {
	case <-l.endDone:
		t.Fatal("ordinary release revoked committed business transfer")
	case <-time.After(30 * time.Millisecond):
	}
	l.connection.mu.Lock()
	reason := l.reason
	l.connection.mu.Unlock()
	if reason != "" {
		t.Fatal(reason)
	}
}
func transferNativeForm(t *testing.T, c *http.Client, authority, kind string) (string, url.Values) {
	t.Helper()
	res, e := c.Get("https://" + authority + "/.happy-auth/login")
	if e != nil {
		t.Fatal(e)
	}
	body, e := io.ReadAll(res.Body)
	res.Body.Close()
	if e != nil || res.StatusCode != 200 {
		t.Fatal(res.StatusCode, e)
	}
	return visitorTLSForm(t, string(body), kind)
}
func transferNativePost(t *testing.T, c *http.Client, authority, action string, form url.Values) {
	t.Helper()
	r, _ := http.NewRequest("POST", "https://"+authority+action, strings.NewReader(form.Encode()))
	r.Header.Set("Origin", "https://"+authority)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, e := c.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
	if res.StatusCode != 303 {
		t.Fatal(res.StatusCode)
	}
}
func transferAuthFixture(t *testing.T, pool ...bool) (*Gateway, Principal, *forward, *businessAuthRuntime, *http.Client, string) {
	t.Helper()
	public, key := frontendNamedMaterial(t, "business.test")
	provider, e := newFrontendTLSProvider()
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(provider.close)
	policy := frontendTLSPolicy{MaterialOwner: "auth-transfer", Certificate: "auth-transfer-cert", MaterialRevision: 1}
	material, e := provider.stage(policy.materialBinding(), public, key, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	policy.MaterialID = material.ID
	if e = provider.activate(material.ID, policy.materialBinding(), time.Now()); e != nil {
		t.Fatal(e)
	}
	lease, e := provider.acquire(material.ID, policy.materialBinding(), time.Now())
	if e != nil {
		t.Fatal(e)
	}
	// Keep the provider and signer alive until both owned servers and the
	// Gateway's shared runtime have closed, in reverse Cleanup order.
	t.Cleanup(lease.close)
	g, p := credentialGateway(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "buffered tail") }))
	t.Cleanup(up.Close)
	s := Spec{Name: "auth-transfer", Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true, HTTPAuth: &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "session"}, HTTPTransfer: transferPolicyFixture()}
	if len(pool) > 0 && pool[0] {
		other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "HEAD" {
				t.Error("unexpected second dispatch")
			}
		}))
		t.Cleanup(other.Close)
		s.BackendPool = &BackendPoolPolicy{Mode: "priority", HealthPath: "/health", IntervalSeconds: 2, TimeoutMillis: 100, Targets: []BackendTarget{{Target: strings.TrimPrefix(other.URL, "http://")}}}
	}
	_, port, _ := net.SplitHostPort(s.Listen)
	s.HTTPHost = "business.test:" + port
	stage, e := g.StageBusinessAuth(p, s.Name, "visitor", "correct horse synthetic business password")
	if e != nil {
		t.Fatal(e)
	}
	plan, e := g.PreviewBusinessAuth(p, s, stage.ID)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "tail-auth-enable"); e != nil {
		t.Fatal(e)
	}
	f := g.forwards[s.Name]
	b := g.businessAuthRuntimes[s.Name]
	if f.backendPool != nil {
		for _, m := range f.backendPool.members {
			f.backendPool.probeMember(m)
		}
	}
	sibling := copySpec(s)
	sibling.Name = "auth-sibling"
	sibling.HTTPAuth = nil
	sibling.HTTPTransfer = nil
	sibling.BackendPool = nil
	sibling.HTTPPathPrefix = "/sibling"
	applyShared(t, g, p, sibling, "auth-sibling-enable")
	// The actual trusted TLS socket and shared dispatch use the same activated
	// provider material. Login must obtain its return scope from that dispatch.
	runtime := &frontendTLSRuntime{policy: policy, provider: provider, expires: lease.certificate.Leaf.NotAfter, validFrom: lease.certificate.Leaf.NotBefore}
	if !f.shared.installFrontendRuntime(runtime) || f.shared.frontendTLS.Load() != runtime || !runtime.live(time.Now()) {
		t.Fatal("live transfer frontend installation missing")
	}
	srv := &http.Server{Handler: f.shared}
	configureHTTPTransferConnections(srv)
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	listener = tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{lease.certificate}, MinVersion: tls.VersionTLS12})
	served := make(chan error, 1)
	go func() { served <- srv.Serve(listener) }()
	t.Cleanup(func() { srv.Close(); <-served })
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(public)
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "business.test"}, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, listener.Addr().String())
	}}
	t.Cleanup(tr.CloseIdleConnections)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Transport: tr, Jar: jar, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return g, p, f, b, client, s.HTTPHost
}
func TestHTTPTransferAuthTailRevocation(t *testing.T) {
	for _, action := range []string{"logout", "runtime", "management-logout"} {
		t.Run(action, func(t *testing.T) {
			g, p, f, b, client, authority := transferAuthFixture(t)
			path, form := transferNativeForm(t, client, authority, "login")
			form.Set("username", "visitor")
			form.Set("password", "correct horse synthetic business password")
			transferNativePost(t, client, authority, path, form)
			u, _ := url.Parse("https://" + authority + "/")
			cookies := client.Jar.Cookies(u)
			if len(cookies) != 1 {
				t.Fatal("session cookie missing")
			}
			b.mu.Lock()
			var session *businessAuthSession
			for _, s := range b.sessions {
				session = s
			}
			expires := session.expires
			timer := session.timer
			b.mu.Unlock()
			l := transferBlockedTail(t, f, f.shared, authority, "Cookie: "+cookies[0].String()+"\r\n", true)
			transferStillLive(t, l) // request/auth/shared release already ran normally.
			b.mu.Lock()
			unchanged := session.expires == expires && session.timer == timer
			b.mu.Unlock()
			if !unchanged {
				t.Fatal("transfer renewed business TTL")
			}
			if action == "management-logout" {
				g.RevokeAccountSession(p)
				transferStillLive(t, l)
			}
			if action == "runtime" {
				b.close()
			} else {
				path, form = transferNativeForm(t, client, authority, "session")
				transferNativePost(t, client, authority, path, form)
			}
			transferAwaitEnded(t, l)
			if !f.shared.healthy() {
				t.Fatal("one business grant closed shared listener")
			}
			sibling, e := client.Get("https://" + authority + "/sibling/ok")
			if e != nil {
				t.Fatal("independent sibling stopped", e)
			}
			siblingBody, e := io.ReadAll(sibling.Body)
			sibling.Body.Close()
			if e != nil || sibling.StatusCode != 200 || string(siblingBody) != "buffered tail" {
				t.Fatal("independent sibling stopped", sibling.StatusCode, e)
			}
			// A different business session is unaffected by the first session's logout.
			if action != "runtime" {
				path, form = transferNativeForm(t, client, authority, "login")
				form.Set("username", "visitor")
				form.Set("password", "correct horse synthetic business password")
				transferNativePost(t, client, authority, path, form)
				res, e := client.Get("https://" + authority + "/tail")
				if e != nil {
					t.Fatal(e)
				}
				body, e := io.ReadAll(res.Body)
				res.Body.Close()
				if e != nil || string(body) != "buffered tail" {
					t.Fatal("independent session failed", e)
				}
			}
		})
	}
}
func TestHTTPTransferLifecycleTail(t *testing.T) {
	for _, action := range []string{"stop", "invalidate", "listener", "tls-expiry"} {
		t.Run(action, func(t *testing.T) {
			g, p := credentialGateway(t)
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "tail") }))
			defer up.Close()
			s := Spec{Name: "tail", Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true, HTTPTransfer: transferPolicyFixture()}
			applyShared(t, g, p, s, "tail-enable")
			f := g.forwards[s.Name]
			l := transferBlockedTail(t, f, f.shared, s.Listen, "", false)
			switch action {
			case "stop":
				s.Enabled = false
				applyShared(t, g, p, s, "tail-stop")
			case "invalidate":
				f.invalidateHTTPRequests()
			case "listener":
				f.shared.failed()
			case "tls-expiry":
				policy := frontendTLSPolicy{MaterialID: "owned-transfer-expiry"}
				provider := &frontendTLSProvider{entries: map[string]*frontendTLSMaterialEntry{policy.MaterialID: {binding: policy.materialBinding(), public: frontendTLSMaterial{Expires: time.Now().Add(time.Hour)}}}}
				if !f.shared.installFrontendRuntime(&frontendTLSRuntime{policy: policy, provider: provider, expires: time.Now().Add(20 * time.Millisecond)}) {
					t.Fatal("expiry install")
				}
			}
			transferAwaitEnded(t, l)
		})
	}
}
func TestHTTPTransferUnknownAllWrites(t *testing.T) {
	for _, mode := range []string{"stop", "remove", "disabled-move"} {
		for at := 1; at <= 3; at++ {
			for _, after := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%d/after=%v", mode, at, after), func(t *testing.T) {
					g, p := credentialGateway(t)
					up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "root") }))
					defer up.Close()
					addresses := []string{freeAddress(t), freeAddress(t), freeAddress(t)}
					for i, a := range addresses {
						applyShared(t, g, p, Spec{Name: fmt.Sprint("root", i), Kind: "http", Listen: a, Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true}, fmt.Sprint("root-enable", i))
					}
					s := Spec{Name: "bounded", Kind: "http", Listen: addresses[0], Target: strings.TrimPrefix(up.URL, "http://"), HTTPPathPrefix: "/private", HTTPTransfer: transferPolicyFixture(), Enabled: mode != "disabled-move"}
					applyShared(t, g, p, s, "bounded-enable")
					var active *forward
					var l *httpTransferLease
					if s.Enabled {
						active = g.forwards[s.Name] // Tail request must select the protected prefix.
						handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
							r.URL.Path = "/private/tail"
							active.shared.ServeHTTP(w, r)
						})
						l = transferBlockedTail(t, active, handler, s.Listen, "", false)
					}
					original := append([]Job{}, g.state.Jobs...)
					s.Enabled = false
					if mode == "remove" {
						s.HTTPTransfer = nil
					}
					if mode == "disabled-move" {
						s.Listen = addresses[1]
					}
					plan, e := g.Preview(p, s)
					if e != nil {
						t.Fatal(e)
					}
					writer := &failingWriter{path: g.path, at: at, after: after}
					g.writer = writer
					_, e = g.Execute(p, plan.ID, "uncertain-transfer")
					code(t, e, "outcome_unknown")
					for _, address := range addresses[:1] {
						transferAssertListenerClosed(t, g, address)
					}
					if mode == "disabled-move" {
						transferAssertListenerClosed(t, g, addresses[1])
					}
					if l != nil {
						transferAssertRevoked(t, l)
					}
					res, e := boundedClient(t).Get("http://" + addresses[2] + "/")
					if e != nil {
						t.Fatal("independent listener stopped", e)
					}
					res.Body.Close()
					if res.StatusCode != 200 {
						t.Fatal(res.StatusCode)
					}
					var job Job
					for _, j := range g.state.Jobs {
						if j.PlanID == plan.ID {
							job = j
						}
					}
					if job.Status != "unknown" || job.PlanID != plan.ID || job.Digest != plan.Digest {
						t.Fatal(job)
					}
					if _, e = g.Execute(p, plan.ID, "uncertain-transfer"); e == nil {
						t.Fatal("enrolled unknown bypassed auth")
					}
					beforeCalls := writer.calls
					_, e = g.Execute(p, plan.ID, "different-key")
					code(t, e, "unauthorized")
					if writer.calls != beforeCalls {
						t.Fatal("unknown replayed Save")
					}
					for i, j := range original {
						if !sameTransferJob(g.state.Jobs[i], j) {
							t.Fatal("unrelated receipt changed", j.ID)
						}
					}
					if mode == "remove" && at > 1 && g.state.Schema != 17 {
						t.Fatal("removed profile lost historical schema")
					}
				})
			}
		}
	}
}
func TestHTTPTransferUnknownConcurrentReceipt(t *testing.T) {
	var waiting atomic.Bool
	entered, release := make(chan struct{}), make(chan struct{})
	var once, releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	peer := newAliasDNSPeer(t, func(q dnsmessage.Message, _ bool) []byte {
		if waiting.Load() {
			once.Do(func() { close(entered) })
			<-release
		}
		return packAlias(aliasReply(q, nil, 30, true))
	})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "owned") }))
	defer up.Close()
	g, p, _ := accessGateway(t)
	_, port, _ := net.SplitHostPort(up.Listener.Addr().String())
	s := Spec{Name: "pending", Kind: "http", Listen: freeAddress(t), Target: "upstream.test:" + port, Enabled: true, BackendDNS: &BackendDNSPolicy{Resolver: peer.addr}, HTTPTransfer: transferPolicyFixture()}
	plan, e := g.Preview(p, s)
	if e != nil {
		t.Fatal(e)
	}
	other, e := g.Preview(p, Spec{Name: "independent", Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://")})
	if e != nil {
		t.Fatal(e)
	}
	waiting.Store(true)
	done := make(chan error, 1)
	go func() { _, err := g.Execute(p, plan.ID, "pending-key"); done <- err }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("preflight did not begin")
	}
	unrelated, e := g.Execute(p, other.ID, "other-key")
	if e != nil {
		t.Fatal(e)
	}
	g.mu.Lock()
	g.writer = &failingWriter{path: g.path, at: 1}
	g.mu.Unlock()
	releaseOnce.Do(func() { close(release) })
	select {
	case e = <-done:
		code(t, e, "outcome_unknown")
	case <-time.After(3 * time.Second):
		t.Fatal("pending operation stuck")
	}
	for _, j := range g.state.Jobs {
		if j.PlanID == plan.ID && j.Status != "unknown" {
			t.Error("uncertain original receipt is not unknown", j.Status)
		}
		if j.ID == unrelated.ID && !sameTransferJob(j, unrelated) {
			t.Error("unrelated last receipt was rewritten", j.Status)
		}
	}
	if g.CheckPrincipal(p) == nil || g.AuthenticationMode() != "recovery" {
		t.Fatal("enrolled unknown weakened authentication")
	}
}

func sameTransferJob(a, b Job) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func TestHTTPTransferLifecycleAuthorityDoesNotReachNextRequest(t *testing.T) {
	h := newTransferHarness(t)
	b, s := syntheticBusinessRuntime(t)
	r := h.request(nil)
	r.URL.Scheme = ""
	r.URL.Host = ""
	r.TLS = &tls.ConnectionState{}
	r.RemoteAddr = "127.0.0.1:1234"
	r.SetBasicAuth("visitor", "correct horse synthetic business password")
	r, release, ok := b.gate(httptest.NewRecorder(), r, s)
	if !ok {
		t.Fatal("gate")
	}
	out, old, e := beginHTTPTransfer(httptest.NewRecorder(), r, h.owner, transferPolicy())
	if e != nil {
		t.Fatal(e)
	}
	h.owner.observeHTTPTransfer(out, old)
	h.leases = append(h.leases, old)
	old.FinishHandler(true)
	release()
	h.server.ConnState(h.conn, http.StateIdle)
	transferAwaitEnded(t, old)
	h.server.ConnState(h.conn, http.StateActive)
	out, current := h.begin(t, nil)
	h.owner.observeHTTPTransfer(out, current)
	b.close()
	transferStillLive(t, current)
	current.FinishHandler(true)
	h.server.ConnState(h.conn, http.StateIdle)
	transferAwaitEnded(t, current)
}

func TestHTTPTransferUnknownActualEvidenceBeforeClosure(t *testing.T) {
	for _, runtimeOnly := range []bool{false, true} {
		t.Run(fmt.Sprint("runtime-only=", runtimeOnly), func(t *testing.T) {
			g, p := credentialGateway(t)
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "public root") }))
			defer up.Close()
			addresses := []string{freeAddress(t), freeAddress(t), freeAddress(t)}
			for i, a := range addresses {
				applyShared(t, g, p, Spec{Name: fmt.Sprint("actual-root", i), Kind: "http", Listen: a, Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true}, fmt.Sprint("actual-enable", i))
			}
			s := Spec{Name: "actual", Kind: "http", Listen: addresses[0], Target: strings.TrimPrefix(up.URL, "http://"), HTTPPathPrefix: "/private", Enabled: true, HTTPTransfer: transferPolicyFixture()}
			applyShared(t, g, p, s, "actual-profile")
			// Model uncertain state diverging from its still-published actual route. The
			// auth fence closes the old address before the transfer fence needs its proof.
			g.mu.Lock()
			for i := range g.state.Services {
				if g.state.Services[i].Name == s.Name {
					g.state.Services[i].HTTPTransfer = nil
					g.state.Services[i].Enabled = false
				}
			}
			if !runtimeOnly {
				delete(g.forwards, s.Name)
			} // route-only evidence must suffice.
			requested := copySpec(s)
			requested.HTTPTransfer = nil
			requested.Enabled = false
			requested.Listen = addresses[1]
			auth := Spec{Name: "auth-reservation", Kind: "http", Listen: addresses[0], Target: s.Target, HTTPPathPrefix: "/auth", HTTPAuth: &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "basic"}}
			next := clone(g.state)
			g.fence(next, requested, auth)
			g.mu.Unlock()
			transferAssertListenerClosed(t, g, addresses[0])
			transferAssertListenerClosed(t, g, addresses[1])
			res, e := boundedClient(t).Get("http://" + addresses[2] + "/")
			if e != nil {
				t.Fatal("unrelated listener fenced", e)
			}
			res.Body.Close()
			if res.StatusCode != 200 {
				t.Fatal(res.StatusCode)
			}
		})
	}
}

func TestHTTPTransferLifecycleActivePhases(t *testing.T) {
	for _, phase := range []string{"upload", "response", "tail"} {
		for _, action := range []string{"stop", "dns-single", "dns-pool", "listener", "tls-expiry", "health"} {
			t.Run(phase+"/"+action, func(t *testing.T) {
				g, p := credentialGateway(t)
				entered := make(chan struct{}, 1)
				var unhealthy atomic.Bool
				up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method == "HEAD" {
						if unhealthy.Load() {
							w.WriteHeader(503)
						}
						return
					}
					if phase == "tail" {
						io.WriteString(w, "tail")
						return
					}
					select {
					case entered <- struct{}{}:
					default:
					}
					if phase == "upload" {
						io.Copy(io.Discard, r.Body)
					} else {
						w.Header().Set("Content-Length", "10000")
						io.WriteString(w, "begin")
						w.(http.Flusher).Flush()
						<-r.Context().Done()
					}
				}))
				defer up.Close()
				s := Spec{Name: "phases", Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true, HTTPTransfer: transferPolicyFixture()}
				var dns *backendDNSPeer
				if strings.HasPrefix(action, "dns") {
					dns = newBackendDNSPeer(t)
					_, port, _ := net.SplitHostPort(s.Target)
					s.Target = "upstream.test:" + port
					s.BackendDNS = &BackendDNSPolicy{Resolver: dns.conn.LocalAddr().String()}
				}
				if action == "dns-pool" || action == "health" {
					other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.Method != "HEAD" {
							t.Error("active exchange migrated")
						}
					}))
					defer other.Close()
					s.BackendPool = &BackendPoolPolicy{Mode: "priority", HealthPath: "/health", IntervalSeconds: 2, TimeoutMillis: 100, Targets: []BackendTarget{{Target: strings.TrimPrefix(other.URL, "http://")}}}
				}
				applyShared(t, g, p, s, "phase-enable")
				f := g.forwards[s.Name]
				if f.backendPool != nil {
					for _, m := range f.backendPool.members {
						f.backendPool.probeMember(m)
					}
				}
				var l *httpTransferLease
				if phase == "tail" {
					l = transferBlockedTail(t, f, f.shared, s.Listen, "", false)
				} else {
					conn, e := net.DialTimeout("tcp", s.Listen, time.Second)
					if e != nil {
						t.Fatal(e)
					}
					defer conn.Close()
					text := "GET /stream HTTP/1.1\r\nHost: " + s.Listen + "\r\n\r\n"
					if phase == "upload" {
						text = "POST /stream HTTP/1.1\r\nHost: " + s.Listen + "\r\nContent-Length: 100000\r\n\r\nx"
					}
					conn.SetWriteDeadline(time.Now().Add(time.Second))
					if _, e = io.WriteString(conn, text); e != nil {
						t.Fatal(e)
					}
					select {
					case <-entered:
					case <-time.After(time.Second):
						t.Fatal("upstream exchange not started")
					}
					f.mu.Lock()
					for lease := range f.httpTransfers {
						l = lease
					}
					f.mu.Unlock()
					if l == nil {
						t.Fatal("admitted lease missing")
					}
				}
				switch action {
				case "stop":
					s.Enabled = false
					applyShared(t, g, p, s, "phase-stop")
				case "listener":
					f.shared.failed()
				case "dns-single", "dns-pool":
					dns.change(nil, 30, "nxdomain")
					runtime := f.backendDNS
					if f.backendPool != nil {
						runtime = f.backendPool.members[0].dns
					}
					if runtime.verify(context.Background(), true) == nil {
						t.Fatal("changed DNS accepted")
					}
				case "tls-expiry":
					policy := frontendTLSPolicy{MaterialID: "phase-expiry"}
					provider := &frontendTLSProvider{entries: map[string]*frontendTLSMaterialEntry{policy.MaterialID: {binding: policy.materialBinding(), public: frontendTLSMaterial{Expires: time.Now().Add(time.Hour)}}}}
					if !f.shared.installFrontendRuntime(&frontendTLSRuntime{policy: policy, provider: provider, expires: time.Now().Add(20 * time.Millisecond)}) {
						t.Fatal("expiry")
					}
				case "health":
					unhealthy.Store(true)
					f.backendPool.probeMember(f.backendPool.members[0])
					if f.backendPool.members[0].view.Load().Code != "unhealthy" {
						t.Fatal("health not observed")
					}
					transferStillLive(t, l)
					f.close()
				}
				transferAwaitEnded(t, l)
			})
		}
	}
}

func TestHTTPTransferAPIApprovalAuthority(t *testing.T) {
	for _, change := range []string{"expired", "cancelled", "config", "session"} {
		t.Run(change, func(t *testing.T) {
			g, p := credentialGateway(t)
			// Keep the target bound while choosing the frontend address so the
			// kernel cannot hand both endpoints the same ephemeral port.
			target, e := net.Listen("tcp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer target.Close()
			s := Spec{Name: "approval", Kind: "http", Listen: freeAddress(t), Target: target.Addr().String(), HTTPTransfer: transferPolicyFixture()}
			plan, e := g.Preview(p, s)
			if e != nil {
				t.Fatal(e)
			}
			want := ""
			switch change {
			case "expired":
				now := g.now()
				g.now = func() time.Time { return now.Add(3 * time.Minute) }
				want = "approval_expired"
			case "cancelled":
				if e = g.Cancel(p, plan.ID); e != nil {
					t.Fatal(e)
				}
				want = "cancelled"
			case "config":
				other := s
				other.Name = "another"
				applyShared(t, g, p, other, "changed-version")
				want = "config_conflict"
			case "session":
				g.RevokeAccountSession(p)
				want = "unauthorized"
			}
			_, e = g.Execute(p, plan.ID, "approval-key")
			code(t, e, want)
		})
	}
}

func TestHTTPTransferUnknownAllWritesPoolAuth(t *testing.T) {
	for at := 1; at <= 3; at++ {
		for _, after := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/after=%v", at, after), func(t *testing.T) {
				g, p, f, _, client, authority := transferAuthFixture(t, true)
				action, form := transferNativeForm(t, client, authority, "login")
				form.Set("username", "visitor")
				form.Set("password", "correct horse synthetic business password")
				transferNativePost(t, client, authority, action, form)
				u, _ := url.Parse("https://" + authority + "/")
				cookie := client.Jar.Cookies(u)[0]
				l := transferBlockedTail(t, f, f.shared, authority, "Cookie: "+cookie.String()+"\r\n", true)
				s := copySpec(f.spec)
				s.Enabled = false
				plan, e := g.Preview(p, s)
				if e != nil {
					t.Fatal(e)
				}
				before := append([]Job{}, g.state.Jobs...)
				g.writer = &failingWriter{path: g.path, at: at, after: after}
				_, e = g.Execute(p, plan.ID, "pool-auth-stop")
				code(t, e, "outcome_unknown")
				transferAssertRevoked(t, l)
				transferAssertListenerClosed(t, g, s.Listen)
				if f.shared.healthy() {
					t.Fatal("uncertain auth listener remains live")
				}
				found := false
				for _, j := range g.state.Jobs {
					if j.PlanID == plan.ID {
						found = j.Status == "unknown" && j.Digest == plan.Digest
					}
				}
				if !found {
					t.Fatal("exact unknown receipt missing")
				}
				for i, j := range before {
					if !sameTransferJob(j, g.state.Jobs[i]) {
						t.Fatal("other receipt changed")
					}
				}
				_, e = g.Execute(p, plan.ID, "different-auth-key")
				code(t, e, "unauthorized")
			})
		}
	}
}

func TestHTTPTransferLifecycleAuthorityBarrier(t *testing.T) {
	h := newTransferHarness(t)
	b, _ := syntheticBusinessRuntime(t)
	r, release := b.lease(h.request(nil), nil)
	out, l, e := beginHTTPTransfer(httptest.NewRecorder(), r, h.owner, transferPolicy())
	if e != nil {
		t.Fatal(e)
	}
	h.leases = append(h.leases, l)
	h.owner.observeHTTPTransfer(out, l)
	l.FinishHandler(true)
	release()
	entered, proceed := make(chan struct{}), make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(proceed) })
	l.runtimeWatch.stopAndWait()
	l.connection.mu.Lock()
	l.runtimeWatch = newHTTPTransferContextWatch(b.ctx, func() { close(entered); <-proceed; l.Abort("http_transfer_aborted") })
	l.connection.mu.Unlock()
	b.close()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("authority callback missing")
	}
	idle := make(chan struct{})
	go func() { h.server.ConnState(h.conn, http.StateIdle); close(idle) }()
	select {
	case <-idle:
		t.Fatal("Idle passed a running authority callback")
	case <-time.After(20 * time.Millisecond):
	}
	once.Do(func() { close(proceed) })
	select {
	case <-idle:
	case <-time.After(time.Second):
		t.Fatal("authority callback cleanup stuck")
	}
	transferAwaitEnded(t, l)
	l.connection.mu.Lock()
	reason := l.reason
	runtime, session := l.runtimeWatch, l.sessionWatch
	l.connection.mu.Unlock()
	if reason != "http_transfer_aborted" || runtime != nil || session != nil {
		t.Fatal("revoked Idle escaped authority or retained watchers", reason)
	}
}

func TestHTTPTransferUnknownBootstrapReceiptControl(t *testing.T) {
	// The pre-existing bootstrap read path is preserved. New transfer profiles
	// require enrollment, whose WriteBlocked denial is deliberately unchanged.
	g := openTest(t)
	s := Spec{Name: "legacy-receipt", Kind: "http", Listen: freeAddress(t), Target: freeAddress(t)}
	plan, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	g.writer = &failingWriter{path: g.path, at: 1}
	_, e = g.Execute(owner, plan.ID, "legacy-key")
	code(t, e, "outcome_unknown")
	job, e := g.Execute(owner, plan.ID, "legacy-key")
	if e != nil || job.Status != "unknown" || job.PlanID != plan.ID || job.Digest != plan.Digest {
		t.Fatal(job, e)
	}
	_, e = g.Execute(owner, plan.ID, "new-legacy-key")
	code(t, e, "recovery_required")
}

func TestHTTPTransferUnknownFailedTerminalRetainsPlan(t *testing.T) {
	g, p := credentialGateway(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "PUBLIC ROOT") }))
	defer up.Close()
	address := freeAddress(t)
	applyShared(t, g, p, Spec{Name: "terminal-root", Kind: "http", Listen: address, Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true}, "terminal-root")
	// Pool preflight occurs after the durable intent. Its failure uses the
	// failed-terminal save path, before desired Services includes this profile.
	s := Spec{Name: "terminal-profile", Kind: "http", Listen: address, Target: strings.TrimPrefix(up.URL, "http://"), HTTPPathPrefix: "/private", Enabled: true, HTTPTransfer: transferPolicyFixture(), BackendPool: &BackendPoolPolicy{Mode: "priority", HealthPath: "/health", IntervalSeconds: 2, TimeoutMillis: 100, Targets: []BackendTarget{{Target: freeAddress(t)}}}}
	plan, e := g.Preview(p, s)
	if e != nil {
		t.Fatal(e)
	}
	g.writer = &failingWriter{path: g.path, at: 2}
	_, e = g.Execute(p, plan.ID, "failed-terminal")
	code(t, e, "outcome_unknown")
	transferAssertListenerClosed(t, g, address)
}

func TestHTTPTransferUnknownActualListenerAddress(t *testing.T) {
	g, p := credentialGateway(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "old actual route") }))
	defer up.Close()
	old, new := freeAddress(t), freeAddress(t)
	applyShared(t, g, p, Spec{Name: "actual-address-root", Kind: "http", Listen: old, Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true}, "actual-root-address")
	s := Spec{Name: "actual-address", Kind: "http", HTTPPathPrefix: "/private", Listen: old, Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true, HTTPTransfer: transferPolicyFixture()}
	applyShared(t, g, p, s, "actual-address")
	f := g.forwards[s.Name]
	h := f.shared
	// An uncertain address claim cannot erase which listener actually owns it.
	g.mu.Lock()
	f.mu.Lock()
	f.spec.Listen = new
	f.mu.Unlock()
	h.mu.Lock()
	for i := range h.routes {
		if h.routes[i].spec.Name == s.Name {
			h.routes[i].spec.Listen = new
		}
	}
	h.mu.Unlock()
	for i := range g.state.Services {
		if g.state.Services[i].Name == s.Name {
			g.state.Services[i].Listen = new
		}
	}
	requested := copySpec(s)
	requested.Listen = new
	requested.Enabled = false
	g.fence(clone(g.state), requested)
	g.mu.Unlock()
	transferAssertListenerClosed(t, g, old)
}

func TestHTTPTransferUnknownReopenOriginalReceipt(t *testing.T) {
	for at := 1; at <= 3; at++ {
		t.Run(fmt.Sprint(at), func(t *testing.T) {
			g, p := credentialGateway(t)
			s := Spec{Name: "reopen", Kind: "http", Listen: freeAddress(t), Target: freeAddress(t), HTTPTransfer: transferPolicyFixture()}
			plan, e := g.Preview(p, s)
			if e != nil {
				t.Fatal(e)
			}
			g.writer = &failingWriter{path: g.path, at: at, after: true}
			_, e = g.Execute(p, plan.ID, "original-reopen-key")
			code(t, e, "outcome_unknown")
			var original Job
			for _, j := range g.state.Jobs {
				if j.PlanID == plan.ID {
					original = j
				}
			}
			if original.Status != "unknown" {
				t.Fatal("uncertain receipt missing")
			}
			path := g.path
			g.Close()
			restored, e := Open(path)
			if e != nil {
				t.Fatal(e)
			}
			defer restored.Close()
			principal, e := restored.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "restored-receipt-session")
			if e != nil {
				t.Fatal(e)
			}
			before := len(restored.state.Jobs)
			version := restored.state.Version
			job, e := restored.Execute(principal, plan.ID, "original-reopen-key")
			if e != nil {
				t.Fatal(e)
			}
			want := "unknown"
			if at == 3 {
				want = "succeeded"
			} // terminal rename really persisted.
			if job.ID != original.ID || job.PlanID != plan.ID || job.Digest != plan.Digest || job.Status != want || len(restored.state.Jobs) != before || restored.state.Version != version {
				t.Fatal("original receipt reread changed authority", job)
			}
			if _, e = restored.Execute(principal, plan.ID, "different-reopen-key"); e == nil {
				t.Fatal("new key replayed unavailable approval")
			}
		})
	}
}

func TestHTTPTransferLifecycleInvalidationAdmissionBarrier(t *testing.T) {
	old := newTransferHarness(t)
	r, l := old.begin(t, nil)
	old.owner.observeHTTPTransfer(r, l)
	l.FinishHandler(true)
	old.conn.closeEntered = make(chan struct{})
	old.conn.closeRelease = make(chan struct{})
	var release sync.Once
	defer release.Do(func() { close(old.conn.closeRelease) })
	waiting := newTransferHarness(t)
	waiting.owner = old.owner
	prior, priorDone, ok := old.owner.beginSharedRequest(waiting.ctx)
	if !ok {
		t.Fatal("prior shared admission")
	}
	defer priorDone()
	done := make(chan struct{})
	go func() { old.owner.invalidateHTTPRequests(); close(done) }()
	select {
	case <-old.conn.closeEntered:
	case <-time.After(time.Second):
		t.Fatal("old close did not block")
	}
	// This request passed shared admission before invalidation, but has not yet
	// installed its transfer. Closing a different socket cannot let it escape.
	out, late, e := beginHTTPTransfer(httptest.NewRecorder(), waiting.request(nil).WithContext(prior), old.owner, transferPolicy())
	if e == nil {
		waiting.leases = append(waiting.leases, late)
		old.owner.observeHTTPTransfer(out, late)
		late.FinishHandler(true)
		priorDone()
	}
	fresh := newTransferHarness(t)
	fresh.owner = old.owner
	current, finish, ok := fresh.owner.beginSharedRequest(fresh.ctx)
	if !ok {
		t.Fatal("new shared admission")
	}
	defer finish()
	out, next, e := beginHTTPTransfer(httptest.NewRecorder(), fresh.request(nil).WithContext(current), old.owner, transferPolicy())
	if e != nil {
		t.Fatal(e)
	}
	fresh.leases = append(fresh.leases, next)
	old.owner.observeHTTPTransfer(out, next)
	release.Do(func() { close(old.conn.closeRelease) })
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("invalidation stuck")
	}
	if late != nil {
		late.connection.mu.Lock()
		revoked := late.reason != ""
		late.connection.mu.Unlock()
		if !revoked {
			t.Error("pre-invalidation request escaped after the lease snapshot")
		}
	}
	transferStillLive(t, next)
	next.FinishHandler(true)
	fresh.server.ConnState(fresh.conn, http.StateIdle)
	old.server.ConnState(old.conn, http.StateClosed)
	waiting.server.ConnState(waiting.conn, http.StateClosed)
}
