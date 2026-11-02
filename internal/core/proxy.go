package core

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"
)

const ManagementCookieName = "happy_session"
const ManagementLoginIntentCookieName = "happy-login-intent"

func managementCookie(name string) bool {
	return name == ManagementCookieName || name == ManagementLoginIntentCookieName
}

func (f *forward) httpServer() (*http.Server, error) {
	if e := validateCORS(f.spec); e != nil {
		return nil, e
	}
	if e := validateResponseHeaders(f.spec); e != nil {
		return nil, e
	}
	if httpAction(f.spec) == "redirect" {
		if e := validateHTTPRedirect(f.spec); e != nil {
			return nil, e
		}
		return f.redirectHTTPServer(), nil
	}
	prefix, strip := f.spec.HTTPPathPrefix, f.spec.HTTPStripPrefix
	policy := f.spec
	authority := effectiveHTTPAuthority(policy, f.l.Addr().String())
	tlsConfig, e := upstreamTLSConfig(f.spec)
	if e != nil {
		return nil, e
	}
	transport := &http.Transport{Proxy: nil, TLSClientConfig: tlsConfig, TLSHandshakeTimeout: 5 * time.Second, DialContext: (&net.Dialer{Timeout: time.Second}).DialContext, ResponseHeaderTimeout: 5 * time.Second, IdleConnTimeout: 30 * time.Second, MaxIdleConns: 4, MaxIdleConnsPerHost: 4, MaxConnsPerHost: 64, MaxResponseHeaderBytes: 32 << 10}
	f.transport = transport
	if policy.BackendDNS != nil && policy.BackendPool == nil {
		f.backendDNS = newBackendDNSRuntime(policy, func() {
			if f.backendDNSFence != nil {
				f.backendDNSFence.block(f.backendDNS.diagnostic())
			}
			f.invalidateHTTPRequests()
			transport.CloseIdleConnections()
		})
		transport.DialContext = f.backendDNS.dial
	}
	var roundTripper http.RoundTripper = transport
	if policy.BackendPool != nil {
		transport.CloseIdleConnections()
		pool, err := newBackendPoolRuntime(policy, f)
		if err != nil {
			return nil, err
		}
		f.backendPool = pool
		roundTripper = pool
	}
	proxy := &httputil.ReverseProxy{Transport: roundTripper, Rewrite: func(p *httputil.ProxyRequest) {
		f.mu.Lock()
		target := f.target
		scheme := upstreamScheme(f.spec)
		f.mu.Unlock()
		p.SetURL(&url.URL{Scheme: scheme, Host: target})
		rewriteProxyHeaders(p, policy)
		if prefix != "" {
			path, _ := proxyPath(p.In.URL, prefix, strip)
			p.Out.URL.Path = path
			p.Out.URL.RawPath = ""
		}
		p.Out.URL.Opaque = ""
		p.Out.URL.User = nil
		p.Out.Header.Del("Cookie")
		p.Out.Header.Del("X-Happy-Session")
		for _, c := range p.In.Cookies() {
			if !managementCookie(c.Name) {
				p.Out.AddCookie(c)
			}
		}
	}, ModifyResponse: func(r *http.Response) error {
		if r.StatusCode == http.StatusSwitchingProtocols {
			if e := verifyWebsocketResponse(r); e != nil {
				return e
			}
		}
		filterManagementResponseCookies(r.Header)
		applyCORSResponse(r, policy.HTTPCORS)
		applyResponseHeaders(r, policy.HTTPResponseHeaders, policy.HTTPCORS != nil)
		code := "upstream_response"
		if r.StatusCode >= 400 {
			code = "upstream_http_error"
		}
		f.httpObservation(code, r.StatusCode, false, false)
		return nil
	}, ErrorHandler: func(w http.ResponseWriter, r *http.Request, e error) {
		if policy.HTTPCORS != nil {
			addCORSVary(w.Header(), "Origin")
		}
		status := http.StatusBadGateway
		code := proxyErrorCode(e)
		if problem, ok := e.(*Error); ok && (problem.Code == "backend_pool_unavailable" || problem.Code == "backend_pool_stopped" || problem.Code == "backend_dns_requires_stop") {
			status = http.StatusServiceUnavailable
			code = problem.Code
		}
		f.httpObservation(code, status, false, true)
		http.Error(w, code, status)
	}, ErrorLog: log.New(io.Discard, "", 0)}
	return &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.httpRequest()
		reject := func(code string, status int) {
			if policy.HTTPCORS != nil {
				addCORSVary(w.Header(), "Origin")
			}
			f.httpObservation(code, status, true, false)
			http.Error(w, code, status)
		}

		if code, status := validateProxyRequest(policy, authority, r); status != 0 {
			reject(code, status)
			return
		}
		if f.backendPool != nil {
			ctx, cancel := context.WithCancel(r.Context())
			stop := context.AfterFunc(f.backendPool.ctx, cancel)
			defer cancel()
			defer stop()
			r = r.WithContext(ctx)
		}
		if f.backendDNS != nil {
			ctx, cancel := context.WithCancel(r.Context())
			stop := context.AfterFunc(f.backendDNS.ctx, cancel)
			defer cancel()
			defer stop()
			r = r.WithContext(ctx)
			if e := f.backendDNS.ensure(ctx); e != nil {
				code := "backend_dns_unavailable"
				if problem, ok := e.(*Error); ok {
					code = problem.Code
				}
				reject(code, http.StatusServiceUnavailable)
				return
			}
		}
		if len(r.Header.Values("Upgrade")) > 0 || connectionUpgrade(r.Header.Values("Connection")) {
			f.mu.Lock()
			enabled := f.spec.WebSocket
			revision := f.revision
			lifetime := websocketLifetime(f.spec)
			f.mu.Unlock()
			if !enabled {
				reject("upgrade_unavailable", 501)
				return
			}
			scheme := "http"
			if r.TLS != nil {
				scheme = "https"
			}
			originAuthority, matched := concreteMatchedAuthority(r.Host, authority)
			if !matched || len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != scheme+"://"+originAuthority {
				reject("websocket_origin_denied", 403)
				return
			}
			if !validWebsocketRequest(r) {
				reject("invalid_websocket_handshake", 400)
				return
			}
			tunnel := &websocketTunnel{requestContext: r.Context(), owner: f, revision: revision, lifetime: lifetime, key: strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))}
			stopContext := context.AfterFunc(r.Context(), tunnel.Close)
			defer stopContext()
			defer tunnel.Close()
			r = r.WithContext(context.WithValue(r.Context(), websocketContextKey{}, tunnel))
			proxy.ServeHTTP(&websocketWriter{ResponseWriter: w, tunnel: tunnel}, r)
			return
		}
		if handled, code, status := corsRequest(w, r, policy.HTTPCORS); handled {
			if status >= 400 {
				reject(code, status)
			} else {
				f.httpObservation(code, status, false, false)
			}
			return
		}
		proxy.ServeHTTP(w, r)
	}), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0)}, nil
}

func connectionUpgrade(values []string) bool {
	for _, v := range values {
		for _, token := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
				return true
			}
		}
	}
	return false
}

// One front-door validator for proxy and fixed redirect actions.
func validateProxyRequest(policy Spec, authority string, r *http.Request) (string, int) {
	if r.Method == http.MethodConnect {
		return "connect_unavailable", 405
	}
	if r.URL.IsAbs() || r.URL.Opaque != "" {
		return "invalid_proxy_request", 400
	}
	if policy.HTTPHost != "" && authorityPatternRank(r.Host, authority) == 0 {
		return "host_not_matched", 421
	}
	if policy.HTTPHost == "" && r.Host != authority {
		return "invalid_proxy_request", 400
	}
	if _, status := proxyPath(r.URL, policy.HTTPPathPrefix, policy.HTTPStripPrefix); status != 0 {
		if status == 404 {
			return "path_not_matched", 404
		}
		return "invalid_proxy_path", status
	}
	return "", 0
}
