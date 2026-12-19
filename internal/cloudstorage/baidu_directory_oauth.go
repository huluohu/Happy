package cloudstorage

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Baidu's documented directory OAuth lane is distinct from the HTTPS
// management callback. Only the explicit same-device option uses this adapter.
const baiduDirectoryAuthorize = "https://pan.baidu.com/union/oauth/authorize"
const baiduDirectoryToken = "https://pan.baidu.com/xpan/oauth/get"

type baiduDirectoryConfig struct {
	clientID, secret, callback, folder string
	relayDir                           string
}

type baiduDirectorySession struct {
	cfg                 baiduDirectoryConfig
	authorizeURL, state string
	reviewID            string
	consent             *regionalConsent
	ctx                 context.Context
	cancel              context.CancelFunc
	server              *http.Server
	codes               chan string
	used                atomic.Bool
	sealed              atomic.Bool
	declined            atomic.Bool
	http                *http.Client
}

func fixedBaiduLoopback(raw string) (*url.URL, string, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "http" || u.User != nil || u.Opaque != "" || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" ||
		u.Path == "" || u.Path == "/" || !strings.HasPrefix(u.Path, "/") || path.Clean(u.Path) != u.Path || !safeName(u.Path) || strings.Contains(u.Path, "\\") || u.EscapedPath() != u.Path {
		return nil, "", ErrInvalid
	}
	host := u.Hostname()
	port := u.Port()
	n, e := strconv.ParseUint(port, 10, 16)
	if (host != "localhost" && host != "127.0.0.1" && host != "::1") || e != nil || n < 1024 || strconv.FormatUint(n, 10) != port || u.Host != net.JoinHostPort(host, port) || raw != u.String() {
		return nil, "", ErrInvalid
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	return u, net.JoinHostPort(host, port), nil
}

func baiduCallbackLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	return err == nil && net.ParseIP(host).IsLoopback()
}

func baiduCallbackRequest(r *http.Request, callback *url.URL) bool {
	return r.Host == callback.Host && r.URL.Path == callback.Path && r.URL.EscapedPath() == callback.Path &&
		!r.URL.IsAbs() && r.Method == "GET" && r.ContentLength == 0 && len(r.TransferEncoding) == 0 && len(r.URL.RawQuery) <= 12000
}

func closeBaiduCallbackListeners(listeners []net.Listener) {
	for _, listener := range listeners {
		_ = listener.Close()
	}
}

func listenBaiduDirectCallback(ctx context.Context, callback *url.URL, bind string) ([]net.Listener, error) {
	var lc net.ListenConfig
	if callback.Hostname() != "localhost" {
		listener, err := lc.Listen(ctx, "tcp", bind)
		if err != nil {
			return nil, err
		}
		return []net.Listener{listener}, nil
	}
	// The registered name can be resolved to either loopback. Do not accept
	// a split binding where another process already owns one of its ports.
	var listeners []net.Listener
	for _, endpoint := range []struct{ network, host string }{{"tcp4", "127.0.0.1"}, {"tcp6", "::1"}} {
		listener, err := lc.Listen(ctx, endpoint.network, net.JoinHostPort(endpoint.host, callback.Port()))
		if err != nil {
			if baiduLoopbackFamilyUnavailable(err) {
				continue
			}
			closeBaiduCallbackListeners(listeners)
			return nil, err
		}
		listeners = append(listeners, listener)
	}
	if len(listeners) == 0 {
		return nil, ErrProvider
	}
	return listeners, nil
}

func newBaiduDirectorySession(parent context.Context, c baiduDirectoryConfig, owner string, tr http.RoundTripper) (*baiduDirectorySession, error) {
	if parent == nil || parent.Err() != nil || !providerID.MatchString(c.clientID) || len(c.secret) > 4096 || !bearer.MatchString(c.secret) {
		return nil, ErrInvalid
	}
	if _, e := newBaiduApprovedCatalog(baiduAPIOrigin, c.folder, "validation", tr); e != nil {
		return nil, e
	}
	callback, bind, e := fixedBaiduLoopback(c.callback)
	if e != nil {
		return nil, e
	}
	state, _, consent, e := newRegionalConsent("baidu", owner, time.Now(), false)
	if e != nil {
		return nil, e
	}
	var listeners []net.Listener
	if c.relayDir != "" {
		if callback.Hostname() != "127.0.0.1" {
			consent.cancel()
			return nil, ErrInvalid
		}
		var listener net.Listener
		listener, e = openBaiduRelaySocket(c.relayDir)
		if e == nil {
			listeners = []net.Listener{listener}
		}
	} else {
		listeners, e = listenBaiduDirectCallback(parent, callback, bind)
	}
	if e != nil {
		consent.cancel()
		return nil, ErrProvider
	}
	s := newBaiduDirectoryState(parent, c, state, consent, tr)
	s.server = &http.Server{Handler: s.callbackHandler(owner, callback,
		func(r *http.Request) bool { return c.relayDir != "" || baiduCallbackLoopback(r.RemoteAddr) },
		func() { closeBaiduCallbackListeners(listeners) }, c.relayDir != ""), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, MaxHeaderBytes: 16 << 10}
	s.server.SetKeepAlivesEnabled(false)
	for _, listener := range listeners {
		go func() {
			if e := s.server.Serve(listener); !errors.Is(e, http.ErrServerClosed) && !(errors.Is(e, net.ErrClosed) && s.sealed.Load()) {
				s.cancel()
			}
		}()
	}
	context.AfterFunc(s.ctx, func() { s.consent.cancel(); _ = s.server.Close() })
	return s, nil
}

// The original constructor still exclusively validates the fixed loopback
// callback and host/relay transport before constructing directory state.
func newBaiduDirectoryState(parent context.Context, c baiduDirectoryConfig, state string, consent *regionalConsent, tr http.RoundTripper) *baiduDirectorySession {
	ctx, cancel := context.WithTimeout(parent, 5*time.Minute)
	q := url.Values{"authorization_type": {"directory"}, "response_type": {"code"}, "scope": {"basic,netdisk"}, "client_id": {c.clientID}, "redirect_uri": {c.callback}, "state": {state}}
	// A noncredential identifier for the exact local review. Never return
	// the consumed OAuth state or a code as a management action binding.
	digest := sha256.Sum256([]byte("happy/baidu-directory-review/v1:" + state))
	return &baiduDirectorySession{cfg: c, authorizeURL: baiduDirectoryAuthorize + "?" + q.Encode(), state: state,
		reviewID: base64.RawURLEncoding.EncodeToString(digest[:]), ctx: ctx, cancel: cancel, consent: consent, codes: make(chan string, 1), http: providerHTTP(tr)}

}

func (s *baiduDirectorySession) callbackHandler(owner string, callback *url.URL, transportAllowed func(*http.Request) bool, retireCallback func(), deniedForbidden bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		if !transportAllowed(r) || !baiduCallbackRequest(r, callback) || s.ctx.Err() != nil {
			writeBaiduCallbackMessage(w, r, http.StatusBadRequest, baiduCallbackInvalid)
			return
		}
		params, err := url.ParseQuery(r.URL.RawQuery)
		code := params.Get("code")
		denied := params.Get("error") != ""
		if err != nil || len(params["state"]) != 1 {
			writeBaiduCallbackMessage(w, r, http.StatusBadRequest, baiduCallbackInvalid)
			return
		}
		for _, key := range []string{"code", "error", "error_description"} {
			if len(params[key]) > 1 {
				writeBaiduCallbackMessage(w, r, http.StatusBadRequest, baiduCallbackInvalid)
				return
			}
		}
		if denied {
			if params.Has("code") || len(params.Get("error")) > 160 || len(params.Get("error_description")) > 1024 {
				writeBaiduCallbackMessage(w, r, http.StatusBadRequest, baiduCallbackInvalid)
				return
			}
		} else if len(params["code"]) != 1 || len(code) > 8192 || !bearer.MatchString(code) || params.Has("error_description") || params.Has("error") {
			writeBaiduCallbackMessage(w, r, http.StatusBadRequest, baiduCallbackInvalid)
			return
		}
		if _, valid := s.consent.consume("baidu", owner, params.Get("state"), time.Now()); !valid {
			writeBaiduCallbackMessage(w, r, http.StatusBadRequest, baiduCallbackInvalid)
			return
		}
		// A valid callback consumes the state before the browser explicitly
		// completes the exchange. Stop accepting connections immediately
		// without closing this response or canceling the separate exchange.
		s.sealed.Store(true)
		retireCallback()
		if denied {
			// The owner can return as soon as the response bytes arrive.
			// Retire the review before acknowledging, not after Flush.
			s.declined.Store(true)
			status := http.StatusOK
			if deniedForbidden {
				status = http.StatusForbidden
			}
			writeBaiduCallbackMessage(w, r, status, baiduCallbackDeclined)
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			s.cancel()
			return
		}
		// The local review must be ready before the browser can receive
		// the acknowledgement and read its status. Only an explicit
		// owner confirmation consumes this queued code.
		s.codes <- code
		writeBaiduCallbackMessage(w, r, http.StatusOK, baiduCallbackReceived)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	})
}

func (s *baiduDirectorySession) String() string   { return "[Baidu directory consent redacted]" }
func (s *baiduDirectorySession) GoString() string { return s.String() }

func (s *baiduDirectorySession) close() {
	s.cancel()
	_ = s.server.Close()
}

func (s *baiduDirectorySession) wait() (ephemeralGoogleGrant, error) {
	if !s.used.CompareAndSwap(false, true) {
		return ephemeralGoogleGrant{}, ErrScope
	}
	defer s.close()
	select {
	case <-s.ctx.Done():
		return ephemeralGoogleGrant{}, ErrScope
	case code := <-s.codes:
		return s.exchange(code)
	}
}

func (s *baiduDirectorySession) exchange(code string) (ephemeralGoogleGrant, error) {
	if s.ctx.Err() != nil {
		return ephemeralGoogleGrant{}, ErrScope
	}
	q := url.Values{"method": {"token"}, "client_id": {s.cfg.clientID}, "client_secret": {s.cfg.secret}, "code": {code}, "state": {s.state}, "redirect_uri": {s.cfg.callback}}
	req, e := http.NewRequestWithContext(s.ctx, "GET", baiduDirectoryToken+"?"+q.Encode(), nil)
	if e != nil {
		return ephemeralGoogleGrant{}, ErrProvider
	}
	req.Close = true
	req.Header.Set("Accept", "application/json")
	resp, e := s.http.Do(req)
	if e != nil {
		return ephemeralGoogleGrant{}, ErrProvider
	}
	grant, e := readBaiduDirectoryGrant(resp, s.cfg.folder, s.cfg.callback, s.state, time.Now())
	if s.ctx.Err() != nil {
		return ephemeralGoogleGrant{}, ErrScope
	}
	return grant, e
}

func readBaiduDirectoryGrant(resp *http.Response, folder, callback, state string, now time.Time) (ephemeralGoogleGrant, error) {
	// The public SDK documents the directory-only nested shape. Do not fall
	// back to account-level flat tokens or resolve ambiguity by unioning grants.
	defer resp.Body.Close()
	watched := &io.LimitedReader{R: resp.Body, N: (1 << 20) + 1}
	copyResp := *resp
	copyResp.Body = io.NopCloser(watched)
	var envelope struct {
		Errno      *int            `json:"errno"`
		Data       json.RawMessage `json:"data"`
		Access     json.RawMessage `json:"access_token"`
		OAuthError string          `json:"error"`
	}
	if e := readJSON(&copyResp, &envelope); e != nil || watched.N == 0 || envelope.Errno == nil || *envelope.Errno != 0 || envelope.Access != nil || envelope.OAuthError != "" || len(envelope.Data) == 0 {
		return ephemeralGoogleGrant{}, ErrProvider
	}
	var data struct {
		Access   string   `json:"access_token"`
		Scope    string   `json:"scope"`
		Paths    []string `json:"authorized_paths"`
		Lifetime int      `json:"expires_in"`
		Redirect string   `json:"redirect_uri"`
	}
	if json.Unmarshal(envelope.Data, &data) != nil || !bearer.MatchString(data.Access) || len(data.Access) > 16384 ||
		!baiduScope(data.Scope) || data.Lifetime < 1 || data.Lifetime > 31*86400 {
		return ephemeralGoogleGrant{}, ErrProvider
	}
	if len(data.Paths) != 1 || data.Paths[0] != folder {
		return ephemeralGoogleGrant{}, ErrScope
	}
	if data.Redirect != "" {
		u, e := url.Parse(data.Redirect)
		if e != nil || u.User != nil || u.Opaque != "" || u.Fragment != "" || u.RawPath != "" {
			return ephemeralGoogleGrant{}, ErrScope
		}
		q, e := url.ParseQuery(u.RawQuery)
		u.RawQuery = ""
		if e != nil || u.ForceQuery || u.String() != callback || len(q["state"]) != 1 || q.Get("state") != state {
			return ephemeralGoogleGrant{}, ErrScope
		}
	}
	return ephemeralGoogleGrant{token: data.Access, expires: now.Add(time.Duration(data.Lifetime) * time.Second)}, nil
}
