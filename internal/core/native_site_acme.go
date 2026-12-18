package core

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"happy.local/happy/internal/managementorigin"
)

type nativeSiteACMEProfile struct {
	Version       int    `json:"version"`
	Listen        string `json:"listen"`
	Origin        string `json:"origin"`
	Upstream      string `json:"upstream"`
	TLSInput      string `json:"tlsInput"`
	RenewalPolicy string `json:"renewalPolicy"`
	HTTP01        string `json:"http01"`
}

func readNativeSiteACMEProfile(file string) (nativeSiteACMEProfile, [32]byte, error) {
	var p nativeSiteACMEProfile
	denied := fail("site_acme_profile_invalid")
	if runtime.GOOS != "linux" || !filepath.IsAbs(file) || filepath.Clean(file) != file {
		return p, [32]byte{}, denied
	}
	raw, e := readLocalPrivateInput(file, 12<<10)
	defer clear(raw)
	allowed := map[string]bool{"version": true, "listen": true, "origin": true, "upstream": true, "tlsInput": true, "renewalPolicy": true, "http01": true}
	if e != nil || strictObject(raw, allowed, &p) != nil || p.Version != 1 ||
		!validNativeAutoRenewalBind(p.Listen) || !validNativeAutoRenewalBind(p.Upstream) || !validNativeAutoRenewalBind(p.HTTP01) ||
		p.Listen == p.Upstream || p.Listen == p.HTTP01 || p.Upstream == p.HTTP01 ||
		!filepath.IsAbs(p.TLSInput) || filepath.Clean(p.TLSInput) != p.TLSInput ||
		!filepath.IsAbs(p.RenewalPolicy) || filepath.Clean(p.RenewalPolicy) != p.RenewalPolicy ||
		p.TLSInput == p.RenewalPolicy || file == p.TLSInput || file == p.RenewalPolicy {
		return nativeSiteACMEProfile{}, [32]byte{}, denied
	}
	origin, e := managementorigin.ParsePinnedDNSProvider(p.Origin)
	_, port, _ := net.SplitHostPort(p.Listen)
	if e != nil || origin.Port() != port {
		return nativeSiteACMEProfile{}, [32]byte{}, denied
	}
	return p, sha256.Sum256(raw), nil
}

func newNativeSiteProxy(authority, upstream string) (http.Handler, func()) {
	tr := &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != upstream {
			return nil, fail("site_upstream_unavailable")
		}
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", upstream)
	}, MaxIdleConns: 8, MaxIdleConnsPerHost: 8, MaxConnsPerHost: 32, IdleConnTimeout: 20 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second, MaxResponseHeaderBytes: 32 << 10, DisableCompression: true}
	destination := &url.URL{Scheme: "http", Host: upstream}
	p := &httputil.ReverseProxy{Transport: tr, ErrorLog: log.New(io.Discard, "", 0)}
	p.Rewrite = func(r *httputil.ProxyRequest) {
		r.SetURL(destination)
		r.Out.Host = authority
		r.Out.Header = make(http.Header)
		for _, name := range []string{"Accept", "Accept-Language", "If-Modified-Since", "If-None-Match"} {
			if values := r.In.Header.Values(name); len(values) > 0 {
				r.Out.Header[name] = append([]string(nil), values...)
			}
		}
		r.Out.Header.Set("User-Agent", "Happy/site")
	}
	p.ModifyResponse = func(r *http.Response) error {
		for _, name := range []string{"Set-Cookie", "WWW-Authenticate", "Proxy-Authenticate", "Alt-Svc", "Refresh", "Location", "Clear-Site-Data"} {
			r.Header.Del(name)
		}
		if r.StatusCode < 200 || (r.StatusCode >= 300 && r.StatusCode < 400 && r.StatusCode != 304) {
			return fail("site_upstream_redirect_refused")
		}
		return nil
	}
	p.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) {
		http.Error(w, "site_upstream_unavailable", http.StatusBadGateway)
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != authority {
			http.Error(w, "site_host_denied", http.StatusMisdirectedRequest)
			return
		}
		if r.Method != "GET" && r.Method != "HEAD" {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "site_read_only", 405)
			return
		}
		if r.URL.IsAbs() || r.URL.Opaque != "" || r.URL.Host != "" || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery ||
			r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.Header.Get("Upgrade") != "" || r.URL.Path == "" || !strings.HasPrefix(r.URL.Path, "/") ||
			strings.Contains(r.URL.Path, "\\") || strings.Contains(r.URL.Path, "//") {
			http.Error(w, "site_request_invalid", 400)
			return
		}
		for _, segment := range strings.Split(r.URL.Path, "/") {
			if segment == "." || segment == ".." {
				http.Error(w, "site_request_invalid", 400)
				return
			}
		}
		if r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/.well-known" || strings.HasPrefix(r.URL.Path, "/.well-known/") {
			http.NotFound(w, r)
			return
		}
		p.ServeHTTP(w, r)
	})
	return h, tr.CloseIdleConnections
}

// RunNativeSiteACME starts an explicitly pinned website edge. A version 1
// profile selects the exact-host HTTP-01 edge; version 2 selects the
// two-origin owned DNS-01 edge. Neither registers management routes.
func RunNativeSiteACME(parent context.Context, file string) error {
	if parent == nil || parent.Err() != nil || runtime.GOOS != "linux" || !filepath.IsAbs(file) || filepath.Clean(file) != file {
		return fail("site_acme_profile_invalid")
	}
	raw, err := readLocalPrivateInput(file, 12<<10)
	var selector struct {
		Version int `json:"version"`
	}
	e := json.Unmarshal(raw, &selector)
	clear(raw)
	if err != nil || e != nil {
		return fail("site_acme_profile_invalid")
	}
	if selector.Version == 2 {
		return runNativePairedDNSWebsite(parent, file)
	}
	p, digest, e := readNativeSiteACMEProfile(file)
	if e != nil {
		return e
	}
	u, _ := managementorigin.ParsePinnedDNSProvider(p.Origin)
	driver, e := PinNativeAutoACMERenewal(p.RenewalPolicy, p.HTTP01)
	if e != nil || len(driver.policy.Intent.Names) != 1 || driver.policy.Intent.Names[0] != u.Hostname() {
		return fail("site_acme_approval_invalid")
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	startup, done := context.WithTimeout(ctx, 4*time.Second)
	m, _, recoveryErr, startupErr := driver.Load(startup, p.TLSInput, p.Origin)
	done()
	if startupErr != nil || m == nil || errors.Is(recoveryErr, ErrNativeACMEApprovalChanged) {
		if m != nil {
			m.Close()
		}
		return fail("site_acme_certificate_unavailable")
	}
	defer m.Close()
	l, e := net.Listen("tcp4", p.Listen)
	if e != nil {
		return fail("site_acme_listener_unavailable")
	}
	defer l.Close()
	proxy, closeProxy := newNativeSiteProxy(u.Host, p.Upstream)
	defer closeProxy()
	h := &http.Server{Handler: proxy, ReadHeaderTimeout: 4 * time.Second, ReadTimeout: 8 * time.Second, WriteTimeout: 20 * time.Second,
		IdleTimeout: 20 * time.Second, MaxHeaderBytes: 12 << 10, ErrorLog: log.New(io.Discard, "", 0)}
	defer h.Close()
	ended := make(chan error, 1)
	capped := &cappedListener{Listener: l, allow: func(a net.Addr) bool { v, ok := a.(*net.TCPAddr); return ok && v.IP.IsLoopback() }, local: make(chan struct{}, 32), global: make(chan struct{}, 64)}
	go func() { ended <- h.Serve(tls.NewListener(capped, m.TLSConfig())) }()
	renewalDone := make(chan struct{})
	go func() {
		defer close(renewalDone)
		if recoveryErr == nil && !driver.IsRolling() {
			return
		}
		changed, e := driver.Run(ctx, m)
		if notice := nativeSiteACMERenewalNotice(changed, e, ctx.Err() != nil); notice != "" {
			log.Print(notice)
		}
	}()
	defer func() { cancel(); <-renewalDone }()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case e := <-ended:
			if errors.Is(e, http.ErrServerClosed) {
				return nil
			}
			return fail("site_acme_listener_unavailable")
		case <-ticker.C:
			_, current, e := readNativeSiteACMEProfile(file)
			if e != nil || current != digest {
				return fail("site_acme_profile_changed")
			}
		}
	}
}

func nativeSiteACMERenewalNotice(changed bool, err error, canceled bool) string {
	const activated = "Website HTTPS certificate renewed and activated."
	if err != nil && !canceled {
		status := NativeAutoACMERenewalStatus(err)
		if changed {
			return activated + " Later renewal progress could not be confirmed (" + status + "); no automatic replay."
		}
		return "Website ACME renewal not confirmed (" + status + "); no automatic replay."
	}
	if changed {
		return activated
	}
	return ""
}
