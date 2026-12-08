package core

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"happy.local/happy/internal/managementorigin"
)

type pairedDNSWebsiteProfile struct {
	Version       int    `json:"version"`
	Listen        string `json:"listen"`
	Origin        string `json:"origin"`
	Upstream      string `json:"upstream"`
	ChildOrigin   string `json:"childOrigin"`
	ChildUpstream string `json:"childUpstream"`
	TLSInput      string `json:"tlsInput"`
	RenewalPolicy string `json:"renewalPolicy"`
}

func decodePairedDNSWebsite(raw []byte, file string) (pairedDNSWebsiteProfile, *url.URL, *url.URL, error) {
	var p pairedDNSWebsiteProfile
	bad := func() (pairedDNSWebsiteProfile, *url.URL, *url.URL, error) {
		return pairedDNSWebsiteProfile{}, nil, nil, fail("site_dns01_profile_invalid")
	}
	keys := []string{"version", "listen", "origin", "upstream", "childOrigin", "childUpstream", "tlsInput", "renewalPolicy"}
	if _, e := wolExactObject(raw, keys, keys); e != nil || json.Unmarshal(raw, &p) != nil || p.Version != 2 ||
		!validNativeAutoRenewalBind(p.Listen) || !validNativeAutoRenewalBind(p.Upstream) || !validNativeAutoRenewalBind(p.ChildUpstream) ||
		p.Listen == p.Upstream || p.Listen == p.ChildUpstream || p.Upstream == p.ChildUpstream ||
		!filepath.IsAbs(p.TLSInput) || filepath.Clean(p.TLSInput) != p.TLSInput ||
		!filepath.IsAbs(p.RenewalPolicy) || filepath.Clean(p.RenewalPolicy) != p.RenewalPolicy ||
		p.TLSInput == p.RenewalPolicy || file == p.TLSInput || file == p.RenewalPolicy {
		return bad()
	}
	root, e := managementorigin.ParsePinnedDNSProvider(p.Origin)
	child, ce := managementorigin.ParsePinnedDNSProvider(p.ChildOrigin)
	if e != nil || ce != nil {
		return bad()
	}
	_, port, _ := net.SplitHostPort(p.Listen)
	apex := root.Hostname()
	left, ok := strings.CutSuffix(child.Hostname(), "."+apex)
	if !strings.HasSuffix(apex, ".test") || !ok || left == "" || strings.Contains(left, ".") ||
		root.Port() != port || child.Port() != port {
		return bad()
	}
	return p, root, child, nil
}

func pairedWebsiteLeafOK(m *ManagementTLS, roots *x509.CertPool, apex, child string) bool {
	if roots == nil || m == nil {
		return false
	}
	// Startup only, before admission of any connections. Socket-time
	// selection uses this one sealed signer, not a writable TLS input file.
	raw, e := readLocalPrivateInput(m.source, 96<<10)
	defer clear(raw)
	if e != nil || sha256.Sum256(raw) != m.last {
		return false
	}
	return verifyPairedWebsiteLeaf(raw, m.leaf, roots, apex, child)
}

func verifyPairedWebsiteLeaf(raw []byte, leaf [32]byte, roots *x509.CertPool, apex, child string) bool {
	if roots == nil {
		return false
	}
	_, key, chain, e := managementTLSMaterial(raw, apex)
	defer clear(key)
	if e != nil || sha256.Sum256(chain[0].Raw) != leaf {
		return false
	}
	names := slices.Clone(chain[0].DNSNames)
	slices.Sort(names)
	if !slices.Equal(names, []string{"*." + apex, apex}) || len(chain[0].IPAddresses) != 0 ||
		len(chain[0].EmailAddresses) != 0 || len(chain[0].URIs) != 0 {
		return false
	}
	intermediate := x509.NewCertPool()
	for _, c := range chain[1:] {
		intermediate.AddCert(c)
	}
	for _, host := range []string{apex, child} {
		if _, e := chain[0].Verify(x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: intermediate}); e != nil {
			return false
		}
	}
	return true
}

// These are website-only callers of the shared signer. They cannot widen the
// ManagementTLS SNI rules, nor use the wildcard as a hostname routing rule.
func pairedWebsiteTLSConfig(m *ManagementTLS, apex, child string) *tls.Config {
	cfg := m.TLSConfig()
	cfg.GetCertificate = func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if h.ServerName != apex && h.ServerName != child {
			return nil, fail("site_dns01_sni_denied")
		}
		m.mu.RLock()
		defer m.mu.RUnlock()
		return m.provider.referenceCertificate(m.id, m.binding, time.Now())
	}
	return cfg
}

func runNativePairedDNSWebsite(parent context.Context, file string) error {
	bad := fail("site_dns01_profile_invalid")
	if runtime.GOOS != "linux" || !filepath.IsAbs(file) || filepath.Clean(file) != file {
		return bad
	}
	dir := filepath.Dir(file)
	root, e := openLocalPrivateInputRoot(dir)
	if e != nil {
		return bad
	}
	defer root.Close()
	dirInfo, e := root.Stat(".")
	if e != nil {
		return bad
	}
	raw, profile, e := readOwnedDNS01Pinned(root, filepath.Base(file), 12<<10)
	if e != nil {
		return bad
	}
	p, apex, child, e := decodePairedDNSWebsite(raw, file)
	clear(raw)
	if e != nil {
		return e
	}
	renew, e := PinOwnedDNS01Renewal(p.RenewalPolicy, p.Origin, p.TLSInput)
	if e != nil {
		return fail("site_dns01_approval_invalid")
	}
	defer renew.Close()
	if !slices.Equal(renew.intent.Names, []string{"*." + apex.Hostname(), apex.Hostname()}) ||
		renew.intent.Address == p.Listen || renew.intent.Address == p.Upstream || renew.intent.Address == p.ChildUpstream {
		return fail("site_dns01_approval_invalid")
	}
	renew.siteAuthority = func() bool {
		now, e := os.Lstat(dir)
		if e != nil || !os.SameFile(dirInfo, now) {
			return false
		}
		data, current, e := readOwnedDNS01Pinned(root, profile.file, profile.size)
		clear(data)
		return e == nil && os.SameFile(current.info, profile.info) && current.hash == profile.hash
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	m, e := renew.Load(ctx)
	if e != nil {
		return fail("site_dns01_certificate_unavailable")
	}
	defer m.Close()
	if !pairedWebsiteLeafOK(m, renew.options.IssuerRoots, apex.Hostname(), child.Hostname()) {
		return fail("site_dns01_certificate_unavailable")
	}
	l, e := net.Listen("tcp4", p.Listen)
	if e != nil {
		return fail("site_dns01_listener_unavailable")
	}
	defer l.Close()
	rootProxy, closeRoot := newNativeSiteProxy(apex.Host, p.Upstream)
	defer closeRoot()
	childProxy, closeChild := newNativeSiteProxy(child.Host, p.ChildUpstream)
	defer closeChild()
	handle := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.TLS != nil && r.TLS.ServerName == apex.Hostname() && r.Host == apex.Host:
			rootProxy.ServeHTTP(w, r)
		case r.TLS != nil && r.TLS.ServerName == child.Hostname() && r.Host == child.Host:
			childProxy.ServeHTTP(w, r)
		default:
			http.Error(w, "site_host_denied", http.StatusMisdirectedRequest)
		}
	})
	h := &http.Server{Handler: handle, ReadHeaderTimeout: 4 * time.Second, ReadTimeout: 8 * time.Second,
		WriteTimeout: 20 * time.Second, IdleTimeout: 20 * time.Second, MaxHeaderBytes: 12 << 10, ErrorLog: log.New(io.Discard, "", 0)}
	defer h.Close()
	capped := &cappedListener{Listener: l, allow: func(a net.Addr) bool { v, ok := a.(*net.TCPAddr); return ok && v.IP.IsLoopback() },
		local: make(chan struct{}, 32), global: make(chan struct{}, 64)}
	ended, renewalDone := make(chan error, 1), make(chan struct{})
	go func() {
		ended <- h.Serve(tls.NewListener(capped, pairedWebsiteTLSConfig(m, apex.Hostname(), child.Hostname())))
	}()
	go func() {
		defer close(renewalDone)
		changed, e := renew.Run(ctx, m)
		if e != nil && ctx.Err() == nil {
			// Keep both existing route bindings and their last active leaf.
			log.Print("Website DNS-01 renewal stopped without confirmed activation; no automatic retry.")
		} else if changed {
			log.Print("Website DNS-01 certificate renewed and activated for both sites.")
		}
	}()
	defer func() { cancel(); <-renewalDone }()
	select {
	case <-ctx.Done():
		return nil
	case e := <-ended:
		if errors.Is(e, http.ErrServerClosed) {
			return nil
		}
		return fail("site_dns01_listener_unavailable")
	}
}
