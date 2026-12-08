package core

import (
	"crypto/tls"
	"net"
	"time"
)

func (g *Gateway) frontendRuntimeLocked(r frontendTLSPolicy) (*frontendTLSRuntime, error) {
	if n := g.nativeSharedTLS; n != nil && n.listen == r.Listen {
		if !r.Enabled || r.Pending || r.Revision != n.revision || n.ctx.Err() != nil || !n.pinnedRules(g) {
			return nil, fail("frontend_tls_locked")
		}
		return &frontendTLSRuntime{policy: r, policies: g.frontendPoliciesLocked(r.Listen), native: n}, nil
	}
	if !r.Enabled || r.Pending || g.frontendTLSProvider == nil {
		return nil, fail("frontend_tls_locked")
	}
	rows := g.frontendPoliciesLocked(r.Listen)
	if len(rows) == 0 {
		rows = []frontendTLSPolicy{r}
	}
	allowed := map[string]bool{}
	var expires, validFrom time.Time
	for _, row := range rows {
		cert, e := g.frontendCertificateLocked(row.Certificate)
		if e != nil || cert.CertificateSHA256 != row.CertificateSHA256 {
			return nil, fail("frontend_tls_certificate_unavailable")
		}
		parsed, e := parsePublicCertificates([]byte(cert.CertificatePEM))
		if e != nil {
			return nil, e
		}
		for _, c := range parsed {
			if expires.IsZero() || c.NotAfter.Before(expires) {
				expires = c.NotAfter
			}
			if c.NotBefore.After(validFrom) {
				validFrom = c.NotBefore
			}
			if g.now().Before(c.NotBefore) || !g.now().Before(c.NotAfter) {
				return nil, fail("frontend_tls_certificate_unavailable")
			}
		}
		for _, host := range row.Hosts {
			if allowed[host] || !certCoversPattern(parsed[0], host) {
				return nil, fail("frontend_tls_hostname_mismatch")
			}
			allowed[host] = true
		}
		lease, e := g.frontendTLSProvider.acquire(row.MaterialID, row.materialBinding(), g.now())
		if e != nil {
			return nil, e
		}
		valid := certificateHash(lease.certificate.Certificate[0]) == row.LeafSHA256 && certificateHash(lease.certificate.Leaf.RawSubjectPublicKeyInfo) == row.SPKI
		lease.close()
		if !valid {
			return nil, fail("frontend_tls_material_invalid")
		}
	}
	for _, s := range g.state.Services {
		if s.Listen != r.Listen || !s.Enabled {
			continue
		}
		if !frontendTLSService(s) {
			return nil, fail("frontend_tls_protocol_conflict")
		}
		host, _, e := net.SplitHostPort(s.HTTPHost)
		if e != nil || !allowed[host] {
			return nil, fail("frontend_tls_hostname_mismatch")
		}
	}
	return &frontendTLSRuntime{expires: expires, validFrom: validFrom, policy: r, policies: copyFrontendPolicies(rows), provider: g.frontendTLSProvider}, nil
}

func (g *Gateway) stopFrontendListenerLocked(listen string) {
	for name, f := range g.forwards {
		if f.spec.Listen == listen && (isHTTPService(f.spec) || f.spec.Kind == "grpc") {
			f.close()
			delete(g.forwards, name)
			g.runtime[name] = "stopped"
		}
	}
	if h := g.httpListeners[listen]; h != nil {
		h.failed()
		delete(g.httpListeners, listen)
	}
}
func (g *Gateway) stopUnencryptedFrontendLocked(listen string) {
	for _, f := range g.forwards {
		if f.spec.Listen == listen && f.grpc != nil && f.grpc.frontend == nil {
			g.stopFrontendListenerLocked(listen)
			return
		}
	}
	if h := g.httpListeners[listen]; h != nil && !h.tlsEnabled {
		g.stopFrontendListenerLocked(listen)
	}
}
func (g *Gateway) applyFrontendTLSLocked(policy frontendTLSPolicy) error {
	if !policy.Enabled {
		g.stopFrontendListenerLocked(policy.Listen)
		return nil
	}
	candidate, e := g.frontendRuntimeLocked(policy)
	if e != nil {
		return e
	}
	if h := g.httpListeners[policy.Listen]; h != nil && h.tlsEnabled && h.installFrontendRuntime(candidate) {
		return nil
	}
	g.stopFrontendListenerLocked(policy.Listen)
	var failure error
	for _, s := range g.state.Services {
		if !frontendTLSService(s) || s.Listen != policy.Listen || !s.Enabled {
			continue
		}
		if !g.backendDNSActivationAllowedLocked(s) {
			g.runtime[s.Name] = "failed"
			continue
		}
		f, e := g.prepareForward(s)
		if e != nil {
			g.runtime[s.Name] = "failed"
			failure = e
			continue
		}
		g.forwards[s.Name] = f
		g.runtime[s.Name] = "listening"
		f.start()
	}
	if failure != nil {
		g.stopFrontendListenerLocked(policy.Listen)
		return failure
	}
	g.syncHTTPListenersLocked()
	return nil
}
func (g *Gateway) newFrontendHTTPListenerLocked(s Spec) (*sharedHTTPListener, error) {
	policy, exists := g.frontendPolicyLocked(s.Listen)
	if !exists {
		if s.FrontendProtocol == "https" {
			return nil, fail("frontend_tls_policy_required")
		}
		h, err := newSharedHTTPListener(s.Listen, g.connectionBudget)
		if err == nil {
			h.deviceGate = g.frontendDeviceRuntime.Load
		}
		return h, err
	}
	runtime, e := g.frontendRuntimeLocked(policy)
	if e != nil {
		return nil, e
	}
	var h *sharedHTTPListener
	configuration := &tls.Config{MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true, NextProtos: []string{"http/1.1"}, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		current := h.frontendTLS.Load()
		if current == nil || !current.live(time.Now()) {
			if current != nil {
				go h.failRuntime(current)
			}
			return nil, fail("frontend_tls_locked")
		}
		return current.certificate(hello)
	}}
	configuration.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		scope, protected := g.frontendDeviceRuntime.Load().site(hello.ServerName)
		if !protected {
			return nil, nil
		}
		if scope.listen != s.Listen || scope.roots == nil {
			return nil, fail("device_certificate_required")
		}
		strict := configuration.Clone()
		strict.GetConfigForClient = nil
		strict.ClientAuth = tls.RequireAndVerifyClientCert
		strict.ClientCAs = scope.roots
		strict.VerifyConnection = func(cs tls.ConnectionState) error {
			if !g.frontendDeviceRuntime.Load().allows(hello.ServerName, s.Listen, &cs, time.Now()) {
				return fail("device_certificate_required")
			}
			return nil
		}
		return strict, nil
	}
	h, e = newSharedHTTPListener(s.Listen, g.connectionBudget, configuration)
	if e != nil {
		return nil, e
	}
	h.deviceGate = g.frontendDeviceRuntime.Load
	if !h.installFrontendRuntime(runtime) {
		h.failed()
		return nil, fail("frontend_tls_locked")
	}
	// A bounded handshake inherits the HTTP header timeout. No client can select
	// key material by an unchecked filename, arbitrary SNI or forwarded header.
	h.server.ReadHeaderTimeout = 5 * time.Second
	return h, nil
}
