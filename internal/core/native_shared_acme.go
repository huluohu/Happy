package core

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"happy.local/happy/internal/managementorigin"
)

type nativeSharedACMESite struct {
	Host     string `json:"host"`
	Leaf     string `json:"leafSHA256"`
	TLSInput string `json:"tlsInput"`
	Renewal  string `json:"renewalPolicy,omitempty"`
	HTTP01   string `json:"http01,omitempty"`
	Mapping  string `json:"mappingDirectory,omitempty"`
}
type nativeSharedSite struct {
	config nativeSharedACMESite
	tls    *ManagementTLS
	renew  *NativeAutoACMERenewal
}
type nativeSharedTLS struct {
	listen, path string
	digest       [32]byte
	ctx          context.Context
	cancel       context.CancelFunc
	sites        map[string]*nativeSharedSite
	workers      sync.WaitGroup
	rules        map[string][32]byte
	certs        map[string]bool
	revision     uint64
}

func readNativeSharedTLS(path string) (string, []nativeSharedACMESite, [32]byte, error) {
	var input struct {
		Version int               `json:"version"`
		Listen  string            `json:"listen"`
		Sites   []json.RawMessage `json:"sites"`
	}
	bad := func() (string, []nativeSharedACMESite, [32]byte, error) {
		return "", nil, [32]byte{}, fail("frontend_acme_profile_invalid")
	}
	if runtime.GOOS != "linux" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return bad()
	}
	raw, e := readLocalPrivateInput(path, 16<<10)
	defer clear(raw)
	if e != nil || strictObject(raw, map[string]bool{"version": true, "listen": true, "sites": true}, &input) != nil || input.Version != 1 ||
		!validNativeAutoRenewalBind(input.Listen) || len(input.Sites) != 2 {
		return bad()
	}
	sites := make([]nativeSharedACMESite, 0, 2)
	names := map[string]bool{}
	files := map[string]bool{path: true}
	_, port, _ := net.SplitHostPort(input.Listen)
	abs := func(s string) bool { return filepath.IsAbs(s) && filepath.Clean(s) == s }
	renewals := 0
	for _, item := range input.Sites {
		var v nativeSharedACMESite
		if strictObject(item, map[string]bool{"host": true, "leafSHA256": true, "tlsInput": true, "renewalPolicy": true, "http01": true, "mappingDirectory": true}, &v) != nil ||
			!frontendHex(v.Leaf, 32) || !abs(v.TLSInput) || files[v.TLSInput] || names[v.Host] {
			return bad()
		}
		u, e := managementorigin.ParsePinnedDNSProvider("https://" + net.JoinHostPort(v.Host, port))
		if e != nil || u.Hostname() != v.Host {
			return bad()
		}
		names[v.Host] = true
		files[v.TLSInput] = true
		if v.Renewal != "" {
			if !abs(v.Renewal) || files[v.Renewal] || !validNativeAutoRenewalBind(v.HTTP01) || v.HTTP01 == input.Listen {
				return bad()
			}
			files[v.Renewal] = true
			renewals++
			if v.Mapping != "" && (!abs(v.Mapping) || v.Mapping == "/") {
				return bad()
			}
		} else if v.HTTP01 != "" || v.Mapping != "" {
			return bad()
		}
		sites = append(sites, v)
	}
	if renewals != 1 {
		return bad()
	}
	return input.Listen, sites, sha256.Sum256(raw), nil
}
func (n *nativeSharedTLS) close() {
	n.cancel()
	n.workers.Wait()
	for _, site := range n.sites {
		if site.tls != nil {
			site.tls.Close()
		}
	}
}
func (n *nativeSharedTLS) activeHost(host string, now time.Time) bool {
	if n.ctx.Err() != nil {
		return false
	}
	site := n.sites[host]
	if site == nil {
		return false
	}
	m := site.tls
	m.mu.RLock()
	defer m.mu.RUnlock()
	return !m.closed && now.Before(m.expiry)
}
func (n *nativeSharedTLS) certificate(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if !n.activeHost(h.ServerName, time.Now()) {
		return nil, fail("frontend_acme_host_unavailable")
	}
	return n.sites[h.ServerName].tls.TLSConfig().GetCertificate(h)
}

func (n *nativeSharedTLS) pinnedRules(g *Gateway) bool {
	count := 0
	for _, s := range g.state.Services {
		if s.Listen != n.listen {
			continue
		}
		raw, e := json.Marshal(s)
		expected, ok := n.rules[s.Name]
		if e != nil || !ok || sha256.Sum256(raw) != expected {
			return false
		}
		count++
	}
	return count == len(n.rules)
}

// ConfigureNativeFrontendACME explicitly re-admits opted-in key custody for
// two exact previously approved HTTPS routes. The normal proxy owns routing;
// the native controller may replace only its one approved site's signer.
func (g *Gateway) ConfigureNativeFrontendACME(parent context.Context, path string) (err error) {
	if parent == nil || parent.Err() != nil {
		return fail("frontend_acme_profile_invalid")
	}
	address, sites, digest, e := readNativeSharedTLS(path)
	if e != nil {
		return e
	}
	outside := func(file string) bool {
		base, e := filepath.Abs(filepath.Dir(g.path))
		if e != nil {
			return false
		}
		relative, e := filepath.Rel(base, file)
		return e == nil && (relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)))
	}
	if !outside(path) {
		return fail("frontend_acme_profile_invalid")
	}
	for _, site := range sites {
		if !outside(site.TLSInput) || (site.Renewal != "" && !outside(site.Renewal)) {
			return fail("frontend_acme_profile_invalid")
		}
	}
	for _, selected := range sites {
		if selected.Mapping == "" {
			continue
		}
		// A consumer of the mapping must not gain access to any of the
		// original settings, data, credentials, or other site's key.
		within := func(p string) bool {
			return p == selected.Mapping || strings.HasPrefix(p, selected.Mapping+string(filepath.Separator))
		}
		resolved, mappingErr := filepath.EvalSymlinks(selected.Mapping)
		if mappingErr != nil || resolved != selected.Mapping || !outside(selected.Mapping) || within(path) || within(g.path) {
			return fail("frontend_acme_mapping_refused")
		}
		for _, v := range sites {
			if within(v.TLSInput) || (v.Renewal != "" && within(v.Renewal)) {
				return fail("frontend_acme_mapping_refused")
			}
		}
	}
	ctx, cancel := context.WithCancel(parent)
	n := &nativeSharedTLS{listen: address, path: path, digest: digest, ctx: ctx, cancel: cancel, sites: map[string]*nativeSharedSite{}, rules: map[string][32]byte{}, certs: map[string]bool{}}
	defer func() {
		if err != nil {
			n.close()
		}
	}()
	_, port, _ := net.SplitHostPort(address)
	for _, v := range sites {
		n.sites[v.Host] = &nativeSharedSite{config: v}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || g.nativeSharedTLS != nil || g.state.Identity == nil || g.state.WriteBlocked || g.managementNetwork.IsValid() || g.privateNetworkBlocked ||
		port == strconv.Itoa(g.managementPort) {
		return fail("frontend_acme_admission_denied")
	}
	rows := g.frontendPoliciesLocked(address)
	if len(rows) != len(sites) {
		return fail("frontend_acme_admission_denied")
	}
	for _, r := range rows {
		if len(r.Hosts) != 1 || !r.Enabled || r.Locked || r.Pending || len(r.HTTPHosts) != 0 || len(r.RedirectHosts) != 0 {
			return fail("frontend_acme_admission_denied")
		}
		confirmed := false
		for _, job := range g.state.Jobs {
			if job.ID == r.JobID && job.Operation == frontendTLSOperation && job.Status == "succeeded" && job.Version == r.Revision {
				confirmed = true
				break
			}
		}
		if !confirmed {
			return fail("frontend_acme_admission_denied")
		}
		s := n.sites[r.Hosts[0]]
		certificate, e := g.frontendCertificateLocked(r.Certificate)
		if s == nil || e != nil || certificate.CertificateSHA256 != r.CertificateSHA256 || r.LeafSHA256 != s.config.Leaf || n.certs[r.Certificate] ||
			(n.revision != 0 && n.revision != r.Revision) {
			return fail("frontend_acme_admission_denied")
		}
		n.certs[r.Certificate] = true
		n.revision = r.Revision
	}
	hosts := map[string]bool{}
	for _, s := range g.state.Services {
		if s.Listen != address {
			continue
		}
		host, routePort, e := net.SplitHostPort(s.HTTPHost)
		if e != nil || s.Kind != "http" || !s.Enabled || s.FrontendProtocol != "https" || s.HTTPPlaintext != nil || s.Network != nil || s.BackendPool != nil || s.BackendDNS != nil || s.WebSocket ||
			!validNativeAutoRenewalBind(s.Target) || s.Target == "127.0.0.1:"+strconv.Itoa(g.managementPort) || routePort != port || n.sites[host] == nil || hosts[host] {
			return fail("frontend_acme_admission_denied")
		}
		for _, site := range n.sites {
			if site.config.HTTP01 != "" && (site.config.HTTP01 == s.Target || site.config.HTTP01 == "127.0.0.1:"+strconv.Itoa(g.managementPort)) {
				return fail("frontend_acme_admission_denied")
			}
		}
		hosts[host] = true
		data, marshalErr := json.Marshal(s)
		if marshalErr != nil {
			return fail("frontend_acme_admission_denied")
		}
		n.rules[s.Name] = sha256.Sum256(data)
	}
	if len(hosts) != len(sites) {
		return fail("frontend_acme_admission_denied")
	}
	startup, done := context.WithTimeout(ctx, 5*time.Second)
	defer done()
	for _, v := range sites {
		native := n.sites[v.Host]
		origin := "https://" + net.JoinHostPort(v.Host, port)
		if v.Renewal == "" {
			native.tls, e = LoadReloadableManagementTLS(v.TLSInput, origin)
		} else {
			incoming, pinErr := PinNativeAutoACMERenewal(v.Renewal, v.HTTP01)
			if pinErr != nil || incoming.IsRolling() || len(incoming.policy.Intent.Names) != 1 || incoming.policy.Intent.Names[0] != v.Host ||
				incoming.policy.Intent.PreviousFingerprint != v.Leaf {
				return fail("frontend_acme_approval_invalid")
			}
			for _, store := range []NativeACMERenewalStoreRef{incoming.policy.Predecessor, incoming.policy.Renewal} {
				if !outside(store.Vault) || !outside(store.Master) ||
					(v.Mapping != "" && (pathsOverlapForACMEMapping(v.Mapping, store.Vault) || pathsOverlapForACMEMapping(v.Mapping, store.Master))) {
					return fail("frontend_acme_approval_invalid")
				}
			}
			var recoveryErr error
			native.tls, _, recoveryErr, e = incoming.Load(startup, v.TLSInput, origin)
			if errors.Is(recoveryErr, ErrNativeACMEApprovalChanged) {
				return fail("frontend_acme_approval_invalid")
			}
			if recoveryErr != nil {
				native.renew = incoming
			}
		}
		if e != nil || native.tls == nil {
			return fail("frontend_acme_material_invalid")
		}
		if v.Renewal == "" || native.renew != nil {
			if hex.EncodeToString(native.tls.leaf[:]) != v.Leaf {
				return fail("frontend_acme_material_invalid")
			}
		}
	}
	g.nativeSharedTLS = n
	if e = g.applyFrontendTLSLocked(rows[0]); e != nil {
		g.nativeSharedTLS = nil
		return e
	}
	n.workers.Add(1)
	go func() {
		defer n.workers.Done()
		timer := time.NewTicker(500 * time.Millisecond)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				_, _, hash, e := readNativeSharedTLS(path)
				if e != nil || hash != n.digest {
					cancel()
					return
				}
			}
		}
	}()
	for _, site := range n.sites {
		if site.renew == nil && site.config.Mapping == "" {
			continue
		}
		n.workers.Add(1)
		go func(s *nativeSharedSite) {
			defer n.workers.Done()
			mapActive := func() {
				if s.config.Mapping == "" {
					return
				}
				allowed := func() bool {
					_, _, now, err := readNativeSharedTLS(path)
					return err == nil && now == n.digest
				}
				if err := publishNativeACMEPair(ctx, s.config.Mapping, s.config.TLSInput, s.config.Host, s.config.Leaf, s.tls, allowed); err != nil {
					log.Printf("Private frontend certificate mapping: %s", err.Error())
				}
			}
			mapActive()
			if s.renew != nil {
				changed, err := s.renew.Run(ctx, s.tls)
				if err == nil && changed {
					mapActive()
				}
			}
		}(site)
	}
	return nil
}

func pathsOverlapForACMEMapping(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+string(filepath.Separator)) || strings.HasPrefix(b, a+string(filepath.Separator))
}
