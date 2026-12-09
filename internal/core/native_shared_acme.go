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
	"os"
	"path/filepath"
	"runtime"
	"slices"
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
	DNS01    string `json:"dns01RenewalPolicy,omitempty"`
	Handoff  string `json:"handoffProfile,omitempty"`
	Share    string `json:"sharesTLSWith,omitempty"`
}
type nativeSharedSite struct {
	config nativeSharedACMESite
	tls    *ManagementTLS
	renew  *NativeAutoACMERenewal
}
type nativeSharedTLS struct {
	listen, path          string
	digest                [32]byte
	ctx                   context.Context
	cancel                context.CancelFunc
	sites                 map[string]*nativeSharedSite
	workers               sync.WaitGroup
	rules                 map[string][32]byte
	certs                 map[string]bool
	revision              uint64
	paired                *OwnedDNS01Renewal
	pairRoot              *os.Root
	pairApex, pairChild   string
	pairTLS               *tls.Config
	pairMappingInfo       os.FileInfo
	pairHandoff           *enrolledRenewalHandoff
	control               *frontendRenewalControl
	privateIssuer         *privateDNS01RenewalScope
	composeActivationRoot string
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
	if e != nil || strictObject(raw, map[string]bool{"version": true, "listen": true, "sites": true}, &input) != nil || (input.Version != 1 && input.Version != 2) ||
		!validNativeAutoRenewalBind(input.Listen) || len(input.Sites) != input.Version+1 {
		return bad()
	}
	sites := make([]nativeSharedACMESite, 0, len(input.Sites))
	var apex, child nativeSharedACMESite
	names := map[string]bool{}
	files := map[string]bool{path: true}
	_, port, _ := net.SplitHostPort(input.Listen)
	abs := func(s string) bool { return filepath.IsAbs(s) && filepath.Clean(s) == s }
	renewals := 0
	for _, item := range input.Sites {
		var v nativeSharedACMESite
		keys := map[string]bool{"host": true, "leafSHA256": true, "tlsInput": true}
		if input.Version == 1 {
			keys["renewalPolicy"], keys["http01"], keys["mappingDirectory"] = true, true, true
		} else {
			keys["dns01RenewalPolicy"], keys["sharesTLSWith"], keys["mappingDirectory"], keys["handoffProfile"] = true, true, true, true
		}
		if strictObject(item, keys, &v) != nil || !frontendHex(v.Leaf, 32) || names[v.Host] {
			return bad()
		}
		u, e := managementorigin.ParsePinnedDNSProvider("https://" + net.JoinHostPort(v.Host, port))
		if e != nil || u.Hostname() != v.Host {
			return bad()
		}
		names[v.Host] = true
		if v.Share != "" {
			if v.TLSInput != "" || v.DNS01 != "" || v.Mapping != "" || v.Handoff != "" || child.Host != "" {
				return bad()
			}
			child = v
		} else {
			if !abs(v.TLSInput) || files[v.TLSInput] {
				return bad()
			}
			files[v.TLSInput] = true
		}
		if v.DNS01 != "" {
			if !abs(v.DNS01) || files[v.DNS01] || apex.Host != "" {
				return bad()
			}
			files[v.DNS01] = true
			apex = v
		}
		if v.Handoff != "" {
			if v.DNS01 == "" || !abs(v.Handoff) || v.Handoff == "/" || files[v.Handoff] {
				return bad()
			}
			files[v.Handoff] = true
		}
		if v.Renewal != "" {
			if !abs(v.Renewal) || files[v.Renewal] || !validNativeAutoRenewalBind(v.HTTP01) || v.HTTP01 == input.Listen {
				return bad()
			}
			files[v.Renewal] = true
			renewals++
			if v.Mapping != "" && (!abs(v.Mapping) || v.Mapping == "/") {
				return bad()
			}
		} else if v.HTTP01 != "" || v.Mapping != "" && (v.DNS01 == "" || !abs(v.Mapping) || v.Mapping == "/") {
			return bad()
		}
		sites = append(sites, v)
	}
	if input.Version == 1 && renewals != 1 {
		return bad()
	}
	if input.Version == 2 {
		label, direct := strings.CutSuffix(child.Host, "."+apex.Host)
		if !strings.HasSuffix(apex.Host, ".test") || !direct || label == "" || strings.Contains(label, ".") ||
			child.Share != apex.Host || child.Leaf != apex.Leaf {
			return bad()
		}
		for _, v := range sites {
			if v.Host != apex.Host && v.Host != child.Host &&
				(!strings.HasSuffix(v.Host, ".test") || strings.HasSuffix(v.Host, "."+apex.Host) || v.Leaf == apex.Leaf) {
				return bad()
			}
		}
	}
	return input.Listen, sites, sha256.Sum256(raw), nil
}
func (n *nativeSharedTLS) close() {
	n.cancel()
	n.workers.Wait()
	for _, site := range n.sites {
		if site.tls != nil && site.config.Share == "" {
			site.tls.Close()
		}
	}
	if n.paired != nil {
		n.paired.Close()
	}
	if n.pairRoot != nil {
		_ = n.pairRoot.Close()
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
	if n.pairTLS != nil && (h.ServerName == n.pairApex || h.ServerName == n.pairChild) {
		return n.pairTLS.GetCertificate(h)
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
// previously approved HTTPS routes. The normal proxy owns routing; a
// renewal can replace only the signer shared by its explicitly enrolled names.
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
		if (site.TLSInput != "" && !outside(site.TLSInput)) || (site.Renewal != "" && !outside(site.Renewal)) || (site.DNS01 != "" && !outside(site.DNS01)) {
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
			return p != "" && pathsOverlapForACMEMapping(p, selected.Mapping)
		}
		resolved, mappingErr := filepath.EvalSymlinks(selected.Mapping)
		if mappingErr != nil || resolved != selected.Mapping || !outside(selected.Mapping) || within(path) || within(g.path) {
			return fail("frontend_acme_mapping_refused")
		}
		for _, v := range sites {
			if within(v.TLSInput) || within(v.Renewal) || within(v.DNS01) {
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
		if v.Share != "" {
			n.pairChild, n.pairApex = v.Host, v.Share
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || g.nativeSharedTLS != nil || g.state.Identity == nil || g.state.WriteBlocked || g.managementNetwork.IsValid() || g.privateNetworkBlocked ||
		port == strconv.Itoa(g.managementPort) {
		return fail("frontend_acme_admission_denied")
	}
	rows := g.frontendPoliciesLocked(address)
	if len(rows) != 2 {
		return fail("frontend_acme_admission_denied")
	}
	approved := map[string]bool{}
	for _, r := range rows {
		pair := n.pairApex != "" && len(r.Hosts) == 2 && slices.Contains(r.Hosts, n.pairApex) && slices.Contains(r.Hosts, n.pairChild)
		if (!pair && len(r.Hosts) != 1) || !r.Enabled || r.Locked || r.Pending || len(r.HTTPHosts) != 0 || len(r.RedirectHosts) != 0 {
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
		certificate, e := g.frontendCertificateLocked(r.Certificate)
		if e != nil || certificate.CertificateSHA256 != r.CertificateSHA256 || n.certs[r.Certificate] ||
			(n.revision != 0 && n.revision != r.Revision) {
			return fail("frontend_acme_admission_denied")
		}
		for _, host := range r.Hosts {
			s := n.sites[host]
			if approved[host] || s == nil || r.LeafSHA256 != s.config.Leaf || pair != (n.pairApex != "" && (host == n.pairApex || host == n.pairChild)) {
				return fail("frontend_acme_admission_denied")
			}
			approved[host] = true
		}
		n.certs[r.Certificate] = true
		n.revision = r.Revision
	}
	hosts := map[string]bool{}
	targets := map[string]bool{}
	for _, s := range g.state.Services {
		if s.Listen != address {
			continue
		}
		host, routePort, e := net.SplitHostPort(s.HTTPHost)
		if e != nil || s.Kind != "http" || !s.Enabled || s.FrontendProtocol != "https" || s.HTTPPlaintext != nil || s.Network != nil || s.BackendPool != nil || s.BackendDNS != nil || s.WebSocket ||
			!validNativeAutoRenewalBind(s.Target) || s.Target == "127.0.0.1:"+strconv.Itoa(g.managementPort) || routePort != port || n.sites[host] == nil || hosts[host] || (n.pairApex != "" && (s.Target == address || targets[s.Target])) {
			return fail("frontend_acme_admission_denied")
		}
		for _, site := range n.sites {
			if site.config.HTTP01 != "" && (site.config.HTTP01 == s.Target || site.config.HTTP01 == "127.0.0.1:"+strconv.Itoa(g.managementPort)) {
				return fail("frontend_acme_admission_denied")
			}
		}
		hosts[host], targets[s.Target] = true, true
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
	if n.pairApex != "" {
		v := n.sites[n.pairApex].config
		if e := n.loadPair(startup, v, port, targets, "127.0.0.1:"+strconv.Itoa(g.managementPort)); e != nil {
			return e
		}
	}
	for _, v := range sites {
		if v.DNS01 != "" || v.Share != "" {
			continue
		}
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
	if n.paired != nil {
		n.initPairControl()
		if d := g.state.FrontendPairRenewal; d != nil && d.Binding == n.control.binding {
			n.control.revoked.Store(d.HandoffRevoked)
			if d.Enabled {
				n.updatePairWorkerLocked(d)
			}
		}
	} else {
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
	}
	for _, site := range n.sites {
		if site.config.DNS01 != "" || (site.renew == nil && site.config.Mapping == "") {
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

// A replaced enrollment can no longer authorize an ACME write, but does
// not erase already approved routing or the last valid in-memory signer.
func (n *nativeSharedTLS) loadPair(ctx context.Context, v nativeSharedACMESite, port string, targets map[string]bool, management string) error {
	bad := fail("frontend_acme_approval_invalid")
	dir := filepath.Dir(n.path)
	root, err := openLocalPrivateInputRoot(dir)
	if err != nil {
		return bad
	}
	n.pairRoot = root
	dirInfo, err := root.Stat(".")
	if err != nil {
		return bad
	}
	raw, pin, err := readOwnedDNS01Pinned(root, filepath.Base(n.path), 16<<10)
	clear(raw)
	if err != nil || pin.hash != n.digest {
		return bad
	}
	origin := "https://" + net.JoinHostPort(n.pairApex, port)
	a, err := pinOwnedDNS01Renewal(v.DNS01, origin, v.TLSInput, n.privateIssuer)
	if err != nil {
		return bad
	}
	n.paired = a
	if v.Mapping != "" {
		if pathsOverlapForACMEMapping(v.Mapping, a.dir) {
			return fail("frontend_acme_mapping_refused")
		}
		mappingRoot, e := openLocalPrivateInputRoot(v.Mapping)
		if e != nil {
			return fail("frontend_acme_mapping_refused")
		}
		defer mappingRoot.Close()
		n.pairMappingInfo, e = mappingRoot.Stat(".")
		if e != nil || n.pairMappingInfo.Mode().Perm() != 0700 {
			return fail("frontend_acme_mapping_refused")
		}
	}
	isRoute := func(addr string) bool { return addr == n.listen || addr == management || targets[addr] }
	if v.Handoff != "" {
		// A rolling plan requires explicit enrollment for both generations.
		if pathsOverlapForACMEMapping(v.Handoff, a.dir) || v.Mapping != "" && pathsOverlapForACMEMapping(v.Handoff, v.Mapping) {
			return bad
		}
		n.pairHandoff, err = pinRenewalHandoff(v.Handoff, v.Leaf, v.Host, a.rolling, func(addr string) bool {
			return isRoute(addr) || addr == a.intent.Address || addr == a.dnsAddress
		})
		if err != nil {
			return bad
		}
	}
	if !slices.Equal(a.intent.Names, []string{"*." + n.pairApex, n.pairApex}) ||
		a.intent.PreviousFingerprint != v.Leaf || isRoute(a.intent.Address) || isRoute(a.dnsAddress) ||
		filepath.Join(a.dir, a.profile.file) == n.path ||
		(filepath.Dir(n.path) == a.dir && ownedDNS01RenewalJournalName(filepath.Base(n.path))) {
		return bad
	}
	for _, s := range n.sites {
		if s.config.TLSInput != "" && (s.config.TLSInput == filepath.Join(a.dir, a.profile.file) ||
			filepath.Dir(s.config.TLSInput) == a.dir && ownedDNS01RenewalJournalName(filepath.Base(s.config.TLSInput))) {
			return bad
		}
	}
	a.siteAuthority = func() bool {
		if n.ctx.Err() != nil {
			return false
		}
		now, e := os.Lstat(dir)
		if e != nil || !os.SameFile(dirInfo, now) {
			return false
		}
		data, current, e := readOwnedDNS01Pinned(root, pin.file, pin.size)
		clear(data)
		return e == nil && os.SameFile(current.info, pin.info) && current.hash == pin.hash
	}
	m, err := a.Load(ctx)
	if err != nil || !pairedWebsiteLeafOK(m, a.options.IssuerRoots, n.pairApex, n.pairChild) {
		m.Close()
		return fail("frontend_acme_material_invalid")
	}
	n.sites[n.pairApex].tls, n.sites[n.pairChild].tls = m, m
	n.pairTLS = pairedWebsiteTLSConfig(m, n.pairApex, n.pairChild)
	return nil
}

func pathsOverlapForACMEMapping(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+string(filepath.Separator)) || strings.HasPrefix(b, a+string(filepath.Separator))
}
