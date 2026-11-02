package core

import (
	"context"
	"net"
	"net/netip"
	"reflect"
	"sort"
	"strconv"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Addresses are server-observed, digest-bound pins, never trusted draft input.
type BackendDNSPolicy struct {
	Family     string   `json:"family,omitempty"`
	PreferIPv6 bool     `json:"preferIPv6,omitempty"`
	Resolver   string   `json:"resolver"`
	Addresses  []string `json:"addresses"`
	CNAMEChain []string `json:"cnameChain,omitempty"`
}
type BackendDNSObservation struct {
	SelectedAddress string    `json:"selectedAddress,omitempty"`
	Addresses       []string  `json:"addresses"`
	CNAMEChain      []string  `json:"cnameChain,omitempty"`
	TTLSeconds      uint32    `json:"ttlSeconds"`
	CheckedAt       time.Time `json:"checkedAt"`
	ExpiresAt       time.Time `json:"expiresAt"`
}

func copyBackendDNS(p *BackendDNSPolicy) *BackendDNSPolicy {
	if p == nil {
		return nil
	}
	v := *p
	v.Addresses = append([]string{}, p.Addresses...)
	v.CNAMEChain = append([]string(nil), p.CNAMEChain...)
	return &v
}
func backendDNSHostPort(s Spec) (string, string, error) {
	host, port, e := net.SplitHostPort(s.Target)
	if e != nil {
		return "", "", fail("backend_dns_invalid")
	}
	n, e := strconv.Atoi(port)
	if e != nil || strconv.Itoa(n) != port || n > 65535 || n < 1 || (n < 1024 && n != 80 && n != 443) {
		return "", "", fail("backend_dns_invalid")
	}
	name, e := canonicalBusinessDomain(host)
	if e != nil {
		return "", "", fail("backend_dns_invalid")
	}
	return name, port, nil
}
func validateBackendDNSDraft(s Spec) error {
	if s.BackendDNS == nil {
		return nil
	}
	if s.Kind != "http" || httpAction(s) != "proxy" || s.TLSServerName != "" {
		return fail("backend_dns_invalid")
	}
	if _, _, e := backendDNSHostPort(s); e != nil {
		return e
	}
	f := backendFamily(s.BackendDNS)
	if f != "ipv4" && f != "ipv6" && f != "dual" || s.BackendDNS.PreferIPv6 && f != "dual" {
		return fail("backend_dns_invalid")
	}
	a, p, ok := parseBackendEndpoint(s.BackendDNS.Resolver)
	if !ok || (p < 1024 && p != 53) || !privateBackendAddress(a) || s.Network == nil && !loopbackBackend(a) {
		return fail("backend_dns_invalid")
	}
	return nil
}
func backendDNSAddressAllowed(s Spec, raw string) bool {
	a, ok := nativeBackendAddress(raw)
	return ok && privateBackendAddress(a) && backendFamilyAllows(s.BackendDNS, a) && backendTargetNetwork(s, a)
}
func validateBackendDNS(s Spec) error {
	if s.BackendDNS == nil {
		return nil
	}
	if e := validateBackendDNSDraft(s); e != nil {
		return e
	}
	name, port, _ := backendDNSHostPort(s)
	if s.Target != net.JoinHostPort(name, port) || len(s.BackendDNS.Addresses) < 1 || len(s.BackendDNS.Addresses) > 8 {
		return fail("backend_dns_invalid")
	}
	if len(s.BackendDNS.CNAMEChain) > 8 {
		return fail("backend_dns_invalid")
	}
	seenNames := map[string]bool{name: true}
	for _, alias := range s.BackendDNS.CNAMEChain {
		canonical, e := canonicalBusinessDomain(alias)
		if e != nil || canonical != alias || seenNames[alias] {
			return fail("backend_dns_invalid")
		}
		seenNames[alias] = true
	}
	listen, listenPort, _ := net.SplitHostPort(s.Listen)
	previous := ""
	for _, ip := range s.BackendDNS.Addresses {
		if ip == listen && port == listenPort {
			return fail("backend_dns_address_denied")
		}
		if ip <= previous || !backendDNSAddressAllowed(s, ip) {
			return fail("backend_dns_address_denied")
		}
		previous = ip
	}
	return nil
}
func backendDNSTarget(s Spec) (netip.Addr, int, bool) {
	_, port, e := backendDNSHostPort(s)
	if e != nil || s.BackendDNS == nil || len(s.BackendDNS.Addresses) == 0 {
		return netip.Addr{}, 0, false
	}
	a, ok := selectedBackendAddress(s.BackendDNS)
	n, _ := strconv.Atoi(port)
	return a, n, ok
}
func backendDNSPolicyEqual(a, b Spec) bool {
	return reflect.DeepEqual(a.BackendDNS, b.BackendDNS) && a.Target == b.Target
}
func resolveBackendDNS(ctx context.Context, s Spec) (BackendDNSObservation, error) {
	var out BackendDNSObservation
	if e := validateBackendDNSDraft(s); e != nil || s.BackendDNS == nil {
		if e == nil {
			e = fail("backend_dns_invalid")
		}
		return out, e
	}
	name, port, _ := backendDNSHostPort(s)
	s.Target = net.JoinHostPort(name, port)
	ctx, cancel := context.WithTimeout(ctx, 1600*time.Millisecond)
	defer cancel()
	out.CheckedAt = time.Now().UTC()
	out.TTLSeconds = 60
	seen := map[string]bool{}
	for _, kind := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		ips, aliases, ttl, e := backendDNSQuery(ctx, s.BackendDNS.Resolver, name, kind)
		if e != nil {
			return BackendDNSObservation{}, e
		}
		if kind == dnsmessage.TypeA {
			out.CNAMEChain = aliases
		} else if !reflect.DeepEqual(out.CNAMEChain, aliases) {
			return BackendDNSObservation{}, fail("backend_dns_changed")
		}
		if ttl < out.TTLSeconds {
			out.TTLSeconds = ttl
		}
		for _, ip := range ips {
			if !backendDNSAddressAllowed(s, ip) {
				return BackendDNSObservation{}, fail("backend_dns_address_denied")
			}
			if !seen[ip] {
				seen[ip] = true
				out.Addresses = append(out.Addresses, ip)
			}
		}
	}
	if len(out.Addresses) == 0 || len(out.Addresses) > 8 {
		return BackendDNSObservation{}, fail("backend_dns_address_denied")
	}
	sort.Strings(out.Addresses)
	policy := copyBackendDNS(s.BackendDNS)
	policy.Addresses = out.Addresses
	selected, ok := selectedBackendAddress(policy)
	if !ok {
		return BackendDNSObservation{}, fail("backend_dns_address_denied")
	}
	out.SelectedAddress = selected.String()
	out.ExpiresAt = out.CheckedAt.Add(time.Duration(out.TTLSeconds) * time.Second)
	if !time.Now().Before(out.ExpiresAt) {
		return BackendDNSObservation{}, fail("backend_dns_unavailable")
	}
	return out, nil
}
func checkBackendDNSPins(ctx context.Context, s Spec) error {
	if s.BackendDNS == nil {
		return nil
	}
	o, e := resolveBackendDNS(ctx, s)
	if e != nil {
		return e
	}
	if !backendDNSObservationMatches(o, s.BackendDNS) {
		return fail("backend_dns_changed")
	}
	return nil
}
func (g *Gateway) backendDNSManagement(s Spec) error {
	if e := g.backendPoolManagement(s); e != nil {
		return e
	}
	if s.BackendDNS == nil {
		return nil
	}
	host, port, e := backendDNSHostPort(s)
	if e != nil {
		return e
	}
	for _, alias := range s.BackendDNS.CNAMEChain {
		if alias == g.managementHost {
			return fail("network_management_port_reserved")
		}
	}
	if host == g.managementHost || port == strconv.Itoa(g.managementPort) {
		return fail("network_management_port_reserved")
	}
	resolver, p, ok := parseBackendEndpoint(s.BackendDNS.Resolver)
	if !ok || p == g.managementPort {
		return fail("network_management_port_reserved")
	}
	if g.managementNetwork.IsValid() && g.managementNetwork.Contains(resolver) {
		return fail("network_management_network_reserved")
	}
	for _, ip := range s.BackendDNS.Addresses {
		a, e := netip.ParseAddr(ip)
		if e != nil {
			return fail("backend_dns_invalid")
		}
		if g.managementNetwork.IsValid() && g.managementNetwork.Contains(a) {
			return fail("network_management_network_reserved")
		}
	}
	return nil
}

// Owner checks/budget precede all preview DNS I/O; Gateway lock is released while querying.
func (g *Gateway) observeBackendDNS(p Principal, s Spec) (Spec, *BackendDNSObservation, error) {
	if s.BackendDNS == nil {
		return s, nil, nil
	}
	if e := validateBackendDNSDraft(s); e != nil {
		return s, nil, e
	}
	host, port, _ := backendDNSHostPort(s)
	s.Target = net.JoinHostPort(host, port)
	s.BackendDNS = &BackendDNSPolicy{Resolver: s.BackendDNS.Resolver, Family: s.BackendDNS.Family, PreferIPv6: s.BackendDNS.PreferIPv6}
	g.mu.Lock()
	if e := g.authorizeLocked(p, true); e != nil {
		g.mu.Unlock()
		return s, nil, e
	}
	if g.closed || g.state.WriteBlocked {
		g.mu.Unlock()
		return s, nil, fail("recovery_required")
	}
	if g.state.Identity == nil || p.IdentityEpoch == "" || p.Role != "owner" || p.Scoped {
		g.mu.Unlock()
		return s, nil, fail("backend_dns_owner_required")
	}
	if e := g.networkOwnerLocked(p, s); e != nil {
		g.mu.Unlock()
		return s, nil, e
	}
	if e := g.backendDNSManagement(s); e != nil {
		g.mu.Unlock()
		return s, nil, e
	}
	if s.Enabled && unresolvedBackendDNSJob(g.state, s.Name) {
		g.mu.Unlock()
		return s, nil, fail("backend_dns_requires_stop")
	}
	if !s.Enabled {
		for _, service := range g.state.Services {
			for _, old := range backendSpecs(service) {
				if old.Name == s.Name && old.BackendDNS != nil && old.Target == s.Target && old.BackendDNS.Resolver == s.BackendDNS.Resolver && backendFamily(old.BackendDNS) == backendFamily(s.BackendDNS) && old.BackendDNS.PreferIPv6 == s.BackendDNS.PreferIPv6 {
					s.BackendDNS = copyBackendDNS(old.BackendDNS)
					g.mu.Unlock()
					return s, nil, validateBackendDNS(s)
				}
			}
		}
	}
	if g.backendDNSBudget == nil {
		g.backendDNSBudget = make(chan struct{}, 4)
	}
	budget := g.backendDNSBudget
	g.mu.Unlock()
	select {
	case budget <- struct{}{}:
		defer func() { <-budget }()
	default:
		return s, nil, fail("backend_dns_busy")
	}
	// Ignore every draft address before resolution and before management evaluation.
	s.BackendDNS = &BackendDNSPolicy{Resolver: s.BackendDNS.Resolver, Family: s.BackendDNS.Family, PreferIPv6: s.BackendDNS.PreferIPv6}
	o, e := resolveBackendDNS(context.Background(), s)
	if e != nil {
		return s, nil, e
	}
	s.BackendDNS.Addresses = append([]string{}, o.Addresses...)
	s.BackendDNS.CNAMEChain = append([]string(nil), o.CNAMEChain...)
	if e = g.backendDNSManagement(s); e != nil {
		return s, nil, e
	}
	return s, &o, nil
}
func stateHasBackendDNS(s diskState) bool {
	for _, v := range s.Services {
		if v.BackendDNS != nil {
			return true
		}
	}
	for _, snapshot := range s.Snapshots {
		for _, v := range snapshot.Services {
			if v.BackendDNS != nil {
				return true
			}
		}
	}
	return false
}
func stateHasBackendCNAME(s diskState) bool {
	for _, v := range s.Services {
		if v.BackendDNS != nil && len(v.BackendDNS.CNAMEChain) > 0 {
			return true
		}
	}
	for _, snapshot := range s.Snapshots {
		for _, v := range snapshot.Services {
			if v.BackendDNS != nil && len(v.BackendDNS.CNAMEChain) > 0 {
				return true
			}
		}
	}
	return false
}
func backendDNSSchema(s *diskState) {
	if stateHasBackendPool(*s) && s.Schema < 12 {
		s.Schema = 12
	}
	if stateHasIPv6Backend(*s) && s.Schema < 11 {
		s.Schema = 11
	}
	if stateHasBackendCNAME(*s) && s.Schema < 10 {
		s.Schema = 10
	}
	if stateHasBackendDNS(*s) && s.Schema < 9 {
		s.Schema = 9
	}
}

func unresolvedBackendDNSJob(s diskState, name string, ignored ...string) bool {
	for i := len(s.Jobs) - 1; i >= 0; i-- {
		j := s.Jobs[i]
		if j.Operation != "" || len(ignored) == 1 && j.ID == ignored[0] {
			continue
		}
		if j.Service == name {
			return j.Status == "running" || j.Status == "unknown"
		}
	}
	return false
}

func backendDNSObservationMatches(o BackendDNSObservation, p *BackendDNSPolicy) bool {
	return p != nil && reflect.DeepEqual(o.Addresses, p.Addresses) && reflect.DeepEqual(o.CNAMEChain, p.CNAMEChain)
}
